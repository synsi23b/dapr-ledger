from __future__ import annotations

import asyncio
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_dapr import FakeDaprSidecar  # noqa: E402

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    DaprStateCheckpointStorage,
    DaprStateLedgerStorage,
    FileCheckpointStorage,
    Ledger,
    LedgerRollbackError,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    NullPublisher,
    cutover_stream_epoch,
    load_worm_checkpoints_for_stream,
    reconcile_stream,
    restore_stream_from_worm,
    verify_worm_azure_blob,
    verify_worm_jsonl,
)
from dapr_ledger.azure import AzureBlobCheckpointStorage  # noqa: E402
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    StreamCursor,
)
from dapr_ledger.storage import cursor_blob_name  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.verification import verify_chain  # noqa: E402


class ResourceNotFoundError(Exception):
    pass


class ResourceExistsError(Exception):
    pass


class _BlobStream:
    def __init__(self, data: bytes, etag: str) -> None:
        self._data = data
        self.properties = SimpleNamespace(etag=etag)

    async def readall(self) -> bytes:
        return self._data


class _BlobClient:
    def __init__(self, svc: _BlobServiceFake, container: str, name: str) -> None:
        self._svc = svc
        self._container = container
        self._name = name

    async def download_blob(self) -> _BlobStream:
        bucket = self._svc.containers.get(self._container, {})
        if self._name not in bucket:
            raise ResourceNotFoundError(self._name)
        data, etag = bucket[self._name]
        return _BlobStream(data, etag)

    async def upload_blob(
        self,
        data: bytes,
        *,
        overwrite: bool = False,
        if_none_match: str | None = None,
        etag: str | None = None,
        **_: Any,
    ) -> None:
        bucket = self._svc.containers.setdefault(self._container, {})
        if if_none_match == "*" and self._name in bucket:
            raise ResourceExistsError(self._name)
        if etag is not None and (self._name not in bucket or bucket[self._name][1] != etag):
            raise ResourceExistsError(f"etag mismatch: {self._name}")
        bucket[self._name] = (data, f'"{len(bucket) + 1}"')


class _ContainerClient:
    def __init__(self, svc: _BlobServiceFake, name: str) -> None:
        self._svc = svc
        self._name = name

    async def create_container(self) -> None:
        self._svc.containers.setdefault(self._name, {})

    async def list_blobs(self, *, name_starts_with: str = "") -> Any:
        for name in sorted(self._svc.containers.get(self._name, {})):
            if name.startswith(name_starts_with):
                yield SimpleNamespace(name=name)


class _BlobServiceFake:
    def __init__(self) -> None:
        self.containers: dict[str, dict[str, tuple[bytes, str]]] = {}

    def get_container_client(self, name: str) -> _ContainerClient:
        return _ContainerClient(self, name)

    def get_blob_client(self, container: str, name: str) -> _BlobClient:
        return _BlobClient(self, container, name)

    async def close(self) -> None:
        return None


class TestSecurityReview4(unittest.IsolatedAsyncioTestCase):
    def tearDown(self) -> None:
        dapr_ledger.reset()

    async def test_f1_worm_halt_enforced_across_cursor_metrics_and_readyz(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            signer = LocalSigner(root / "k.pem", public_key_export_path=root / "k.pub.pem")
            resolver = LocalPemKeyResolver(key_path=root / "k.pub.pem")
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])}
                )
            )
            pub_ok = InMemoryEventPublisher()
            l1 = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub_ok,
                key_resolver=resolver,
            )
            await l1.append({"n": 1}, actor="alice", notes="v1", stream_key="s1")
            await l1.flush()
            ev1 = pub_ok.events[0].model_dump(mode="json")

            pub_fork = InMemoryEventPublisher()
            l2 = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub_fork,
                key_resolver=resolver,
            )
            await l2.append({"n": 999}, actor="mallory", notes="fork", stream_key="s1")
            await l2.flush()
            ev_fork = pub_fork.events[0].model_dump(mode="json")

            # 1. InMemoryCheckpointStorage: reset cursor -> active, then delete cursor
            mem = InMemoryCheckpointStorage()
            rec_mem = CheckpointReceiver(storage=mem, key_resolver=resolver, policy=policy)
            await rec_mem.handle_event(ev1)
            await rec_mem.handle_event(ev_fork)

            cur_key = cursor_blob_name("app1", "orders", "s1")
            cur_obj = StreamCursor.model_validate_json(mem.cursors[cur_key][0])
            tampered_cur = cur_obj.model_copy(
                update={"status": "active", "halted_reason": None, "halted_at": None}
            )
            mem.cursors[cur_key] = (tampered_cur.model_dump_json(), '"tampered"')

            got = await rec_mem.get_cursor("app1", "orders", "s1")
            self.assertIsNotNone(got)
            self.assertEqual(got.status, "halted")  # type: ignore[union-attr]
            page = await rec_mem.list_cursors(status="halted")
            self.assertEqual([c.stream_key for c in page.items], ["s1"])
            self.assertEqual((await rec_mem.get_metrics()).halted_streams, 1)

            del mem.cursors[cur_key]
            got_del = await rec_mem.get_cursor("app1", "orders", "s1")
            self.assertIsNotNone(got_del)
            self.assertEqual(got_del.status, "halted")  # type: ignore[union-attr]
            page_del = await rec_mem.list_cursors(status="halted")
            self.assertEqual([c.stream_key for c in page_del.items], ["s1"])
            self.assertEqual((await rec_mem.get_metrics()).halted_streams, 1)

            if importlib.util.find_spec("fastapi") is not None:
                from fastapi.testclient import TestClient

                from dapr_ledger.reference.app import create_app
                from dapr_ledger.reference.auth import Authenticator
                from dapr_ledger.reference.config import ReferenceConfig

                app = create_app(
                    storage=mem,
                    key_resolver=resolver,
                    policy=policy,
                    authenticator=Authenticator(mode="insecure-headers"),
                    app_api_token="tok",
                    readyz_fail_on_halted=True,
                    config=ReferenceConfig.from_env({"DAPR_LEDGER_INSECURE_DEV": "1"}),
                )
                with TestClient(app) as client:
                    r_ready = client.get("/readyz")
                    self.assertEqual(r_ready.status_code, 503)
                    self.assertEqual(r_ready.json()["halted_streams"], 1)

            # 2. FileCheckpointStorage: cursor deleted on disk
            file_cp = FileCheckpointStorage(root / "file-cp")
            await file_cp.ensure_containers()
            rec_file = CheckpointReceiver(storage=file_cp, key_resolver=resolver, policy=policy)
            await rec_file.handle_event(ev1)
            await rec_file.handle_event(ev_fork)
            file_cp._cursor_path("app1", "orders", "s1").unlink()
            self.assertEqual((await rec_file.get_cursor("app1", "orders", "s1")).status, "halted")  # type: ignore[union-attr]
            self.assertEqual((await rec_file.get_metrics()).halted_streams, 1)
            self.assertEqual(
                [c.stream_key for c in (await rec_file.list_cursors(status="halted")).items],
                ["s1"],
            )

            # 3. AzureBlobCheckpointStorage: cursor blob deleted
            blob_svc = _BlobServiceFake()
            az_cp = AzureBlobCheckpointStorage(blob_service_client=blob_svc)
            await az_cp.ensure_containers()
            rec_az = CheckpointReceiver(storage=az_cp, key_resolver=resolver, policy=policy)
            self.assertEqual((await rec_az.handle_event(ev1)).action, "SUCCESS")
            self.assertEqual((await rec_az.handle_event(ev_fork)).action, "DROP")
            del blob_svc.containers["receiver-state"][cur_key]
            self.assertEqual((await rec_az.get_cursor("app1", "orders", "s1")).status, "halted")  # type: ignore[union-attr]
            self.assertEqual((await rec_az.get_metrics()).halted_streams, 1)

            # 4. DaprStateCheckpointStorage: cursor key deleted in state store
            sidecar = FakeDaprSidecar()
            async with DaprStateCheckpointStorage(
                "statestore", transport=sidecar.transport()
            ) as dapr_cp:
                rec_dapr = CheckpointReceiver(storage=dapr_cp, key_resolver=resolver, policy=policy)
                await rec_dapr.handle_event(ev1)
                await rec_dapr.handle_event(ev_fork)
                del sidecar.items[dapr_cp._cursor_key("app1", "orders", "s1")]
                self.assertEqual(
                    (await rec_dapr.get_cursor("app1", "orders", "s1")).status,  # type: ignore[union-attr]
                    "halted",
                )
                self.assertEqual((await rec_dapr.get_metrics()).halted_streams, 1)

    async def test_f2_reconcile_auth_cursor_start_version_and_mid_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            s_good = LocalSigner(root / "good.pem", public_key_export_path=root / "good.pub.pem")
            s_other = LocalSigner(root / "other.pem", public_key_export_path=root / "other.pub.pem")
            shared_resolver = LocalPemKeyResolver(
                inline_pems={
                    s_good.key_id: s_good.public_pem,
                    s_other.key_id: s_other.public_pem,
                }
            )
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[s_good.key_id]),
                        "app2": AppAllowlistEntry(ledgers=["orders"], key_ids=[s_other.key_id]),
                    },
                    expected_start_versions={"app1/orders/mid": 3},
                )
            )

            # 1. Tampered mutable cursor.start_version (1 -> 3) must not drop WORM v1..v2
            pub1 = InMemoryEventPublisher()
            prod1 = InMemoryLedgerStorage()
            l1 = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=prod1,
                signer=s_good,
                publisher=pub1,
                key_resolver=shared_resolver,
            )
            for i in range(1, 5):
                await l1.append({"v": i}, actor="alice", notes=f"v{i}", stream_key="s1")
            await l1.flush()
            cp_store = InMemoryCheckpointStorage()
            rec = CheckpointReceiver(storage=cp_store, key_resolver=shared_resolver, policy=policy)
            for ev in pub1.events:
                self.assertEqual(
                    (await rec.handle_event(ev.model_dump(mode="json"))).action, "SUCCESS"
                )

            cur_key = cursor_blob_name("app1", "orders", "s1")
            cur_obj = StreamCursor.model_validate_json(cp_store.cursors[cur_key][0])
            cp_store.cursors[cur_key] = (
                cur_obj.model_copy(update={"start_version": 3}).model_dump_json(),
                '"tampered-start"',
            )
            worm = (
                await load_worm_checkpoints_for_stream(
                    reader=cp_store,
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="s1",
                )
            ).records
            self.assertEqual([w.entry.version for w in worm], [1, 2, 3, 4])

            # 2. Unauthorized key_id / policy / wrong app_id rejected by reconcile/restore/cutover
            pub_other = InMemoryEventPublisher()
            prod_other = InMemoryLedgerStorage()
            l_other = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=prod_other,
                signer=s_other,
                publisher=pub_other,
                key_resolver=shared_resolver,
            )
            await l_other.append({"v": 1}, actor="bob", notes="v1", stream_key="rogue")
            await l_other.flush()
            cp_rogue = InMemoryCheckpointStorage()
            rec_permissive = CheckpointReceiver(
                storage=cp_rogue,
                key_resolver=shared_resolver,
                policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
            )
            self.assertEqual(
                (
                    await rec_permissive.handle_event(pub_other.events[0].model_dump(mode="json"))
                ).action,
                "SUCCESS",
            )
            rogue_worm = (
                await load_worm_checkpoints_for_stream(
                    reader=cp_rogue,
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="rogue",
                )
            ).records
            rep_unauth = await reconcile_stream(
                app_id="app1",
                ledger_id="orders",
                stream_key="rogue",
                producer_storage=prod_other,
                worm_checkpoints=rogue_worm,
                key_resolver=shared_resolver,
                allowed_key_ids=[s_good.key_id],
                policy=policy,
            )
            self.assertEqual(rep_unauth.classification, "tampered")
            with self.assertRaises(LedgerTamperedError):
                await restore_stream_from_worm(
                    app_id="app2",
                    ledger_id="orders",
                    stream_key="s1",
                    producer_storage=InMemoryLedgerStorage(),
                    worm_checkpoints=worm,
                    key_resolver=shared_resolver,
                    allowed_key_ids=[s_good.key_id],
                    policy=policy,
                )
            with self.assertRaises(LedgerTamperedError):
                await cutover_stream_epoch(
                    ledger=l1,
                    old_stream_key="rogue",
                    new_stream_key="rogue-epoch2",
                    worm_checkpoints=rogue_worm,
                    key_resolver=shared_resolver,
                    actor="sre@example.com",
                    notes="cutover",
                    allowed_key_ids=[s_good.key_id],
                    policy=policy,
                )

            # 3. Mid-history stream (start_version=3): v1..v2 valid prefix + restore v4 only
            pub_mid = InMemoryEventPublisher()
            prod_mid = InMemoryLedgerStorage()
            l_mid = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=prod_mid,
                signer=s_good,
                publisher=pub_mid,
                key_resolver=shared_resolver,
            )
            for i in range(1, 5):
                await l_mid.append({"step": i}, actor="alice", notes=f"m{i}", stream_key="mid")
            await l_mid.flush()
            for ev in pub_mid.events[2:]:  # only v3..v4 sent to WORM (start_version=3)
                self.assertEqual(
                    (await rec.handle_event(ev.model_dump(mode="json"))).action, "SUCCESS"
                )
            mid_loaded = await load_worm_checkpoints_for_stream(
                reader=cp_store,
                app_id="app1",
                ledger_id="orders",
                stream_key="mid",
            )
            mid_worm, mid_cur = mid_loaded.records, mid_loaded.cursor
            rep_mid = await reconcile_stream(
                app_id="app1",
                ledger_id="orders",
                stream_key="mid",
                producer_storage=prod_mid,
                worm_checkpoints=mid_worm,
                key_resolver=shared_resolver,
                cursor=mid_cur,
                allowed_key_ids=[s_good.key_id],
                policy=policy,
            )
            self.assertEqual(rep_mid.classification, "in_sync")
            self.assertEqual(rep_mid.missing_in_worm_versions, [])

            # Roll back v4 from producer -> restore_stream_from_worm succeeds keeping v1..v3 prefix
            prod_mid.docs["orders"] = [d for d in prod_mid.docs["orders"] if d["version"] <= 3]
            res_mid = await restore_stream_from_worm(
                app_id="app1",
                ledger_id="orders",
                stream_key="mid",
                producer_storage=prod_mid,
                worm_checkpoints=mid_worm,
                key_resolver=shared_resolver,
                allowed_key_ids=[s_good.key_id],
                policy=policy,
            )
            self.assertEqual(res_mid.restored_versions, [4])

            # Wipe v1..v4 completely on mid-history stream -> fails loudly (missing_pre_worm_prefix)
            prod_mid.docs["orders"] = []
            with self.assertRaises(LedgerTamperedError):
                await restore_stream_from_worm(
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="mid",
                    producer_storage=prod_mid,
                    worm_checkpoints=mid_worm,
                    key_resolver=shared_resolver,
                    allowed_key_ids=[s_good.key_id],
                    policy=policy,
                )

    async def test_f3_iter_history_and_snapshot_binding_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            signer = LocalSigner(root / "k.pem", public_key_export_path=root / "k.pub.pem")
            resolver = LocalPemKeyResolver(key_path=root / "k.pub.pem")

            # 1. iter_history detects rollback & longer fork against _known_heads
            storage = InMemoryLedgerStorage()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                key_resolver=resolver,
            )
            for i in range(1, 5):
                await ledger.append({"step": i}, actor="alice", notes=f"v{i}", stream_key="s1")
            await ledger.get_latest("s1")  # _known_heads["s1"] == v4

            saved_docs = list(storage.docs["orders"])
            storage.docs["orders"] = saved_docs[:2]  # roll back to v2
            with self.assertRaises(LedgerRollbackError):
                _ = [e async for e in ledger.iter_history("s1", page_size=2)]

            # Longer fork at v4..v6 must raise before yielding v4' or updating _known_heads
            fork_storage = InMemoryLedgerStorage()
            fork_ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=fork_storage,
                signer=signer,
                publisher=NullPublisher(),
                key_resolver=resolver,
            )
            for i in range(1, 7):
                val = 999 if i == 4 else i
                await fork_ledger.append(
                    {"step": val}, actor="mallory", notes=f"f{i}", stream_key="s1"
                )
            storage.docs["orders"] = list(fork_storage.docs["orders"])
            with self.assertRaises(LedgerRollbackError):
                _ = [e async for e in ledger.iter_history("s1", page_size=3)]

            # 2. Cold snapshot > _known_heads must still verify _known_heads continuity
            snap_storage = InMemoryLedgerStorage()
            writer = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=snap_storage,
                signer=signer,
                publisher=NullPublisher(),
                key_resolver=resolver,
            )
            for i in range(1, 5):
                await writer.append({"step": i}, actor="alice", notes=f"v{i}", stream_key="s1")
            # Simulate warm _known_heads at v3 without _verified_heads (e.g. cold append at v3)
            snap_ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=snap_storage,
                signer=signer,
                publisher=NullPublisher(),
                key_resolver=resolver,
            )
            snap_ledger._remember_head("s1", (3, "0" * 64))
            snap_at_4 = await writer.create_snapshot("s1")
            assert snap_at_4 is not None
            with self.assertRaises(LedgerRollbackError):
                await snap_ledger.get_latest("s1")
            self.assertNotIn("s1", snap_ledger._verified_heads)

            # 3. Adapter snapshot binding checks (DaprState + Postgres)
            sidecar = FakeDaprSidecar()
            async with DaprStateLedgerStorage(
                "statestore", transport=sidecar.transport()
            ) as dapr_st:
                d_ledger = Ledger(
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="stream_key",
                    storage=dapr_st,
                    signer=signer,
                    publisher=NullPublisher(),
                    key_resolver=resolver,
                )
                await d_ledger.append({"x": 1}, actor="a", notes="v1", stream_key="ds")
                snap_ds = await d_ledger.create_snapshot("ds")
                assert snap_ds is not None
                # Plant valid snapshot from orders/ds into another stream key's snapshot slot
                snap_other_key = dapr_st._snapshot_key("orders", "other")
                sidecar.items[snap_other_key] = (
                    snap_ds.model_dump(mode="json"),
                    1,
                )
                sidecar.partitions[snap_other_key] = "orders"
                with self.assertRaises(LedgerTamperedError):
                    await dapr_st.get_latest_snapshot("orders", "other")
                with self.assertRaises(ValueError):
                    await dapr_st.put_snapshot("other_ledger", snap_ds)

            if importlib.util.find_spec("psycopg") is not None:
                from dapr_ledger.postgres import PostgresLedgerStorage
                from tests.test_postgres import _FakePool

                pool = _FakePool()
                pg = PostgresLedgerStorage(pool=pool)
                # Downgrade attack: valid v1 snapshot stored at SQL version=999
                pool.snapshots[("orders", "ds", 999)] = snap_ds.model_dump(mode="json")
                with self.assertRaises(LedgerTamperedError) as ctx:
                    await pg.get_latest_snapshot("orders", "ds")
                self.assertIn("corrupted_snapshot", ctx.exception.reasons)

    async def test_f4_retry_unpublished_starvation_corrupt_ver_and_dapr_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")

            class _HeadFailPub(InMemoryEventPublisher):
                def __init__(self) -> None:
                    super().__init__()
                    self.fail_streams: set[str] = set()

                async def publish(self, topic: str, event: Any) -> None:
                    if event.entry.stream_key in self.fail_streams:
                        raise RuntimeError("poison stream")
                    await super().publish(topic, event)

            # 1. Poison entries at head (>= batch_size) must not starve tail entries
            pub = _HeadFailPub()
            pub.fail_streams = {"a-bad", "b-bad"}
            st = InMemoryLedgerStorage()
            ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=st,
                signer=signer,
                publisher=pub,
            )
            await ledger.append({"x": 1}, actor="a", notes="n1", stream_key="a-bad")
            await ledger.append({"x": 2}, actor="a", notes="n2", stream_key="b-bad")
            pub.fail_streams = {"a-bad", "b-bad", "c-good"}
            await ledger.append({"x": 3}, actor="a", notes="n3", stream_key="c-good")
            await ledger.append({"x": 4}, actor="a", notes="n4", stream_key="c-good")
            pub.fail_streams = {"a-bad", "b-bad"}

            # Also inject a corrupted unpublished doc with non-numeric version
            corrupt_doc = {
                "app_id": "app1",
                "ledger_id": "orders",
                "ledger_module_version": "0.1.1",
                "stream_key": "0-corrupt",
                "version": None,
                "actor": "a",
                "notes": "bad",
                "timestamp": "2026-01-01T00:00:00Z",
                "prev_hash": None,
                "payload": {},
                "entry_hash": "0" * 64,
                "key_id": signer.key_id,
                "algorithm": "ES256",
                "signature": "A" * 86 + "==",
            }
            orig_list = st.list_unpublished

            async def _list_with_corrupt(
                ledger_id: str,
                *,
                limit: int | None = None,
                stream_keys: Any = None,
                exclude_streams: Any = None,
            ) -> list[Any]:
                items = await orig_list(
                    ledger_id,
                    limit=limit,
                    stream_keys=stream_keys,
                    exclude_streams=exclude_streams,
                )
                if exclude_streams and "0-corrupt" in exclude_streams:
                    return items
                return [corrupt_doc, *items][:limit] if limit is not None else [corrupt_doc, *items]

            st.list_unpublished = _list_with_corrupt  # type: ignore[method-assign]
            self.assertFalse(await ledger.flush(batch_size=2))
            self.assertEqual(len(pub.events), 2)

            # 2. DaprStateLedgerStorage.list_unpublished filters published & sorts BEFORE limit
            sidecar = FakeDaprSidecar()
            async with DaprStateLedgerStorage(
                "statestore", transport=sidecar.transport()
            ) as dapr_st:
                pub_off = _HeadFailPub()
                pub_off.fail_streams = {"s-a", "s-b", "s-c"}
                dl = Ledger(
                    app_id="app1",
                    ledger_id="orders",
                    stream_key="stream_key",
                    storage=dapr_st,
                    signer=signer,
                    publisher=pub_off,
                )
                await dl.append({"v": 1}, actor="a", notes="b1", stream_key="s-b")
                await dl.append({"v": 1}, actor="a", notes="a1", stream_key="s-a")
                await dl.append({"v": 1}, actor="a", notes="c1", stream_key="s-c")

                # Mark s-b published via pub-cursor; list_unpublished sorts & filters before limit
                await dapr_st.mark_published("orders", "s-b", 1)

                got = await dapr_st.list_unpublished("orders", limit=2)
                self.assertEqual([e.stream_key for e in got], ["s-a", "s-c"])  # type: ignore[union-attr]

    async def test_f5_otel_incident_reason_attribute_cardinality_bounded(self) -> None:
        class _Counter:
            def __init__(self) -> None:
                self.records: list[tuple[int, dict[str, Any] | None]] = []

            def add(self, amount: int, *, attributes: dict[str, Any] | None = None) -> None:
                self.records.append((amount, attributes))

        class _Meter:
            def __init__(self) -> None:
                self.counters: dict[str, _Counter] = {}

            def create_counter(self, name: str) -> _Counter:
                c = _Counter()
                self.counters[name] = c
                return c

        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "pub.pem"
            signer = LocalSigner(Path(tmp) / "k.pem", public_key_export_path=pub_path)
            pub = InMemoryEventPublisher()
            l1 = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            await l1.append({"n": 1}, actor="a", notes="v1", stream_key="s1")
            await l1.flush()
            base_ev = pub.events[0].model_dump(mode="json")

            meter = _Meter()
            receiver = CheckpointReceiver(
                storage=InMemoryCheckpointStorage(),
                key_resolver=LocalPemKeyResolver(key_path=pub_path),
                policy=AllowlistPolicy(
                    AllowlistConfig(
                        apps={
                            "app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id])
                        }
                    )
                ),
                meter=meter,
            )
            for i in range(5):
                ev_bad_kid = {**base_ev, "key_id": f"attacker-kid-{i}-" + "x" * 30}
                ev_bad_app = {
                    **base_ev,
                    "entry": {**base_ev["entry"], "app_id": f"evil-app-{i}"},
                }
                await receiver.handle_event(ev_bad_kid)
                await receiver.handle_event(ev_bad_app)

            reasons_seen = {
                attrs["reason"]
                for _, attrs in meter.counters["dapr_ledger.incidents_recorded"].records
                if attrs
            }
            self.assertEqual(reasons_seen, {"unauthorized_key_id", "unauthorized_app_id"})

    async def test_f6_worm_prefix_mismatch_duplicate_ordering_and_bool_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pub_path = root / "k.pub.pem"
            signer = LocalSigner(root / "k.pem", public_key_export_path=pub_path)
            resolver = LocalPemKeyResolver(key_path=pub_path)
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id]),
                        "app2": AppAllowlistEntry(ledgers=["orders"], key_ids=[signer.key_id]),
                    }
                )
            )

            # 1. Misplaced foreign-app blob under filtered prefix must fail verification
            blob_svc = _BlobServiceFake()
            az = AzureBlobCheckpointStorage(blob_service_client=blob_svc)
            await az.ensure_containers()
            rec_az = CheckpointReceiver(storage=az, key_resolver=resolver, policy=policy)

            p1 = InMemoryEventPublisher()
            l1 = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=p1,
            )
            await l1.append({"n": 1}, actor="alice", notes="v1", stream_key="s1")
            await l1.flush()
            await rec_az.handle_event(p1.events[0].model_dump(mode="json"))

            p2 = InMemoryEventPublisher()
            l2 = Ledger(
                app_id="app2",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=p2,
            )
            await l2.append({"n": 1}, actor="bob", notes="v1", stream_key="s2")
            await l2.flush()
            await rec_az.handle_event(p2.events[0].model_dump(mode="json"))
            foreign_blob = blob_svc.containers["checkpoints"]["app2/orders/s2/0000000001.json"]
            blob_svc.containers["checkpoints"]["app1/orders/s1/0000000002.json"] = foreign_blob

            rep_az = await verify_worm_azure_blob(
                blob_service_client=blob_svc,
                key_resolver=resolver,
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
            )
            self.assertFalse(rep_az.valid)
            self.assertTrue(
                any(
                    r.startswith("blob_path_mismatch:")
                    for iss in rep_az.global_issues
                    for r in iss.reasons
                )
            )

            # 2. Multi-digit JSONL lines: valid v1 on line 9 + conflicting fork on line 10
            # must flag line 10 as the fork while reporting line 9 as canonical
            p_multi = InMemoryEventPublisher()
            lm = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=p_multi,
            )
            for i in range(1, 10):
                await lm.append({"n": i}, actor="alice", notes=f"n{i}", stream_key="other")
            await lm.append(
                {"n": 1}, actor="alice", notes="t1", stream_key="target"
            )  # line 10 overall -> wait:
            await lm.flush()
            p_fork = InMemoryEventPublisher()
            lf = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=p_fork,
            )
            await lf.append({"n": 999}, actor="mallory", notes="fork", stream_key="target")
            await lf.flush()

            file_cp = FileCheckpointStorage(root / "file-cp")
            await file_cp.ensure_containers()
            rec_file = CheckpointReceiver(storage=file_cp, key_resolver=resolver, policy=policy)
            other_evs = [ev for ev in p_multi.events if ev.entry.stream_key == "other"]
            target_ev = next(ev for ev in p_multi.events if ev.entry.stream_key == "target")
            for ev in other_evs[:8]:
                await rec_file.handle_event(ev.model_dump(mode="json"))
            await rec_file.handle_event(target_ev.model_dump(mode="json"))  # line 9
            # Append conflicting target v1 directly to JSONL on line 10
            tmp_mem = InMemoryCheckpointStorage()
            rec_tmp = CheckpointReceiver(storage=tmp_mem, key_resolver=resolver, policy=policy)
            await rec_tmp.handle_event(p_fork.events[0].model_dump(mode="json"))
            fork_cp_json = next(iter(tmp_mem.checkpoints.values()))
            with file_cp.checkpoints_path.open("ab") as fh:
                fh.write(fork_cp_json.encode("utf-8") + b"\n")

            rep_jsonl = await verify_worm_jsonl(
                file_cp.checkpoints_path,
                key_resolver=resolver,
                app_id="app1",
                ledger_id="orders",
                stream_key="target",
            )
            self.assertFalse(rep_jsonl.valid)
            self.assertEqual(rep_jsonl.streams[0].issues[0].reasons, ["fork_detected:v1"])
            self.assertTrue(rep_jsonl.streams[0].issues[0].source.endswith(":line:10"))

            # 3. verify_chain must reject boolean version=True even at expected_version=1
            tampered_bool = p1.events[0].entry.model_dump(mode="json")
            tampered_bool["version"] = True
            tampered_bool["entry_hash"] = p1.events[0].entry_hash
            tampered_bool["key_id"] = p1.events[0].key_id
            tampered_bool["algorithm"] = p1.events[0].algorithm
            tampered_bool["signature"] = p1.events[0].signature
            chain_res = await verify_chain([tampered_bool], key_resolver=resolver)
            self.assertEqual(chain_res[0].status, "tampered")
            self.assertIn("version_gap:expected_1_got_True", chain_res[0].tamper_reasons)

    async def test_f7_pem_resolver_unsupported_algo_absent_key_path_and_policy_lock(self) -> None:
        from unittest.mock import patch

        from cryptography.exceptions import UnsupportedAlgorithm

        from dapr_ledger.signing import compute_local_key_id

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            s1 = LocalSigner(root / "s1.pem")
            s2 = LocalSigner(root / "s2.pem")

            # 1. UnsupportedAlgorithm during reload must fail closed to last known-good key
            single_pub = root / "active.pub.pem"
            single_pub.write_bytes(s1.public_pem)
            res_algo = LocalPemKeyResolver(key_path=single_pub, reload_interval_seconds=0)
            self.assertIsNotNone(await res_algo.get_public_key(s1.key_id))
            single_pub.write_bytes(s2.public_pem)
            with patch(
                "dapr_ledger.signing.serialization.load_pem_public_key",
                side_effect=UnsupportedAlgorithm("unsupported curve"),
            ):
                self.assertFalse(res_algo.reload(force=True))
                k_after = await res_algo.get_public_key(s1.key_id)
                self.assertEqual(compute_local_key_id(k_after)[0], s1.key_id)

            # 2. Absent never-existed key_path must not block keys_by_id reloads,
            # while a previously populated key_path losing its files must fail closed
            by_id_path = root / "kid-active.pub.pem"
            by_id_path.write_bytes(s1.public_pem)
            absent_dir = root / "never-existed"
            res_by_id = LocalPemKeyResolver(
                key_path=absent_dir,
                keys_by_id={"active": by_id_path},
                reload_interval_seconds=0,
            )
            got1 = await res_by_id.get_public_key("active")
            self.assertEqual(compute_local_key_id(got1)[0], s1.key_id)

            by_id_path.write_bytes(s2.public_pem)
            self.assertTrue(res_by_id.reload(force=True))
            got2 = await res_by_id.get_public_key("active")
            self.assertEqual(compute_local_key_id(got2)[0], s2.key_id)

            # Previously loaded key_path disappearing or becoming empty dir must fail closed
            pop_dir = root / "pop-dir"
            pop_dir.mkdir()
            (pop_dir / "s1.pem").write_bytes(s1.public_pem)
            (pop_dir / "bad.pem").write_bytes(b"corrupt")
            res_pop = LocalPemKeyResolver(
                key_path=pop_dir,
                keys_by_id={"extra": by_id_path},
                reload_interval_seconds=0,
            )
            self.assertIsNotNone(await res_pop.get_public_key(s1.key_id))
            self.assertIn(pop_dir / "bad.pem", res_pop._ignored_bad_files)

            # Removing bad.pem should prune it from _ignored_bad_files
            (pop_dir / "bad.pem").unlink()
            self.assertTrue(res_pop.reload(force=True))
            self.assertNotIn(pop_dir / "bad.pem", res_pop._ignored_bad_files)

            # Removing last valid PEM from populated dir fails closed even when keys_by_id is set
            (pop_dir / "s1.pem").unlink()
            self.assertFalse(res_pop.reload(force=True))
            self.assertIsNotNone(await res_pop.get_public_key(s1.key_id))

            # Unlinking a populated key_path fails closed
            (pop_dir / "s1.pem").write_bytes(s1.public_pem)
            self.assertTrue(res_pop.reload(force=True))
            (pop_dir / "s1.pem").unlink()
            pop_dir.rmdir()
            self.assertFalse(res_pop.reload(force=True))

            # 3. AllowlistPolicy.config getter & setter must acquire _lock
            cfg_a = AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[s1.key_id])}
            )
            cfg_b = AllowlistConfig(
                apps={"app2": AppAllowlistEntry(ledgers=["billing"], key_ids=[s2.key_id])}
            )
            policy = AllowlistPolicy(cfg_a)

            class _LockSpy:
                def __init__(self, inner: Any) -> None:
                    self._inner = inner
                    self.enters = 0

                def __enter__(self) -> Any:
                    self.enters += 1
                    return self._inner.__enter__()

                def __exit__(self, *args: Any) -> Any:
                    return self._inner.__exit__(*args)

            spy = _LockSpy(policy._reloader.lock)
            policy._reloader.lock = spy
            _ = policy.config
            self.assertEqual(spy.enters, 1)
            policy.config = cfg_b
            self.assertEqual(spy.enters, 2)
            self.assertEqual(policy.config, cfg_b)

    async def test_f8_runtime_reconfigure_stops_worker_and_closes_owned_publisher(self) -> None:
        from dapr_ledger import LedgerRuntime

        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "producer.pem")
            runtime = LedgerRuntime.create(
                app_id="app1",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                background_worker=False,
            )
            old_worker = runtime.start_background_worker(outbox_interval=60.0, attest_interval=None)
            self.assertTrue(old_worker.is_running)
            assert runtime._config is not None
            old_client = runtime._config.publisher._http.get_client()  # type: ignore[attr-defined]
            self.assertFalse(old_client.is_closed)

            # Invalid reconfigure must leave existing worker and owned HTTP client intact
            with self.assertRaises(ValueError):
                runtime.configure(
                    app_id="app-bad",
                    storage=InMemoryLedgerStorage(),
                    signer=signer,
                    snapshot_interval=0,
                )
            with self.assertRaises(ValueError):
                runtime.configure(
                    app_id="app-bad",
                    storage=InMemoryLedgerStorage(),
                    signer=signer,
                    outbox_interval=0,
                )
            self.assertTrue(old_worker.is_running)
            self.assertFalse(old_client.is_closed)

            # Valid reconfigure must cancel old worker, close old owned publisher client,
            # and auto-start a fresh background worker on the new configuration.
            runtime.configure(
                app_id="app2",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                outbox_interval=60.0,
                attest_interval=None,
            )
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            self.assertFalse(old_worker.is_running)
            self.assertTrue(old_client.is_closed)

            new_worker = runtime.background_worker
            self.assertIsNotNone(new_worker)
            assert new_worker is not None
            self.assertIsNot(new_worker, old_worker)
            self.assertTrue(new_worker.is_running)
            await runtime.close()
            self.assertFalse(new_worker.is_running)


if __name__ == "__main__":
    unittest.main()
