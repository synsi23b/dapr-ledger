from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import io
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx2

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_azure import FakeBlobServiceClient as _FakeBlobServiceClient  # noqa: E402
from _fake_dapr import FakeDaprSidecar as _FakeDaprSidecar  # noqa: E402

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    ConcurrentWriteError,
    Ledger,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    Reconciler,
)
from dapr_ledger.dapr_http import DaprHttpClient  # noqa: E402
from dapr_ledger.errors import StorageUnavailableError  # noqa: E402
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry  # noqa: E402
from dapr_ledger.receiver_client import CheckpointReceiverClient  # noqa: E402
from dapr_ledger.reconcile import async_main, main  # noqa: E402
from dapr_ledger.reconcile_io import (  # noqa: E402
    DaprSidecarSpec,
    GateResources,
    GateTransports,
    MongoStorageSpec,
    PostgresStorageSpec,
    ReconcileGateConfig,
    open_gate_resources,
)
from dapr_ledger.storage import checkpoint_blob_name  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.verification import compute_checkpoint_hash  # noqa: E402
from dapr_ledger.worm_readers import AzureBlobWormReader, FileWormReader  # noqa: E402


class _ConcurrentConflictStorage(InMemoryLedgerStorage):
    """Test storage simulating a crash-retry ConcurrentWriteError on one version."""

    def __init__(self, *, conflict_version: int, override_hash: str | None = None) -> None:
        super().__init__()
        self._conflict_version = conflict_version
        self._override_hash = override_hash
        self._tripped = False

    async def append_entry(self, ledger_id: str, record: Any) -> Any:
        if not self._tripped and record.version == self._conflict_version:
            self._tripped = True
            if self._override_hash is None:
                await super().append_entry(ledger_id, record)
            elif self._override_hash != "MISSING":
                tampered = record.model_copy(update={"entry_hash": self._override_hash})
                await super().append_entry(ledger_id, tampered)
            raise ConcurrentWriteError("simulated parallel insert")
        return await super().append_entry(ledger_id, record)


class _FakeCredential:
    def __init__(self, tokens: list[tuple[str, float]]) -> None:
        self._tokens = list(tokens)
        self.calls = 0
        self.closed = False

    async def get_token(self, scope: str) -> Any:
        self.calls += 1
        tok, exp = self._tokens[min(self.calls - 1, len(self._tokens) - 1)]
        return types.SimpleNamespace(token=tok, expires_on=exp, scope=scope)

    async def close(self) -> None:
        self.closed = True


class TestReconcileGate(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.pub_dir = self.root / "pubkeys"
        self.pub_dir.mkdir()
        self.signer = LocalSigner(
            self.root / "key.pem",
            public_key_export_path=self.pub_dir / "key.pub.pem",
        )
        self.resolver = LocalPemKeyResolver(key_path=self.pub_dir)
        self.policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "app1": AppAllowlistEntry(
                        ledgers=["orders", "payments"],
                        key_ids=[self.signer.key_id],
                    )
                }
            )
        )
        self.pub = InMemoryEventPublisher()
        self.prod_storage = InMemoryLedgerStorage()
        self.orders = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=self.prod_storage,
            signer=self.signer,
            publisher=self.pub,
            key_resolver=self.resolver,
        )
        self.payments = Ledger(
            app_id="app1",
            ledger_id="payments",
            stream_key="stream_key",
            storage=self.prod_storage,
            signer=self.signer,
            publisher=self.pub,
            key_resolver=self.resolver,
        )
        self.cp_storage = InMemoryCheckpointStorage()
        self.receiver = CheckpointReceiver(
            storage=self.cp_storage,
            key_resolver=self.resolver,
            policy=self.policy,
            attestation_clock_skew_seconds=0.0,
        )

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    async def _flush_to_receiver(self, start_idx: int = 0) -> int:
        await self.orders.flush()
        await self.payments.flush()
        for ev in self.pub.events[start_idx:]:
            res = await self.receiver.handle_event(ev.model_dump(mode="json"))
            self.assertEqual(res.action, "SUCCESS")
        return len(self.pub.events)

    def _make_receiver_transport(
        self,
        *,
        fail_first_n: int = 0,
        fail_status: int = 503,
        transport_error: bool = False,
        lag_cursor_by_one: bool = False,
        page_limit: int | None = None,
    ) -> tuple[httpx2.MockTransport, list[httpx2.Request]]:
        requests_seen: list[httpx2.Request] = []
        state = {"failures": 0}

        async def handler(request: httpx2.Request) -> httpx2.Response:
            requests_seen.append(request)
            if state["failures"] < fail_first_n:
                state["failures"] += 1
                if transport_error:
                    raise httpx2.ConnectError("transient network error", request=request)
                return httpx2.Response(fail_status, json={"detail": "busy"})

            path = request.url.path
            if path == "/checkpoints":
                app_id = request.url.params.get("app_id")
                ledger_id = request.url.params.get("ledger_id")
                limit = int(request.url.params.get("limit", "100"))
                if page_limit is not None:
                    limit = min(limit, page_limit)
                offset = int(request.url.params.get("offset", "0"))
                page = await self.receiver.list_cursors(
                    app_id=app_id, ledger_id=ledger_id, limit=limit, offset=offset
                )
                if lag_cursor_by_one:
                    lagged_items = []
                    for cur in page.items:
                        if cur.status != "halted" and cur.last_version > 1:
                            prev = await self.receiver.get_checkpoint(
                                cur.app_id, cur.ledger_id, cur.stream_key, cur.last_version - 1
                            )
                            if prev is not None:
                                lagged_items.append(
                                    cur.model_copy(
                                        update={
                                            "last_version": prev.entry.version,
                                            "last_entry_hash": prev.entry_hash,
                                            "last_checkpoint_hash": prev.checkpoint_hash,
                                        }
                                    )
                                )
                                continue
                        lagged_items.append(cur)
                    page = page.model_copy(update={"items": lagged_items})
                return httpx2.Response(200, json=page.model_dump(mode="json"))

            if path == "/incidents":
                params = request.url.params
                halted_raw = params.get("halted")
                halted = None if halted_raw is None else halted_raw == "true"
                inc_page = await self.receiver.list_incidents(
                    app_id=params.get("app_id"),
                    ledger_id=params.get("ledger_id"),
                    stream_key=params.get("stream_key"),
                    halted=halted,
                    limit=int(params.get("limit", "100")),
                    offset=int(params.get("offset", "0")),
                    cursor=params.get("cursor"),
                )
                return httpx2.Response(200, json=inc_page.model_dump(mode="json"))

            parts = [p for p in path.split("/") if p]
            if len(parts) == 4 and parts[0] == "checkpoints":
                cur = await self.receiver.get_cursor(parts[1], parts[2], parts[3])
                if cur is None:
                    return httpx2.Response(404, json={"detail": "not found"})
                return httpx2.Response(200, json=cur.model_dump(mode="json"))
            if len(parts) == 5 and parts[0] == "checkpoints":
                cp = await self.receiver.get_checkpoint(parts[1], parts[2], parts[3], int(parts[4]))
                if cp is None:
                    return httpx2.Response(404, json={"detail": "not found"})
                return httpx2.Response(200, json=cp.model_dump(mode="json"))
            return httpx2.Response(404, json={"detail": "unknown"})

        return httpx2.MockTransport(handler), requests_seen

    async def test_offline_restore_reports_sparse_history_without_point_reads(self) -> None:
        for step in range(1, 4):
            await self.orders.append({"step": step}, actor="a", notes="test", stream_key="s1")
        await self._flush_to_receiver()
        cp1 = await self.cp_storage.get_checkpoint("app1", "orders", "s1", 1)
        cp3 = await self.cp_storage.get_checkpoint("app1", "orders", "s1", 3)
        assert cp1 is not None and cp3 is not None
        path = self.root / "sparse.jsonl"
        path.write_text(f"{cp1.model_dump_json()}\n{cp3.model_dump_json()}\n", encoding="utf-8")
        reader = FileWormReader(path)
        target = InMemoryLedgerStorage()
        reconciler = Reconciler(
            app_id="app1", producer_storage=target, worm_reader=reader, key_resolver=self.resolver
        )
        inspection = await reconciler.inspect("orders", "s1")
        report = await reconciler.restore(["orders"])
        self.assertIn("v3:version_gap:expected_2_got_3", inspection.report.worm_tamper_reasons)
        outcome = report.ledgers[0].streams[0]
        self.assertEqual(outcome.status, "tampered")
        self.assertEqual(outcome.reasons, ["missing_worm_checkpoint:v2"])
        self.assertIsNone(await target.get_latest("orders", "s1"))

    async def test_point_reader_reconciliation_stops_at_probe_budget(self) -> None:
        for step in range(1, 4):
            await self.orders.append({"step": step}, actor="a", notes="test", stream_key="s1")
        await self._flush_to_receiver()
        transport, seen = self._make_receiver_transport(lag_cursor_by_one=False)
        async with CheckpointReceiverClient("http://receiver.local", transport=transport) as reader:
            reconciler = Reconciler(
                app_id="app1",
                producer_storage=self.prod_storage,
                worm_reader=reader,
                key_resolver=self.resolver,
            )
            with patch("dapr_ledger.worm.MAX_WORM_PROBES", 1):
                with self.assertRaisesRegex(StorageUnavailableError, "checkpoint probe limit"):
                    await reconciler.inspect("orders", "s1")
        self.assertEqual(
            [r.url.path for r in seen if r.url.path.startswith("/checkpoints/app1/orders/s1/")],
            ["/checkpoints/app1/orders/s1/3"],
        )

    async def test_receiver_checkpoint_must_match_requested_identity(self) -> None:
        await self.orders.append({"step": 1}, actor="a", notes="test", stream_key="s1")
        await self._flush_to_receiver()
        cp = await self.cp_storage.get_checkpoint("app1", "orders", "s1", 1)
        assert cp is not None
        for field, value in (
            ("app_id", "other"),
            ("ledger_id", "other"),
            ("stream_key", "other"),
            ("version", 2),
        ):
            with self.subTest(field=field):
                data = cp.model_dump(mode="json")
                data["entry"][field] = value

                def handler(_request: httpx2.Request, body=data) -> httpx2.Response:
                    return httpx2.Response(200, json=body)

                async with CheckpointReceiverClient(
                    "http://receiver.local", transport=httpx2.MockTransport(handler)
                ) as reader:
                    with self.assertRaisesRegex(StorageUnavailableError, "checkpoint identity"):
                        await reader.get_checkpoint("app1", "orders", "s1", 1)

    async def test_point_reader_rejects_invalid_bounds_and_lookup_identity(self) -> None:
        await self.orders.append({"step": 1}, actor="a", notes="test", stream_key="s1")
        await self._flush_to_receiver()
        cp = await self.cp_storage.get_checkpoint("app1", "orders", "s1", 1)
        assert cp is not None
        reconciler = Reconciler(
            app_id="app1",
            producer_storage=self.prod_storage,
            worm_reader=self.cp_storage,
            key_resolver=self.resolver,
        )
        bad_bounds = cp.model_copy(update={"start_version": 2})
        with patch.object(self.cp_storage, "get_latest_checkpoint", return_value=bad_bounds):
            with self.assertRaisesRegex(StorageUnavailableError, "checkpoint bounds"):
                await reconciler.inspect("orders", "s1")

        wrong_entry = cp.entry.model_copy(update={"version": 2})
        wrong_cp = cp.model_copy(update={"entry": wrong_entry})
        with (
            patch.object(self.cp_storage, "get_latest_checkpoint", return_value=None),
            patch.object(self.cp_storage, "get_checkpoint", return_value=wrong_cp),
        ):
            with self.assertRaisesRegex(StorageUnavailableError, "checkpoint identity"):
                await reconciler.inspect("orders", "s1")

    async def test_restore_crash_idempotency_outbox_and_concurrent_write(self) -> None:
        await self.orders.append({"step": 1}, actor="a", notes="v1", stream_key="s1")
        await self.orders.append({"step": 2}, actor="a", notes="v2", stream_key="s1")
        await self._flush_to_receiver()
        cp1 = await self.cp_storage.get_checkpoint("app1", "orders", "s1", 1)
        cp2 = await self.cp_storage.get_checkpoint("app1", "orders", "s1", 2)
        assert cp1 is not None and cp2 is not None

        # Simulate interrupted restore where v1 was restored into DB but outbox pointer remained
        self.prod_storage.docs["orders"] = [
            d for d in self.prod_storage.docs["orders"] if d["version"] == 1
        ]
        conflict_ok = _ConcurrentConflictStorage(conflict_version=2)
        await conflict_ok.append_entry(
            "orders",
            (await self.prod_storage.get_history("orders", "s1"))[0],
        )
        res = await (
            await Reconciler(
                app_id="app1",
                producer_storage=conflict_ok,
                key_resolver=self.resolver,
            ).inspect("orders", "s1", worm_checkpoints=[cp1, cp2])
        ).restore()
        self.assertEqual(res.restored_versions, [2])
        self.assertEqual(await conflict_ok.list_unpublished("orders"), [])

        # ConcurrentWriteError with mismatched hash or missing row raises fork_detected
        for bad_hash in ("f" * 64, "MISSING"):
            conflict_bad = _ConcurrentConflictStorage(conflict_version=2, override_hash=bad_hash)
            conflict_bad.docs["orders"] = list(self.prod_storage.docs["orders"])
            with self.assertRaises(LedgerTamperedError) as ctx:
                await (
                    await Reconciler(
                        app_id="app1",
                        producer_storage=conflict_bad,
                        key_resolver=self.resolver,
                    ).inspect("orders", "s1", worm_checkpoints=[cp1, cp2])
                ).restore()
            self.assertIn("fork_detected:v2", ctx.exception.reasons)

    async def test_replay_ahead_and_reconcile_ledgers_verify_and_restore(self) -> None:
        await self.orders.append({"v": 1}, actor="a", notes="v1", stream_key="a1")
        await self.orders.append({"v": 2}, actor="a", notes="v2", stream_key="a1")
        await self.payments.append({"p": 1}, actor="a", notes="p1", stream_key="p1")
        idx = await self._flush_to_receiver()

        # Simulate broker losing acknowledged v3 on orders/a1 and v1 on brand-new stream orders/a2
        await self.orders.append({"v": 3}, actor="a", notes="v3", stream_key="a1")
        await self.orders.append({"v": 1}, actor="a", notes="v1", stream_key="a2")
        await self.prod_storage.mark_published("orders", "a1", 3)
        await self.prod_storage.mark_published("orders", "a2", 1)

        transport, _ = self._make_receiver_transport(lag_cursor_by_one=True)
        worm_reader = CheckpointReceiverClient("http://receiver.local", transport=transport)
        replay_pub = InMemoryEventPublisher()

        try:
            report = await Reconciler(
                app_id="app1",
                producer_storage=self.prod_storage,
                worm_reader=worm_reader,
                key_resolver=self.resolver,
                publisher=replay_pub,
                policy=self.policy,
            ).verify(["orders", "payments"])
            self.assertTrue(report.ok)
            self.assertEqual(len(replay_pub.events), 2)
            # Flush replayed events to receiver and confirm WORM catches up cleanly
            for ev in replay_pub.events:
                res = await self.receiver.handle_event(ev.model_dump(mode="json"))
                self.assertEqual(res.action, "SUCCESS")
            idx = len(self.pub.events)

            report_synced = await Reconciler(
                app_id="app1",
                producer_storage=self.prod_storage,
                worm_reader=worm_reader,
                key_resolver=self.resolver,
                publisher=replay_pub,
            ).verify(["orders", "payments"])
            self.assertTrue(report_synced.ok)
            self.assertEqual(report_synced.ledgers[0].streams[0].status, "in_sync")

            # Roll back orders/a1 completely -> verify fails closed (ok=False), restore heals it
            self.prod_storage.docs["orders"] = [
                d for d in self.prod_storage.docs["orders"] if d["stream_key"] != "a1"
            ]
            fail_report = await Reconciler(
                app_id="app1",
                producer_storage=self.prod_storage,
                worm_reader=worm_reader,
                key_resolver=self.resolver,
            ).verify(["orders"])
            self.assertFalse(fail_report.ok)
            self.assertEqual(fail_report.ledgers[0].streams[0].status, "rollback_detected")

            restore_report = await Reconciler(
                app_id="app1",
                producer_storage=self.prod_storage,
                worm_reader=worm_reader,
                key_resolver=self.resolver,
                publisher=replay_pub,
            ).restore(["orders"])
            self.assertTrue(restore_report.ok)
            self.assertEqual(restore_report.ledgers[0].streams[0].status, "restored")
            self.assertEqual(restore_report.ledgers[0].streams[0].restored_versions, [1, 2, 3])
            restored_latest = await self.orders.get_latest("a1")
            self.assertIsNotNone(restored_latest)
            self.assertEqual(restored_latest.version, 3)  # type: ignore[union-attr]

            # Halt orders/a2 via fork -> both verify and restore fail closed
            self.prod_storage.docs["orders"] = [
                d for d in self.prod_storage.docs["orders"] if d["stream_key"] != "a2"
            ]
            self.prod_storage.pub_cursors.pop(("orders", "a2"), None)
            fork_ledger = Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=self.prod_storage,
                signer=self.signer,
                publisher=self.pub,
                key_resolver=self.resolver,
            )
            await fork_ledger.append({"v": 999}, actor="mallory", notes="fork", stream_key="a2")
            await fork_ledger.flush()
            fork_res = await self.receiver.handle_event(
                self.pub.events[idx].model_dump(mode="json")
            )
            self.assertEqual(fork_res.action, "DROP")

            halted_verify = await Reconciler(
                app_id="app1",
                producer_storage=self.prod_storage,
                worm_reader=worm_reader,
                key_resolver=self.resolver,
            ).verify(["orders"], stream_keys=["a2"])
            self.assertFalse(halted_verify.ok)
            self.assertEqual(halted_verify.ledgers[0].streams[0].status, "halted")

            halted_restore = await Reconciler(
                app_id="app1",
                producer_storage=self.prod_storage,
                worm_reader=worm_reader,
                key_resolver=self.resolver,
            ).restore(["orders"], stream_keys=["a2"])
            self.assertFalse(halted_restore.ok)
            self.assertEqual(halted_restore.ledgers[0].streams[0].status, "halted")
        finally:
            await worm_reader.close()

    async def test_replay_ahead_and_verify_edge_cases(self) -> None:
        # verify/restore without a WormReader supporting stream discovery raises ValueError
        with self.assertRaisesRegex(ValueError, "stream discovery"):
            await Reconciler(
                app_id="app1",
                producer_storage=self.prod_storage,
                key_resolver=self.resolver,
            ).verify(["orders"])

        # Empty ledger stream in verify mode
        transport, _ = self._make_receiver_transport()
        worm_reader = CheckpointReceiverClient("http://receiver.local", transport=transport)
        try:
            empty_rep = await Reconciler(
                app_id="app1",
                producer_storage=self.prod_storage,
                worm_reader=worm_reader,
                key_resolver=self.resolver,
            ).verify(["orders"], stream_keys=["missing"])
            self.assertTrue(empty_rep.ok)
            self.assertEqual(empty_rep.ledgers[0].streams[0].status, "empty")
        finally:
            await worm_reader.close()

        # Pin enforcement in replay_ahead
        await self.orders.append({"v": 1}, actor="a", notes="v1", stream_key="pin")
        pin_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])},
                expected_start_versions={"app1/orders/pin": 5},
            )
        )
        pin_rec = await Reconciler(
            app_id="app1",
            producer_storage=self.prod_storage,
            key_resolver=self.resolver,
            policy=pin_policy,
        ).inspect("orders", "pin", worm_checkpoints=[])
        with self.assertRaises(LedgerTamperedError):
            await pin_rec.replay_ahead(dry_run=True)

    async def test_receiver_http_reader_auth_pagination_and_retries(self) -> None:
        await self.orders.append({"v": 1}, actor="a", notes="v1", stream_key="s1")
        await self.orders.append({"v": 1}, actor="a", notes="v1", stream_key="s2")
        await self._flush_to_receiver()

        # 1. Entra token cache/refresh, 2-page pagination, and transient 503 retries
        now = {"t": 1000.0}
        cred = _FakeCredential([("tok-1", 1200.0), ("tok-2", 1500.0)])
        transport, seen = self._make_receiver_transport(fail_first_n=2, page_limit=1)
        reader = CheckpointReceiverClient(
            "http://receiver.local",
            entra_scope="api://receiver/.default",
            credential=cred,
            clock=lambda: now["t"],
            sleep=lambda _: self._noop(),
            transport=transport,
        )
        cursors = await reader.list_stream_cursors("app1", "orders")
        self.assertEqual([c.stream_key for c in cursors], ["s1", "s2"])
        self.assertEqual(cred.calls, 1)
        self.assertEqual(seen[0].headers["authorization"], "Bearer tok-1")

        # Advance clock past expiry-60s -> token refreshes
        now["t"] = 1150.0
        cur, _ = await reader.get_cursor("app1", "orders", "s1")
        self.assertIsNotNone(cur)
        self.assertEqual(cred.calls, 2)
        self.assertEqual(seen[-1].headers["authorization"], "Bearer tok-2")
        await reader.close()

        # 2. Static bearer token + TransportError exhaustion raises StorageUnavailableError
        t_err, seen_b = self._make_receiver_transport(fail_first_n=5, transport_error=True)
        r_bearer = CheckpointReceiverClient(
            "http://receiver.local",
            bearer_token="static-jwt",
            max_retries=2,
            sleep=lambda _: self._noop(),
            transport=t_err,
        )
        with self.assertRaises(StorageUnavailableError):
            await r_bearer.list_stream_cursors("app1", "orders")
        self.assertEqual(seen_b[0].headers["authorization"], "Bearer static-jwt")
        await r_bearer.close()

        # 3. Dev X-Actor / X-Roles headers + HTTP 401 fail-closed
        t_401, seen_dev = self._make_receiver_transport(fail_first_n=1, fail_status=401)
        r_dev = CheckpointReceiverClient(
            "http://receiver.local",
            actor="ops-gate",
            roles="Ledger.Reader",
            transport=t_401,
        )
        with self.assertRaises(StorageUnavailableError):
            await r_dev.list_stream_cursors("app1", "orders")
        self.assertEqual(seen_dev[0].headers["x-actor"], "ops-gate")
        self.assertEqual(seen_dev[0].headers["x-roles"], "Ledger.Reader")
        await r_dev.close()

    async def _noop(self) -> None:
        return None

    async def test_jsonl_and_azure_worm_readers_double_loss_recovery(self) -> None:
        await self.orders.append({"v": 1}, actor="a", notes="v1", stream_key="dl")
        await self.orders.append({"v": 2}, actor="a", notes="v2", stream_key="dl")
        await self._flush_to_receiver()

        cp1 = await self.cp_storage.get_checkpoint("app1", "orders", "dl", 1)
        cp2 = await self.cp_storage.get_checkpoint("app1", "orders", "dl", 2)
        assert cp1 is not None and cp2 is not None

        # Wipe BOTH producer DB and receiver cursors, keeping only JSONL and Azure WORM blobs
        self.prod_storage.docs["orders"] = []
        cp_file = self.root / "checkpoints.jsonl"
        cp_file.write_text(
            cp1.model_dump_json() + "\n" + cp2.model_dump_json() + "\n",
            encoding="utf-8",
        )
        jsonl_reader = FileWormReader(cp_file)
        rep_jsonl = await Reconciler(
            app_id="app1",
            producer_storage=self.prod_storage,
            worm_reader=jsonl_reader,
            key_resolver=self.resolver,
        ).restore(["orders"])
        self.assertTrue(rep_jsonl.ok)
        self.assertEqual(rep_jsonl.ledgers[0].streams[0].restored_versions, [1, 2])
        await jsonl_reader.close()

        # AzureBlobWormReader double-loss recovery + path mismatch check
        self.prod_storage.docs["orders"] = []
        fake_blobs = _FakeBlobServiceClient(
            {
                "checkpoints": {
                    checkpoint_blob_name("app1", "orders", "dl", 1): cp1.model_dump_json().encode(),
                    checkpoint_blob_name("app1", "orders", "dl", 2): cp2.model_dump_json().encode(),
                },
                "incidents": {},
            }
        )
        az_reader = AzureBlobWormReader(blob_service_client=fake_blobs)
        rep_az = await Reconciler(
            app_id="app1",
            producer_storage=self.prod_storage,
            worm_reader=az_reader,
            key_resolver=self.resolver,
        ).restore(["orders"])
        self.assertTrue(rep_az.ok)
        self.assertEqual(rep_az.ledgers[0].streams[0].restored_versions, [1, 2])
        await az_reader.close()

        bad_blobs = _FakeBlobServiceClient(
            {
                "checkpoints": {"app1/orders/dl/9999999999.json": cp1.model_dump_json().encode()},
                "incidents": {},
            }
        )
        bad_az = AzureBlobWormReader(blob_service_client=bad_blobs)
        with self.assertRaises(LedgerTamperedError):
            await bad_az.load_stream("app1", "orders", "dl")
        await bad_az.close()

    async def test_dapr_sidecar_wait_and_shutdown(self) -> None:
        calls: list[tuple[str, str, str | None]] = []

        async def handler(request: httpx2.Request) -> httpx2.Response:
            calls.append((request.method, request.url.path, request.headers.get("dapr-api-token")))
            if request.url.path == "/v1.0/healthz/outbound":
                if len(calls) < 2:
                    return httpx2.Response(503)
                return httpx2.Response(204)
            if request.url.path == "/v1.0/shutdown":
                return httpx2.Response(204)
            return httpx2.Response(404)

        transport = httpx2.MockTransport(handler)
        async with DaprHttpClient(
            dapr_http_url="http://127.0.0.1:3500",
            api_token="tok-1",
            transport=transport,
        ) as http:
            await http.wait_for_healthz(
                timeout_seconds=5.0,
                poll_interval_seconds=0.0,
                sleep=lambda _: self._noop(),
            )
            self.assertTrue(await http.shutdown())
        self.assertEqual(calls[0], ("GET", "/v1.0/healthz/outbound", "tok-1"))
        self.assertEqual(calls[-1], ("POST", "/v1.0/shutdown", "tok-1"))

        async def always_503(request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(503)

        async with DaprHttpClient(
            dapr_http_url="http://127.0.0.1:3500",
            transport=httpx2.MockTransport(always_503),
        ) as http_503:
            with self.assertRaises(StorageUnavailableError):
                await http_503.wait_for_healthz(
                    timeout_seconds=0.001,
                    poll_interval_seconds=0.0,
                    sleep=lambda _: self._noop(),
                )
            self.assertFalse(await http_503.shutdown())

    async def test_config_open_resources_and_cli_exit_codes(self) -> None:
        # 1. Auto-detect postgres & mongo with runtime-safe auto_create_*=False
        pg_cfg = ReconcileGateConfig.from_env_and_args(
            [],
            environ={
                "DAPR_APP_ID": "app1",
                "LEDGER_IDS": "orders,payments",
                "POSTGRES_DSN": "postgresql://ledger_app@localhost:5432/db",
                "LOCAL_PUBLIC_KEY_PATH": str(self.pub_dir),
            },
        )
        self.assertIsInstance(pg_cfg.storage, PostgresStorageSpec)
        self.assertIsNone(pg_cfg.dapr)
        self.assertFalse(pg_cfg.storage.auto_create_tables)
        async with open_gate_resources(pg_cfg) as res:
            self.assertEqual(type(res.storage).__name__, "PostgresLedgerStorage")
            self.assertIsNone(res.publisher)
            self.assertIsInstance(res.worm_reader, CheckpointReceiverClient)

        # Fake mongo client factory for mongo config test without requiring pymongo wheel
        class _FakeClient:
            def __init__(self, uri: str) -> None:
                self.uri = uri

            def __getitem__(self, name: str) -> Any:
                return types.SimpleNamespace(name=name)

            async def close(self) -> None:
                return None

        mongo_cfg = ReconcileGateConfig.from_env_and_args(
            [],
            environ={
                "DAPR_APP_ID": "app1",
                "LEDGER_ID": "orders",
                "MONGO_URI": "mongodb://localhost:27017",
                "MONGO_DB": "ledger_db",
                "SIGNING_KEY_PATH": str(self.root / "key.pem"),
            },
        )
        self.assertIsInstance(mongo_cfg.storage, MongoStorageSpec)
        self.assertFalse(mongo_cfg.storage.auto_create_indexes)
        async with open_gate_resources(
            mongo_cfg, transports=GateTransports(mongo_client_factory=_FakeClient)
        ) as res:
            self.assertEqual(type(res.storage).__name__, "MongoLedgerStorage")
            self.assertIsNone(res.publisher)

        # 2. End-to-end async_main & main() exit codes (0, 2, 1) with JSONL WORM + InMemory storage
        await self.orders.append({"v": 1}, actor="a", notes="v1", stream_key="cli1")
        await self._flush_to_receiver()
        cp1 = await self.cp_storage.get_checkpoint("app1", "orders", "cli1", 1)
        assert cp1 is not None
        cp_file = self.root / "cli_checkpoints.jsonl"
        cp_file.write_text(cp1.model_dump_json() + "\n", encoding="utf-8")

        @contextlib.asynccontextmanager
        async def _fake_open(_cfg: ReconcileGateConfig):
            reader = FileWormReader(cp_file)
            yield GateResources(
                storage=self.prod_storage,
                publisher=self.pub,
                worm_reader=reader,
                key_resolver=self.resolver,
                policy=self.policy,
                watermark_store=None,
            )

        code_ok, payload_ok = await async_main(
            [
                "--app-id",
                "app1",
                "--ledger-id",
                "orders",
                "--worm-source",
                "jsonl",
                "--worm-jsonl",
                str(cp_file),
                "--public-key-path",
                str(self.pub_dir),
                "--json",
            ],
            open_resources=_fake_open,
        )
        self.assertEqual(code_ok, 0)
        self.assertTrue(payload_ok["ok"])

        # Wipe DB -> verify exits 2, restore exits 0
        self.prod_storage.docs["orders"] = []
        code_fail, _ = await async_main(
            [
                "--app-id",
                "app1",
                "--ledger-id",
                "orders",
                "--worm-source",
                "jsonl",
                "--worm-jsonl",
                str(cp_file),
                "--public-key-path",
                str(self.pub_dir),
            ],
            open_resources=_fake_open,
        )
        self.assertEqual(code_fail, 2)

        code_res, res_payload = await async_main(
            [
                "--app-id",
                "app1",
                "--ledger-id",
                "orders",
                "--restore",
                "--worm-source",
                "jsonl",
                "--worm-jsonl",
                str(cp_file),
                "--public-key-path",
                str(self.pub_dir),
            ],
            open_resources=_fake_open,
        )
        self.assertEqual(code_res, 0)
        self.assertEqual(res_payload["ledgers"][0]["streams"][0]["restored_versions"], [1])

        # Config error -> main() returns 1 and writes JSON error payload to stdout
        err_stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            patch.dict("os.environ", {}, clear=True),
            contextlib.redirect_stdout(err_stdout_buf),
            contextlib.redirect_stderr(stderr_buf),
        ):
            rc = await asyncio.to_thread(main, ["--json"])
        self.assertEqual(rc, 1)
        err_payload = json.loads(err_stdout_buf.getvalue())
        self.assertFalse(err_payload["ok"])
        self.assertEqual(err_payload["error"], "ValueError")
        self.assertIn("app_id is required", err_payload["detail"])
        out_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf):
            rc_ok = await asyncio.to_thread(
                lambda: main(
                    [
                        "--app-id",
                        "app1",
                        "--ledger-id",
                        "orders",
                        "--worm-source",
                        "jsonl",
                        "--worm-jsonl",
                        str(cp_file),
                        "--public-key-path",
                        str(self.pub_dir),
                        "--json",
                    ],
                    open_resources=_fake_open,
                )
            )
        self.assertEqual(rc_ok, 0)
        self.assertTrue(json.loads(out_buf.getvalue())["ok"])

    async def test_reconcile_gate_additional_branch_coverage(self) -> None:
        from dapr_ledger._internal import close_resource
        from dapr_ledger.models import SecurityIncident
        from dapr_ledger.receiver_client import _require_default_azure_credential
        from dapr_ledger.reconcile_io import _require_async_mongo_client
        from dapr_ledger.storage import extract_stored_head

        # 1. close_resource & ImportError helpers
        await close_resource(None)
        closed_flag = {"a": False}

        class _AsyncCloseable:
            async def aclose(self) -> None:
                closed_flag["a"] = True

        await close_resource(_AsyncCloseable())
        self.assertTrue(closed_flag["a"])

        with patch.dict(sys.modules, {"azure.identity.aio": None}):
            with self.assertRaises(ImportError):
                _require_default_azure_credential()
        with patch.dict(sys.modules, {"pymongo": None}):
            with self.assertRaises(ImportError):
                _require_async_mongo_client()

        # 2. extract_stored_head, replay_ahead anchor/tamper, _verify_stream_gate
        self.assertIsNone(extract_stored_head(None))
        with self.assertRaises(ValueError):
            extract_stored_head({"version": 0, "entry_hash": "x"})
        with self.assertRaises(ValueError):
            extract_stored_head({"version": 1, "entry_hash": ""})

        await self.orders.append({"v": 1}, actor="a", notes="v1", stream_key="br1")
        await self.orders.append({"v": 2}, actor="a", notes="v2", stream_key="br1")
        await self._flush_to_receiver()

        cp1 = await self.cp_storage.get_checkpoint("app1", "orders", "br1", 1)
        cp2 = await self.cp_storage.get_checkpoint("app1", "orders", "br1", 2)
        assert cp1 is not None and cp2 is not None

        self.assertEqual(
            await (
                await Reconciler(
                    app_id="app1",
                    producer_storage=self.prod_storage,
                    key_resolver=self.resolver,
                ).inspect("orders", "empty_stream", worm_checkpoints=[])
            ).replay_ahead(),
            [],
        )
        with self.assertRaises(LedgerTamperedError):
            await (
                await Reconciler(
                    app_id="app1",
                    producer_storage=self.prod_storage,
                    key_resolver=self.resolver,
                ).inspect("orders", "empty_stream", worm_checkpoints=[cp1])
            ).replay_ahead()

        # Tamper v2 in DB while WORM is at v2 -> verify reports fork_detected; at v1 -> tampered
        orig_docs = list(self.prod_storage.docs["orders"])
        bad_doc = dict(orig_docs[1], entry_hash="f" * 64)
        self.prod_storage.docs["orders"] = [orig_docs[0], bad_doc]
        transport, _ = self._make_receiver_transport()
        reader = CheckpointReceiverClient("http://receiver.local", transport=transport)
        try:
            rep_fork = await Reconciler(
                app_id="app1",
                producer_storage=self.prod_storage,
                worm_reader=reader,
                key_resolver=self.resolver,
            ).verify(["orders"], stream_keys=["br1"])
            self.assertFalse(rep_fork.ok)
            self.assertEqual(rep_fork.ledgers[0].streams[0].status, "fork_detected")

            # Corrupt latest head version
            self.prod_storage.docs["orders"] = [{"stream_key": "br1", "version": 0}]
            rep_corrupt = await Reconciler(
                app_id="app1",
                producer_storage=self.prod_storage,
                worm_reader=reader,
                key_resolver=self.resolver,
            ).verify(["orders"], stream_keys=["br1"])
            self.assertFalse(rep_corrupt.ok)
            self.assertEqual(rep_corrupt.ledgers[0].streams[0].status, "tampered")
        finally:
            await reader.close()

        # 3. Restore mode edge cases: missing_worm_checkpoint and tampered
        self.prod_storage.docs["orders"] = orig_docs
        cp_gap_file = self.root / "gap.jsonl"
        cp_gap_file.write_text(cp2.model_dump_json() + "\n", encoding="utf-8")
        gap_reader = FileWormReader(cp_gap_file)
        rep_gap = await Reconciler(
            app_id="app1",
            producer_storage=self.prod_storage,
            worm_reader=gap_reader,
            key_resolver=self.resolver,
        ).restore(["orders"], stream_keys=["br1"])
        self.assertFalse(rep_gap.ok)
        self.assertEqual(rep_gap.ledgers[0].streams[0].status, "tampered")

        # 4. ReceiverHttpWormReader: get_latest_checkpoint, get_halt, invalid JSON
        t_ok, _ = self._make_receiver_transport()
        r_ok = CheckpointReceiverClient("http://receiver.local", transport=t_ok)
        self.assertIsNone(await r_ok.get_latest_checkpoint("app1", "orders", "br1"))
        self.assertIsNone(await r_ok.get_halt("app1", "orders", "br1"))
        await r_ok.close()

        async def bad_json_handler(_req: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(200, content=b"not-json")

        r_bad_json = CheckpointReceiverClient(
            "http://receiver.local", transport=httpx2.MockTransport(bad_json_handler)
        )
        with self.assertRaises(StorageUnavailableError):
            await r_bad_json.get_cursor("app1", "orders", "br1")
        await r_bad_json.close()

        # 5. FileWormReader & AzureBlobWormReader: incidents, missing/corrupt files
        with self.assertRaises(FileNotFoundError):
            await FileWormReader(self.root / "nope.jsonl").discover_streams("app1", "orders")
        bad_jsonl = self.root / "bad.jsonl"
        bad_jsonl.write_text("{bad\n", encoding="utf-8")
        with self.assertRaises(LedgerTamperedError):
            await FileWormReader(bad_jsonl).discover_streams("app1", "orders")

        inc_file = self.root / "incidents.jsonl"
        halt_inc = SecurityIncident(
            incident_id="inc-1",
            detected_at="2026-12-17T00:00:00Z",
            reason="fork_detected:v1",
            app_id="app1",
            ledger_id="orders",
            stream_key="br1",
            version=1,
            halted=True,
            raw_event={},
        )
        inc_file.write_text(halt_inc.model_dump_json() + "\n", encoding="utf-8")
        cp_ok_file = self.root / "checkpoints.jsonl"
        cp_ok_file.write_text(cp1.model_dump_json() + "\n", encoding="utf-8")
        jr = FileWormReader(cp_ok_file, incidents_path=inc_file)
        jr_loaded = await jr.load_stream("app1", "orders", "br1")
        self.assertEqual(len(jr_loaded.records), 1)
        self.assertIsNone(jr_loaded.cursor)
        self.assertIsNotNone(await jr.get_halt("app1", "orders", "br1"))

        az_halt = AzureBlobWormReader(
            blob_service_client=_FakeBlobServiceClient(
                {
                    "checkpoints": {
                        checkpoint_blob_name("app1", "orders", "br1", 1): (
                            cp1.model_dump_json().encode()
                        )
                    },
                    "incidents": {
                        "halts/app1/orders/br1.json": halt_inc.model_dump_json().encode()
                    },
                }
            )
        )
        az_loaded = await az_halt.load_stream("app1", "orders", "br1")
        self.assertEqual(len(az_loaded.records), 1)
        self.assertIsNone(az_loaded.cursor)
        self.assertIsNotNone(await az_halt.get_halt("app1", "orders", "br1"))

        # 6. Dapr sidecar wait timeout <= 0 and shutdown transport error
        async with DaprHttpClient(dapr_http_url="http://127.0.0.1:3500") as http_zero:
            await http_zero.wait_for_healthz(timeout_seconds=0.0)

        async def boom(_req: httpx2.Request) -> httpx2.Response:
            raise httpx2.ConnectError("down", request=_req)

        async with DaprHttpClient(
            dapr_http_url="http://127.0.0.1:3500",
            transport=httpx2.MockTransport(boom),
        ) as http_boom:
            self.assertFalse(await http_boom.shutdown())

        # 7. Config validation errors, text main(), and open_gate_resources dapr/azure/shutdown
        for bad_env in (
            {"DAPR_APP_ID": "app1"},
            {"DAPR_APP_ID": "app1", "LEDGER_ID": "o", "RECONCILE_MODE": "bad"},
            {"DAPR_APP_ID": "app1", "LEDGER_ID": "o", "LEDGER_STORAGE_BACKEND": "bad"},
            {"DAPR_APP_ID": "app1", "LEDGER_ID": "o", "DAPR_WAIT_TIMEOUT_SECONDS": "-1"},
            {"DAPR_APP_ID": "app1", "LEDGER_ID": "o", "WORM_SOURCE": "bad"},
            {"DAPR_APP_ID": "app1", "LEDGER_ID": "o", "KEY_RESOLVER_BACKEND": "bad"},
        ):
            with self.assertRaises(ValueError):
                ReconcileGateConfig.from_env_and_args([], environ=bad_env)

        dapr_cfg = ReconcileGateConfig.from_env_and_args(
            [],
            environ={
                "DAPR_APP_ID": "app1",
                "LEDGER_ID": "orders",
                "DAPR_HTTP_URL": "http://127.0.0.1:3500",
                "DAPR_SHUTDOWN_ON_EXIT": "true",
                "WORM_SOURCE": "azure",
                "AZURE_STORAGE_ACCOUNT_URL": "https://acct.blob.core.windows.net",
                "KEY_VAULT_ALLOWED_HOSTS": "vault.vault.azure.net",
                "ALLOWLIST_JSON": json.dumps(
                    {"apps": {"app1": {"ledgers": ["orders"], "key_ids": [self.signer.key_id]}}}
                ),
            },
        )
        self.assertIsInstance(dapr_cfg.dapr, DaprSidecarSpec)
        sidecar = _FakeDaprSidecar("statestore")
        async with open_gate_resources(
            dapr_cfg,
            transports=GateTransports(
                dapr=sidecar.transport(),
                blob_service_client=_FakeBlobServiceClient(),
                key_vault_client_factory=lambda _url: types.SimpleNamespace(),
            ),
        ) as res:
            self.assertEqual(type(res.storage).__name__, "DaprStateLedgerStorage")
            self.assertIsNotNone(res.publisher)
            assert res.publisher is not None
            self.assertIs(res.storage._http, res.publisher._http)
            self.assertIsNone(res.publisher.close_nowait())
            self.assertIsInstance(res.worm_reader, AzureBlobWormReader)
            self.assertIsNotNone(res.policy)
        self.assertEqual(sidecar.shutdown_count, 1)

        # Text output main() on success, exit 2 (tampered), exit 1 (error), and --help (SystemExit)
        ok_dir = self.root / "ok_worm"
        ok_dir.mkdir()
        cp_clean_file = ok_dir / "checkpoints.jsonl"
        cp_clean_file.write_text(cp1.model_dump_json() + "\n", encoding="utf-8")

        @contextlib.asynccontextmanager
        async def _fake_open_text(_cfg: ReconcileGateConfig):
            yield GateResources(
                storage=self.prod_storage,
                publisher=self.pub,
                worm_reader=FileWormReader(cp_clean_file),
                key_resolver=self.resolver,
                policy=None,
                watermark_store=None,
            )

        self.prod_storage.docs["orders"] = [orig_docs[0]]
        out_txt = io.StringIO()
        err_txt = io.StringIO()
        with (
            contextlib.redirect_stdout(out_txt),
            contextlib.redirect_stderr(err_txt),
        ):
            rc_txt = await asyncio.to_thread(
                lambda: main(
                    [
                        "--app-id",
                        "app1",
                        "--ledger-id",
                        "orders",
                        "--worm-source",
                        "jsonl",
                        "--worm-jsonl",
                        str(cp_clean_file),
                        "--public-key-path",
                        str(self.pub_dir),
                    ],
                    open_resources=_fake_open_text,
                )
            )
            self.assertEqual(rc_txt, 0)
            self.assertIn("status=in_sync", out_txt.getvalue())

            rc_help = await asyncio.to_thread(main, ["--help"])
            self.assertEqual(rc_help, 0)

        with (
            patch.dict("os.environ", {}, clear=True),
            contextlib.redirect_stderr(err_txt),
        ):
            rc_err = await asyncio.to_thread(main, [])
            self.assertEqual(rc_err, 1)
            self.assertIn("ERROR ValueError:", err_txt.getvalue())

    async def test_reconcile_gate_error_and_restore_branches(self) -> None:
        # 1. _verify_stream_gate catches tampered tail (not fork_detected)
        await self.orders.append({"v": 1}, actor="a", notes="v1", stream_key="t1")
        await self._flush_to_receiver()
        await self.orders.append({"v": 2}, actor="a", notes="v2", stream_key="t1")
        # Tamper v2 payload in DB so verify_chain fails with entry_hash_mismatch
        docs = list(self.prod_storage.docs["orders"])
        tampered_v2 = dict(docs[-1], payload={"v": 999})
        self.prod_storage.docs["orders"] = [*docs[:-1], tampered_v2]

        t_ok, _ = self._make_receiver_transport()
        r_ok = CheckpointReceiverClient("http://receiver.local", transport=t_ok)
        try:
            rep_t = await Reconciler(
                app_id="app1",
                producer_storage=self.prod_storage,
                worm_reader=r_ok,
                key_resolver=self.resolver,
            ).verify(["orders"], stream_keys=["t1"])
            self.assertFalse(rep_t.ok)
            self.assertEqual(rep_t.ledgers[0].streams[0].status, "tampered")

            # 2. _restore_stream_gate tampered + retry_unpublished + cutover_new_epoch
            rep_res_t = await Reconciler(
                app_id="app1",
                producer_storage=self.prod_storage,
                worm_reader=r_ok,
                key_resolver=self.resolver,
            ).restore(["orders"], stream_keys=["t1"])
            self.assertFalse(rep_res_t.ok)
            self.assertEqual(rep_res_t.ledgers[0].streams[0].status, "tampered")

            # Fix v2 back -> restore mode replays producer_ahead via retry_unpublished
            self.prod_storage.docs["orders"] = docs
            rep_res_ahead = await Reconciler(
                app_id="app1",
                producer_storage=self.prod_storage,
                worm_reader=r_ok,
                key_resolver=self.resolver,
                publisher=self.pub,
            ).restore(["orders"], stream_keys=["t1"])
            self.assertTrue(rep_res_ahead.ok)
            self.assertEqual(rep_res_ahead.ledgers[0].streams[0].status, "producer_ahead")
            self.assertEqual(rep_res_ahead.ledgers[0].streams[0].replayed_versions, [2])
        finally:
            await r_ok.close()

        # 3. async_main catches LedgerTamperedError -> 2 and StorageUnavailableError -> 1
        @contextlib.asynccontextmanager
        async def _raise_tamper(_cfg: ReconcileGateConfig):
            raise LedgerTamperedError("s1", ["bad"])
            yield  # pragma: no cover

        @contextlib.asynccontextmanager
        async def _raise_unavail(_cfg: ReconcileGateConfig):
            raise StorageUnavailableError("down")
            yield  # pragma: no cover

        base_args = [
            "--app-id",
            "app1",
            "--ledger-id",
            "orders",
            "--public-key-path",
            str(self.pub_dir),
        ]
        c2, p2 = await async_main(base_args, open_resources=_raise_tamper)
        self.assertEqual(c2, 2)
        self.assertEqual(p2["error"], "LedgerTamperedError")
        c1, p1 = await async_main(base_args, open_resources=_raise_unavail)
        self.assertEqual(c1, 1)
        self.assertEqual(p1["error"], "StorageUnavailableError")

        # 4. ReceiverHttpWormReader lazy DefaultAzureCredential instantiation
        fake_az_id = types.ModuleType("azure.identity.aio")
        fake_cred = _FakeCredential([("lazy-tok", 9999999999.0)])
        fake_az_id.DefaultAzureCredential = lambda: fake_cred  # type: ignore[attr-defined]
        t_cred, seen_cred = self._make_receiver_transport()
        with patch.dict(sys.modules, {"azure.identity.aio": fake_az_id}):
            r_lazy = CheckpointReceiverClient(
                "http://receiver.local",
                entra_scope="api://rx/.default",
                transport=t_cred,
            )
            await r_lazy.list_stream_cursors("app1", "orders")
            self.assertEqual(seen_cred[0].headers["authorization"], "Bearer lazy-tok")
            await r_lazy.close()
            self.assertTrue(fake_cred.closed)

        # 5. FileWormReader corrupted incidents.jsonl & AzureBlobWormReader corrupted halt blob
        cp_valid = self.root / "cp_valid.jsonl"
        cp_valid.write_text("", encoding="utf-8")
        bad_inc = self.root / "bad_incidents.jsonl"
        bad_inc.write_text("{corrupt\n", encoding="utf-8")
        with self.assertRaises(LedgerTamperedError):
            await FileWormReader(cp_valid, incidents_path=bad_inc).discover_streams(
                "app1", "orders"
            )

        bad_halt_blobs = AzureBlobWormReader(
            blob_service_client=_FakeBlobServiceClient(
                {
                    "checkpoints": {},
                    "incidents": {"halts/app1/orders/s1.json": b"{corrupt"},
                }
            )
        )
        with self.assertRaises(LedgerTamperedError):
            await bad_halt_blobs.discover_streams("app1", "orders")

        # 6. Eager missing-config validation in ReconcileGateConfig.from_env_and_args
        for env_case in (
            {
                "DAPR_APP_ID": "app1",
                "LEDGER_ID": "orders",
                "LEDGER_STORAGE_BACKEND": "postgres",
                "LOCAL_PUBLIC_KEY_PATH": str(self.pub_dir),
            },
            {
                "DAPR_APP_ID": "app1",
                "LEDGER_ID": "orders",
                "LEDGER_STORAGE_BACKEND": "mongo",
                "LOCAL_PUBLIC_KEY_PATH": str(self.pub_dir),
            },
            {
                "DAPR_APP_ID": "app1",
                "LEDGER_ID": "orders",
                "LEDGER_STORAGE_BACKEND": "postgres",
                "POSTGRES_DSN": "postgresql://u@h/d",
                "WORM_SOURCE": "jsonl",
                "LOCAL_PUBLIC_KEY_PATH": str(self.pub_dir),
            },
            {
                "DAPR_APP_ID": "app1",
                "LEDGER_ID": "orders",
                "LEDGER_STORAGE_BACKEND": "postgres",
                "POSTGRES_DSN": "postgresql://u@h/d",
                "WORM_SOURCE": "azure",
                "LOCAL_PUBLIC_KEY_PATH": str(self.pub_dir),
            },
            {
                "DAPR_APP_ID": "app1",
                "LEDGER_ID": "orders",
                "LEDGER_STORAGE_BACKEND": "postgres",
                "POSTGRES_DSN": "postgresql://u@h/d",
            },
        ):
            with self.assertRaises(ValueError):
                ReconcileGateConfig.from_env_and_args([], environ=env_case)

    async def test_reconcile_gate_final_coverage_edges(self) -> None:
        from dapr_ledger.models import SecurityIncident
        from dapr_ledger.worm_state import EmptyStream, HaltedStream, WormStreamView

        # 1. WormStreamView.from_records with empty records + halt incident & empty records + None
        halt_only = SecurityIncident(
            incident_id="h-only",
            detected_at="2026-12-17T00:00:00Z",
            reason="halted_empty",
            app_id="app1",
            ledger_id="orders",
            stream_key="hs",
            version=1,
            halted=True,
            raw_event={},
        )
        self.assertIsInstance(
            WormStreamView.from_records("app1", "orders", "hs"),
            EmptyStream,
        )
        halted_state = WormStreamView.from_records("app1", "orders", "hs", halt=halt_only)
        self.assertIsInstance(halted_state, HaltedStream)
        assert isinstance(halted_state, HaltedStream)
        self.assertEqual(halted_state.cursor.status, "halted")

        # 2. JsonlWormReader blank lines, get_checkpoint, and _ensure_loaded cache hit
        await self.orders.append({"v": 1}, actor="a", notes="v1", stream_key="jl")
        await self._flush_to_receiver()
        cp1 = await self.cp_storage.get_checkpoint("app1", "orders", "jl", 1)
        assert cp1 is not None
        cp_blanks = self.root / "blanks_cp.jsonl"
        cp_blanks.write_text("\n" + cp1.model_dump_json() + "\n\n", encoding="utf-8")
        inc_blanks = self.root / "blanks_inc.jsonl"
        inc_blanks.write_text("\n" + halt_only.model_dump_json() + "\n", encoding="utf-8")
        jr = FileWormReader(cp_blanks, incidents_path=inc_blanks)
        jr_jl = await jr.load_stream("app1", "orders", "jl")
        self.assertEqual(len(jr_jl.records), 1)
        self.assertEqual(len((await jr.discover_streams("app1", "orders")).stream_keys), 2)

        # 3. AzureBlobWormReader load_stream & corrupted checkpoint blob
        az_ok = AzureBlobWormReader(
            blob_service_client=_FakeBlobServiceClient(
                {
                    "checkpoints": {
                        checkpoint_blob_name("app1", "orders", "jl", 1): (
                            cp1.model_dump_json().encode()
                        )
                    },
                    "incidents": {},
                }
            )
        )
        self.assertEqual(len((await az_ok.load_stream("app1", "orders", "jl")).records), 1)
        az_bad_cp = AzureBlobWormReader(
            blob_service_client=_FakeBlobServiceClient(
                {
                    "checkpoints": {checkpoint_blob_name("app1", "orders", "jl", 1): b"{bad"},
                    "incidents": {},
                }
            )
        )
        with self.assertRaises(LedgerTamperedError):
            await az_bad_cp.load_stream("app1", "orders", "jl")

        # 4. ReceiverHttpWormReader injected client, 404 cursor, halted cursor + /incidents 404
        halted_cur = halt_only.model_dump(mode="json")
        del halted_cur

        async def custom_rx(request: httpx2.Request) -> httpx2.Response:
            if request.url.path == "/checkpoints/app1/orders/missing":
                return httpx2.Response(404)
            if request.url.path == "/checkpoints/app1/orders/hs":
                return httpx2.Response(
                    200,
                    json={
                        "app_id": "app1",
                        "ledger_id": "orders",
                        "stream_key": "hs",
                        "start_version": 1,
                        "last_version": 1,
                        "last_entry_hash": "a" * 64,
                        "last_checkpoint_hash": "b" * 64,
                        "status": "halted",
                        "halted_reason": "fork_detected:v1",
                        "halted_at": "2026-12-17T00:00:00Z",
                        "updated_at": "2026-12-17T00:00:00Z",
                    },
                )
            if request.url.path == "/incidents":
                return httpx2.Response(404)
            if request.url.path == "/checkpoints":
                return httpx2.Response(
                    200,
                    json={
                        "items": [
                            {
                                "app_id": "app1",
                                "ledger_id": "orders",
                                "stream_key": "hs",
                                "start_version": 1,
                                "last_version": 1,
                                "last_entry_hash": "a" * 64,
                                "last_checkpoint_hash": "b" * 64,
                                "status": "halted",
                                "halted_reason": "fork_detected:v1",
                                "halted_at": "2026-12-17T00:00:00Z",
                                "updated_at": "2026-12-17T00:00:00Z",
                            }
                        ],
                        "total": 1,
                        "limit": 1000,
                        "offset": 0,
                        "has_more": False,
                    },
                )
            return httpx2.Response(404)

        injected = httpx2.AsyncClient(
            base_url="http://receiver.local", transport=httpx2.MockTransport(custom_rx)
        )
        rx = CheckpointReceiverClient("http://receiver.local", client=injected)
        self.assertEqual(await rx.get_cursor("app1", "orders", "missing"), (None, None))
        syn_halt = await rx.get_halt("app1", "orders", "hs")
        self.assertIsNotNone(syn_halt)
        self.assertEqual(syn_halt.incident_id, "cursor-halted")  # type: ignore[union-attr]
        listed = await rx.list_stream_cursors("app1", "orders")
        self.assertEqual(listed[0].status, "halted")
        await rx.close()
        await injected.aclose()

        # 5. wait_for_dapr_sidecar ConnectError then 200
        attempts = {"n": 0}

        async def flaky_sidecar(request: httpx2.Request) -> httpx2.Response:
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise httpx2.ConnectError("starting", request=request)
            return httpx2.Response(204)

        async with DaprHttpClient(
            dapr_http_url="http://127.0.0.1:3500",
            transport=httpx2.MockTransport(flaky_sidecar),
        ) as http_flaky:
            await http_flaky.wait_for_healthz(
                timeout_seconds=5.0,
                poll_interval_seconds=0.0,
                sleep=lambda _: self._noop(),
            )

        # 6. Restore mode when cutover_new_epoch is required (missing pre-worm prefix)
        await self.orders.append({"v": 1}, actor="a", notes="v1", stream_key="cut")
        await self.orders.append({"v": 2}, actor="a", notes="v2", stream_key="cut")
        await self._flush_to_receiver()
        cp_cut2 = await self.cp_storage.get_checkpoint("app1", "orders", "cut", 2)
        assert cp_cut2 is not None
        cp_cut2_pinned = cp_cut2.model_copy(
            update={
                "start_version": 2,
                "prev_checkpoint_hash": None,
                "checkpoint_hash": compute_checkpoint_hash(
                    entry_hash=cp_cut2.entry_hash,
                    prev_checkpoint_hash=None,
                    start_version=2,
                    key_id=cp_cut2.key_id,
                    algorithm=cp_cut2.algorithm,
                    signature=cp_cut2.signature,
                ),
            }
        )
        cut_file = self.root / "cut_cp.jsonl"
        cut_file.write_text(cp_cut2_pinned.model_dump_json() + "\n", encoding="utf-8")
        # Empty DB + WORM starts at v2 -> missing prefix -> cutover_new_epoch_required
        self.prod_storage.docs["orders"] = []
        rep_cut = await Reconciler(
            app_id="app1",
            producer_storage=self.prod_storage,
            worm_reader=FileWormReader(cut_file),
            key_resolver=self.resolver,
        ).restore(["orders"], stream_keys=["cut"])
        self.assertFalse(rep_cut.ok)
        self.assertIn("cutover_new_epoch_required", rep_cut.ledgers[0].streams[0].reasons)

        # 7. Prefix fork detection (worm_start_ver=2, producer v1 hash differs from cp2.prev_hash)
        fork_p_store = InMemoryLedgerStorage()
        fork_p_pub = InMemoryEventPublisher()
        fork_p_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=fork_p_store,
            publisher=fork_p_pub,
            signer=self.signer,
        )
        await fork_p_ledger.append(
            {"stream_key": "cut", "v": 1, "fork": True}, actor="a", notes="fork1"
        )
        rep_pfork = await Reconciler(
            app_id="app1",
            producer_storage=fork_p_store,
            worm_reader=FileWormReader(cut_file),
            key_resolver=self.resolver,
        ).restore(["orders"], stream_keys=["cut"])
        self.assertFalse(rep_pfork.ok)
        self.assertEqual(rep_pfork.ledgers[0].streams[0].status, "fork_detected")
        self.assertIn("fork_detected:v1", rep_pfork.ledgers[0].streams[0].reasons)

        # 8. Restore mode dry_run=True on an in_sync stream + policy-filtered replay_ahead
        clean_store = InMemoryLedgerStorage()
        clean_pub = InMemoryEventPublisher()
        clean_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=clean_store,
            publisher=clean_pub,
            signer=self.signer,
        )
        await clean_ledger.append({"stream_key": "sync1", "v": 1}, actor="a", notes="v1")
        await clean_ledger.flush()
        ev1 = clean_pub.events[0]
        await self.receiver.handle_event(ev1.model_dump(mode="json"))
        await clean_store.mark_published("orders", "sync1", 1)
        ok_worm = self.root / "sync_ok.jsonl"
        cp_s1 = await self.cp_storage.get_checkpoint("app1", "orders", "sync1", 1)
        assert cp_s1 is not None
        ok_worm.write_text(cp_s1.model_dump_json() + "\n", encoding="utf-8")
        rep_dry = await Reconciler(
            app_id="app1",
            producer_storage=clean_store,
            worm_reader=FileWormReader(ok_worm),
            key_resolver=self.resolver,
        ).restore(["orders"], dry_run=True, stream_keys=["sync1"])
        self.assertTrue(rep_dry.ok)
        self.assertEqual(rep_dry.ledgers[0].streams[0].status, "in_sync")

        allow_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "app1": AppAllowlistEntry(
                        ledgers=["orders"],
                        key_ids=[self.signer.key_id],
                    )
                }
            )
        )
        ahead_dry = await (
            await Reconciler(
                app_id="app1",
                producer_storage=clean_store,
                key_resolver=self.resolver,
                policy=allow_policy,
            ).inspect("orders", "sync1", worm_checkpoints=[])
        ).replay_ahead(dry_run=True)
        self.assertEqual(ahead_dry, [1])

        # 9. FileWormReader missing stream + ReceiverHttpWormReader 503 exhaustion
        j_empty = FileWormReader(ok_worm)
        self.assertEqual((await j_empty.load_stream("app1", "orders", "absent")).records, ())

        async def always_503(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(503)

        c503 = httpx2.AsyncClient(
            base_url="http://rx503.local", transport=httpx2.MockTransport(always_503)
        )
        rx503 = CheckpointReceiverClient(
            "http://rx503.local",
            client=c503,
            max_retries=2,
            retry_base_delay=0.0,
            sleep=lambda _: self._noop(),
        )
        with self.assertRaises(StorageUnavailableError):
            await rx503.get_cursor("app1", "orders", "s1")
        await rx503.close()
        await c503.aclose()

        # 10. open_gate_resources: worm_source=jsonl and cross-spec __post_init__ invariants
        cfg_jsonl = ReconcileGateConfig.from_env_and_args(
            [],
            environ={
                "APP_ID": "app1",
                "LEDGER_IDS": "orders",
                "WORM_SOURCE": "jsonl",
                "CHECKPOINT_WORM_FILE": str(ok_worm),
                "LEDGER_STORAGE_BACKEND": "dapr",
                "LOCAL_PUBLIC_KEY_PATH": str(self.pub_dir),
            },
        )
        sidecar_jsonl = _FakeDaprSidecar("statestore")
        async with open_gate_resources(
            cfg_jsonl, transports=GateTransports(dapr=sidecar_jsonl.transport())
        ) as res:
            self.assertIsInstance(res.worm_reader, FileWormReader)

        with self.assertRaisesRegex(ValueError, "requires ReconcileGateConfig.dapr"):
            dataclasses.replace(cfg_jsonl, dapr=None)

        # 11. CheckpointReceiverClient operator methods, validations, and O(log N) fast-forward
        with self.assertRaises(ValueError):
            CheckpointReceiverClient("http://receiver.local", incidents_limit=0)
        with self.assertRaises(ValueError):
            CheckpointReceiverClient("http://receiver.local", incidents_limit=True)

        def _ops_handler(req: httpx2.Request) -> httpx2.Response:
            if req.url.path == "/metrics":
                return httpx2.Response(
                    200,
                    json={
                        "total_streams": 1,
                        "active_streams": 1,
                        "halted_streams": 0,
                        "checkpoints_written": 0,
                        "duplicates_accepted": 0,
                        "gaps_deferred": 0,
                        "incidents_recorded": 0,
                    },
                )
            if req.url.path == "/incidents":
                params = req.url.params
                seen_inc_params.append(dict(params))
                return httpx2.Response(
                    200,
                    json={
                        "items": [halt_only.model_dump(mode="json")],
                        "total": 1,
                        "limit": int(params.get("limit", "100")),
                        "offset": int(params.get("offset", "0")),
                        "cursor": params.get("cursor"),
                        "next_cursor": None,
                        "has_more": False,
                    },
                )
            if req.url.path == "/checkpoints":
                return httpx2.Response(
                    200,
                    json={"items": [], "total": 0, "limit": 100, "offset": 0, "has_more": False},
                )
            return httpx2.Response(404)

        seen_inc_params: list[dict[str, str]] = []
        async with CheckpointReceiverClient(
            "http://receiver.local", transport=httpx2.MockTransport(_ops_handler)
        ) as cli:
            from dapr_ledger.storage import encode_incident_cursor

            self.assertEqual((await cli.get_metrics()).total_streams, 1)
            with self.assertRaises(ValueError):
                await cli.list_incidents(limit=0)
            inc_page = await cli.list_incidents(limit=5)
            self.assertEqual(len(inc_page.items), 1)
            self.assertEqual(inc_page.total, 1)
            cur_tok = encode_incident_cursor("2026-12-17T00:00:00Z", "inc-1")
            await cli.list_incidents(
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                halted=True,
                limit=2,
                cursor=cur_tok,
            )
            await cli.list_incidents(halted=False, limit=3, offset=1)
            await cli.get_halt("app1", "orders", "missing")
            self.assertEqual(
                seen_inc_params[-3],
                {
                    "app_id": "app1",
                    "ledger_id": "orders",
                    "stream_key": "s1",
                    "halted": "true",
                    "limit": "2",
                    "offset": "0",
                    "cursor": cur_tok,
                },
            )
            self.assertEqual(seen_inc_params[-2], {"halted": "false", "limit": "3", "offset": "1"})
            self.assertEqual(seen_inc_params[-1], {"halted": "true", "limit": "1000"})
            with self.assertRaises(ValueError):
                await cli.list_incidents(limit=-1)
            with self.assertRaises(ValueError):
                await cli.list_incidents(offset=-1)
            with self.assertRaises(ValueError):
                await cli.list_incidents(halted="true")  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                await cli.list_incidents(cursor=cur_tok, offset=1)
            with self.assertRaises(ValueError):
                await cli.list_incidents(cursor="bad!")
            with self.assertRaises(ValueError):
                await cli.list_cursors(limit=0)
            with self.assertRaises(ValueError):
                await cli.list_cursors(offset=-1)
            with self.assertRaises(ValueError):
                await cli.list_cursors(status="bogus")  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                await cli.get_checkpoint("app1", "orders", "s1", 0)
            with self.assertRaises(ValueError):
                await cli.get_cursor("app1", "orders", "../../incidents")
            page = await cli.list_cursors(app_id="app1", ledger_id="orders", status="active")
            self.assertEqual(page.total, 0)

        # Verify O(log N) fast-forward probe count over a 1000-version lagging stream
        probe_count = 0
        cp_base = await self.cp_storage.get_checkpoint("app1", "orders", "jl", 1)
        assert cp_base is not None

        def _lag_handler(req: httpx2.Request) -> httpx2.Response:
            nonlocal probe_count
            if req.url.path == "/checkpoints":
                cur_lag = {
                    "app_id": "app1",
                    "ledger_id": "orders",
                    "stream_key": "lag",
                    "start_version": 1,
                    "last_version": 1,
                    "last_entry_hash": cp_base.entry_hash,
                    "last_checkpoint_hash": cp_base.checkpoint_hash,
                    "status": "active",
                    "updated_at": cp_base.accepted_at,
                }
                return httpx2.Response(
                    200,
                    json={
                        "items": [cur_lag],
                        "total": 1,
                        "limit": 1000,
                        "offset": 0,
                        "has_more": False,
                    },
                )
            parts = [p for p in req.url.path.split("/") if p]
            if len(parts) == 5 and parts[3] == "lag":
                probe_count += 1
                ver = int(parts[4])
                if 1 <= ver <= 1000:
                    rec = cp_base.model_copy(
                        update={
                            "entry": cp_base.entry.model_copy(
                                update={
                                    "version": ver,
                                    "stream_key": "lag",
                                    "prev_hash": cp_base.entry_hash if ver > 1 else None,
                                }
                            ),
                            "prev_checkpoint_hash": cp_base.checkpoint_hash if ver > 1 else None,
                        }
                    )
                    return httpx2.Response(200, json=rec.model_dump(mode="json"))
            return httpx2.Response(404)

        async with CheckpointReceiverClient(
            "http://receiver.local", transport=httpx2.MockTransport(_lag_handler)
        ) as lag_cli:
            ff = await lag_cli.list_stream_cursors("app1", "orders")
        self.assertEqual(ff[0].last_version, 1000)
        self.assertLess(probe_count, 40)

    async def test_run_gate_policy_cache_ologn_recovery_and_ahead_anchor_fork(self) -> None:
        from dapr_ledger.models import POLICY_STREAM_KEY

        class _LedgerCpReader(InMemoryCheckpointStorage):
            async def list_stream_cursors(self, app_id: str, ledger_id: str):
                return [
                    c
                    for c in await self.list_cursors()
                    if c.app_id == app_id and c.ledger_id == ledger_id
                ]

        # 1. Per-Ledger policy snapshot caching across multiple Streams
        class _PolicyCountStorage(InMemoryLedgerStorage):
            def __init__(self) -> None:
                super().__init__()
                self.policy_reads = 0

            async def get_latest_snapshot(self, ledger_id: str, stream_key: str):
                if stream_key == POLICY_STREAM_KEY:
                    self.policy_reads += 1
                return await super().get_latest_snapshot(ledger_id, stream_key)

        pc_store = _PolicyCountStorage()
        pc_cp = _LedgerCpReader()
        pc_rx = CheckpointReceiver(storage=pc_cp, key_resolver=self.resolver, policy=self.policy)
        pc_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=pc_store,
            signer=self.signer,
            publisher=self.pub,
            key_resolver=self.resolver,
        )
        for sk in ("c1", "c2", "c3"):
            await pc_ledger.append({"v": 1}, actor="a", notes="v1", stream_key=sk)
        await pc_ledger.flush()
        for ev in self.pub.events:
            await pc_rx.handle_event(ev.model_dump(mode="json"))

        pc_store.policy_reads = 0
        rep_cached = await Reconciler(
            app_id="app1",
            producer_storage=pc_store,
            worm_reader=pc_cp,
            key_resolver=self.resolver,
        ).verify(["orders"], replay_ahead=False)
        self.assertTrue(rep_cached.ok)
        self.assertEqual(pc_store.policy_reads, 1)

        # 2. Deleted cursor recovers deep WORM Stream (64 versions) in O(log N) probes
        deep_cp = _LedgerCpReader()
        deep_store = InMemoryLedgerStorage()
        deep_pub = InMemoryEventPublisher()
        deep_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=deep_store,
            signer=self.signer,
            publisher=deep_pub,
            key_resolver=self.resolver,
        )
        deep_rx = CheckpointReceiver(
            storage=deep_cp, key_resolver=self.resolver, policy=self.policy
        )
        for i in range(1, 65):
            await deep_ledger.append({"i": i}, actor="a", notes=f"v{i}", stream_key="deep")
        await deep_ledger.flush()
        for ev in deep_pub.events:
            await deep_rx.handle_event(ev.model_dump(mode="json"))
        deep_cp.cursors.clear()

        probes = 0
        orig_get_cp = deep_cp.get_checkpoint

        async def _counted_cp(a: str, lid: str, sk: str, v: int):
            nonlocal probes
            probes += 1
            return await orig_get_cp(a, lid, sk, v)

        deep_cp.get_checkpoint = _counted_cp  # type: ignore[method-assign]
        deep_rep = await Reconciler(
            app_id="app1",
            producer_storage=deep_store,
            worm_reader=deep_cp,
            key_resolver=self.resolver,
        ).verify(["orders"], stream_keys=["deep"], replay_ahead=False)
        self.assertTrue(deep_rep.ok)
        self.assertEqual(deep_rep.ledgers[0].streams[0].worm_head_version, 64)
        self.assertLess(probes, 20)

        # 3. Anchor fork detection when prod_ver > worm_ver
        af_store = InMemoryLedgerStorage()
        af_pub = InMemoryEventPublisher()
        af_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=af_store,
            signer=self.signer,
            publisher=af_pub,
            key_resolver=self.resolver,
        )
        await af_ledger.append({"v": 1}, actor="a", notes="v1", stream_key="af")
        await af_ledger.flush()
        af_cp = _LedgerCpReader()
        af_rx = CheckpointReceiver(storage=af_cp, key_resolver=self.resolver, policy=self.policy)
        await af_rx.handle_event(af_pub.events[0].model_dump(mode="json"))
        # Replace producer v1 with conflicting validly-signed v1, then append v2
        alt_store = InMemoryLedgerStorage()
        alt_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=alt_store,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
        )
        await alt_ledger.append({"v": 999}, actor="m", notes="alt1", stream_key="af")
        await alt_ledger.append({"v": 2}, actor="m", notes="alt2", stream_key="af")
        af_rep = await Reconciler(
            app_id="app1",
            producer_storage=alt_store,
            worm_reader=af_cp,
            key_resolver=self.resolver,
        ).verify(["orders"], stream_keys=["af"], replay_ahead=False)
        self.assertFalse(af_rep.ok)
        self.assertEqual(af_rep.ledgers[0].streams[0].status, "fork_detected")
        self.assertIn("fork_detected:v1", af_rep.ledgers[0].streams[0].reasons)

        # 4. _verify_producer_slice: empty docs, reset_at_next=True, ahead reset skip
        empty_hist_store = InMemoryLedgerStorage()
        eh_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=empty_hist_store,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
        )
        await eh_ledger.append({"v": 1}, actor="a", notes="v1", stream_key="eh")
        orig_gh = empty_hist_store.get_history

        async def _empty_gh(lid: str, sk: str, **kw: Any):
            return [] if sk == "eh" else await orig_gh(lid, sk, **kw)

        empty_hist_store.get_history = _empty_gh  # type: ignore[method-assign]
        eh_rep = await Reconciler(
            app_id="app1",
            producer_storage=empty_hist_store,
            worm_reader=af_cp,
            key_resolver=self.resolver,
        ).verify(["orders"], stream_keys=["eh"], replay_ahead=False)
        self.assertFalse(eh_rep.ok)
        self.assertEqual(eh_rep.ledgers[0].streams[0].status, "tampered")
        self.assertEqual(eh_rep.ledgers[0].streams[0].reasons, ["missing_version:v1"])

        # reset_at_next=True in run_gate(mode="verify")
        rn_store = InMemoryLedgerStorage()
        rn_pub = InMemoryEventPublisher()
        rn_cp = _LedgerCpReader()
        rn_rx = CheckpointReceiver(storage=rn_cp, key_resolver=self.resolver, policy=self.policy)
        rn_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=rn_store,
            signer=self.signer,
            publisher=rn_pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        await rn_ledger.append({"stream_key": "rn", "v": 1}, actor="a", notes="v1")
        await rn_ledger.flush(stream_keys=["rn"])
        await rn_rx.handle_event(rn_pub.events[-1].model_dump(mode="json"))
        rn_store.docs["orders"][0]["payload"] = {"stream_key": "rn", "v": 999}
        await rn_ledger.append({"stream_key": "rn", "v": 2}, actor="a", notes="v2-reset")
        opt_in_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "app1": AppAllowlistEntry(
                        ledgers=["orders"],
                        key_ids=[self.signer.key_id],
                        chain_reset_ledgers=["orders"],
                    )
                }
            )
        )
        rn_rep = await Reconciler(
            app_id="app1",
            producer_storage=rn_store,
            worm_reader=rn_cp,
            key_resolver=self.resolver,
            policy=opt_in_policy,
        ).verify(["orders"], stream_keys=["rn"], replay_ahead=False)
        self.assertTrue(rn_rep.ok)
        self.assertEqual(rn_rep.ledgers[0].streams[0].status, "producer_ahead")

        # 5. Ahead chain reset candidate beyond worm_ver skipped when can_reset_ahead=False
        skip_store = InMemoryLedgerStorage()
        skip_pub = InMemoryEventPublisher()
        skip_cp = _LedgerCpReader()
        skip_rx = CheckpointReceiver(
            storage=skip_cp, key_resolver=self.resolver, policy=self.policy
        )
        skip_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=skip_store,
            signer=self.signer,
            publisher=skip_pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        await skip_ledger.append({"stream_key": "sk", "v": 1}, actor="a", notes="v1")
        await skip_ledger.flush(stream_keys=["sk"])
        await skip_rx.handle_event(skip_pub.events[-1].model_dump(mode="json"))
        skip_store.docs["orders"][0]["payload"] = {"stream_key": "sk", "v": 999}
        await skip_ledger.append({"stream_key": "sk", "v": 2}, actor="a", notes="v2-reset")
        # Override policy to deny ahead reset while v2 has prev_hash=None
        deny_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])}
            )
        )
        skip_rep = await Reconciler(
            app_id="app1",
            producer_storage=skip_store,
            worm_reader=skip_cp,
            key_resolver=self.resolver,
            policy=deny_policy,
        ).verify(["orders"], stream_keys=["sk"], replay_ahead=False)
        self.assertFalse(skip_rep.ok)
        self.assertEqual(skip_rep.ledgers[0].streams[0].status, "tampered")

        # 6. worm_ver == 0 pin violation in run_gate(mode="verify")
        pin_store = InMemoryLedgerStorage()
        pin_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=pin_store,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
        )
        await pin_ledger.append({"v": 1}, actor="a", notes="v1", stream_key="pin0")
        pin_pol = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])},
                expected_start_versions={"app1/orders/pin0": 5},
            )
        )
        pin_rep = await Reconciler(
            app_id="app1",
            producer_storage=pin_store,
            worm_reader=_LedgerCpReader(),
            key_resolver=self.resolver,
            policy=pin_pol,
        ).verify(["orders"], stream_keys=["pin0"], replay_ahead=False)
        self.assertFalse(pin_rep.ok)
        self.assertIn("start_version_below_pin:1<5", pin_rep.ledgers[0].streams[0].reasons)

        # pin satisfied (expected_start_version == 1)
        pin_ok_pol = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])},
                expected_start_versions={"app1/orders/pin0": 1},
            )
        )
        pin_ok_rep = await Reconciler(
            app_id="app1",
            producer_storage=pin_store,
            worm_reader=_LedgerCpReader(),
            key_resolver=self.resolver,
            policy=pin_ok_pol,
        ).verify(["orders"], stream_keys=["pin0"], replay_ahead=False)
        self.assertTrue(pin_ok_rep.ok)


if __name__ == "__main__":
    unittest.main()
