from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    Ledger,
    LedgerRuntime,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.errors import (  # noqa: E402
    BlobAlreadyExistsError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.storage import checkpoint_blob_name, cursor_blob_name  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)


class _FaultyCheckpointStorage(InMemoryCheckpointStorage):
    """Test-only CheckpointStorage subclass for simulating outages and ETag conflicts."""

    def __init__(self) -> None:
        super().__init__()
        self.put_cursor_errors: list[Exception] = []
        self.put_incident_errors: list[Exception] = []

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> None:
        if self.put_cursor_errors:
            raise self.put_cursor_errors.pop(0)
        await super().put_cursor(cursor, etag)

    async def put_incident(self, incident: SecurityIncident) -> None:
        if self.put_incident_errors:
            raise self.put_incident_errors.pop(0)
        await super().put_incident(incident)


class TestCheckpointReceiver(unittest.IsolatedAsyncioTestCase):
    def tearDown(self) -> None:
        dapr_ledger.reset()

    async def test_producer_to_receiver_end_to_end_and_cloudevent_unwrap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "producer.pub.pem"
            signer = LocalSigner(Path(tmp) / "producer.pem", public_key_export_path=pub_path)
            pub = InMemoryEventPublisher()
            runtime = LedgerRuntime.create(
                app_id="config-ledger",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            ledger = runtime.get_ledger("app_config_ledger", stream_key="stream_key")

            await ledger.append({"rps": 100.0}, actor="alice", notes="v1", stream_key="rate-limits")
            await ledger.append({"rps": 250.0}, actor="bob", notes="v2", stream_key="rate-limits")

            storage = InMemoryCheckpointStorage()
            receiver = CheckpointReceiver(
                storage=storage,
                key_resolver=LocalPemKeyResolver(key_path=pub_path),
                policy=AllowlistPolicy(
                    AllowlistConfig(
                        allow_all_local=True,
                        expected_start_versions={"config-ledger/app_config_ledger/*": 1},
                    )
                ),
            )

            # Out-of-order concurrent delivery serialized by per-stream lock + pinned start
            res_v2, res_v1 = await asyncio.gather(
                receiver.handle_event({"data": pub.events[1].model_dump(mode="json")}),
                receiver.handle_event({"data": pub.events[0].model_dump(mode="json")}),
            )
            self.assertEqual(res_v1.action, "SUCCESS")
            self.assertEqual(res_v2.action, "RETRY")

            # Retry v2 after v1 succeeded
            res_v2_ok = await receiver.handle_event(pub.events[1].model_dump(mode="json"))
            self.assertEqual(res_v2_ok.action, "SUCCESS")

            # Idempotent duplicate
            dup = await receiver.handle_event(pub.events[1].model_dump(mode="json"))
            self.assertEqual(dup.action, "SUCCESS")
            self.assertEqual(dup.detail, "duplicate_accepted")

            cp1 = await receiver.get_checkpoint(
                "config-ledger", "app_config_ledger", "rate-limits", 1
            )
            cp2 = await receiver.get_checkpoint(
                "config-ledger", "app_config_ledger", "rate-limits", 2
            )
            assert cp1 and cp2
            self.assertEqual(cp2.prev_checkpoint_hash, cp1.checkpoint_hash)

    async def test_unsigned_tamper_never_halts_and_key_rotation_works(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            s1 = LocalSigner(Path(tmp) / "k1.pem", public_key_export_path=Path(tmp) / "k1.pub.pem")
            s2 = LocalSigner(Path(tmp) / "k2.pem", public_key_export_path=Path(tmp) / "k2.pub.pem")
            pub = InMemoryEventPublisher()
            storage = InMemoryLedgerStorage()

            rt1 = LedgerRuntime.create(app_id="orders", storage=storage, signer=s1, publisher=pub)
            await rt1.get_ledger("orders_ledger", stream_key="stream_key").append(
                {"total": 10}, actor="svc", notes="created", stream_key="ord-1"
            )
            # Rotate key on producer (pass key_resolver so pre-rotation head verifies)
            resolver = LocalPemKeyResolver(
                keys_by_id={
                    s1.key_id: Path(tmp) / "k1.pub.pem",
                    s2.key_id: Path(tmp) / "k2.pub.pem",
                }
            )
            rt2 = LedgerRuntime.create(
                app_id="orders", storage=storage, signer=s2, publisher=pub, key_resolver=resolver
            )
            await rt2.get_ledger("orders_ledger", stream_key="stream_key").append(
                {"total": 20}, actor="svc", notes="updated", stream_key="ord-1"
            )

            cp_storage = InMemoryCheckpointStorage()
            receiver = CheckpointReceiver(
                storage=cp_storage,
                key_resolver=resolver,
                policy=AllowlistPolicy(
                    AllowlistConfig(
                        apps={
                            "orders": AppAllowlistEntry(
                                ledgers=["orders_ledger"],
                                key_ids=[s1.key_id, s2.key_id],
                            )
                        }
                    )
                ),
            )
            self.assertEqual(
                (await receiver.handle_event(pub.events[0].model_dump(mode="json"))).action,
                "SUCCESS",
            )
            self.assertEqual(
                (await receiver.handle_event(pub.events[1].model_dump(mode="json"))).action,
                "SUCCESS",
            )

            # Tampered copy of event 1 -> DROP + incident, but an unsigned (invalid) event must
            # never halt a stream: anyone on the topic could otherwise freeze any stream.
            tampered = pub.events[0].model_dump(mode="json")
            tampered["entry"]["notes"] = "evil"
            res = await receiver.handle_event(tampered)
            self.assertEqual(res.action, "DROP")
            self.assertEqual(res.detail, "entry_hash_mismatch")
            cursor = await receiver.get_cursor("orders", "orders_ledger", "ord-1")
            assert cursor
            self.assertEqual(cursor.status, "active")

    async def test_crash_recovery_between_blob_and_cursor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            s1 = LocalSigner(Path(tmp) / "k1.pem", public_key_export_path=Path(tmp) / "k1.pub.pem")
            pub = InMemoryEventPublisher()
            runtime = LedgerRuntime.create(
                app_id="orders", storage=InMemoryLedgerStorage(), signer=s1, publisher=pub
            )
            await runtime.get_ledger("orders_ledger", stream_key="stream_key").append(
                {"ok": True}, actor="svc", notes="v1", stream_key="ord-1"
            )

            cp_storage = _FaultyCheckpointStorage()
            receiver = CheckpointReceiver(
                storage=cp_storage,
                key_resolver=LocalPemKeyResolver(key_path=Path(tmp) / "k1.pub.pem"),
                policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
            )
            ev = pub.events[0].model_dump(mode="json")
            cp_storage.put_cursor_errors.append(PreconditionFailedError("simulated crash"))
            self.assertEqual((await receiver.handle_event(ev)).action, "RETRY")

            recovered = await receiver.handle_event(ev)
            self.assertEqual(recovered.action, "SUCCESS")
            self.assertEqual(recovered.detail, "recovered_existing_checkpoint")

            cp = await receiver.get_checkpoint("orders", "orders_ledger", "ord-1", 1)
            assert cp
            with self.assertRaises(BlobAlreadyExistsError):
                await cp_storage.put_checkpoint_if_absent(cp)

    async def test_incident_outage_halt_retries_escaping_and_lock_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "k1.pub.pem"
            s1 = LocalSigner(Path(tmp) / "k1.pem", public_key_export_path=pub_path)
            pub = InMemoryEventPublisher()
            runtime = LedgerRuntime.create(
                app_id="orders", storage=InMemoryLedgerStorage(), signer=s1, publisher=pub
            )
            await runtime.get_ledger("orders_ledger", stream_key="stream_key").append(
                {"ok": True}, actor="svc", notes="v1", stream_key="ord-1"
            )
            ev = pub.events[0].model_dump(mode="json")

            cp_storage = _FaultyCheckpointStorage()
            receiver = CheckpointReceiver(
                storage=cp_storage,
                key_resolver=LocalPemKeyResolver(key_path=pub_path),
                policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
            )
            self.assertEqual((await receiver.handle_event(ev)).action, "SUCCESS")
            # Stream locks pruned once idle
            self.assertEqual(receiver._stream_locks, {})

            # Storage outage while persisting incident (schema or signature) -> RETRY
            cp_storage.put_incident_errors.append(StorageUnavailableError("state down"))
            self.assertEqual((await receiver.handle_event({"bad": "schema"})).action, "RETRY")

            bad = pub.events[0].model_dump(mode="json")
            bad["entry"]["notes"] = "evil"
            cp_storage.put_incident_errors.append(StorageUnavailableError("state down"))
            self.assertEqual((await receiver.handle_event(bad)).action, "RETRY")

            # Exhausted halt ETag conflicts on a validly signed fork -> RETRY
            # (never leave a forked stream active)
            fork_pub = InMemoryEventPublisher()
            fork_rt = LedgerRuntime.create(
                app_id="orders", storage=InMemoryLedgerStorage(), signer=s1, publisher=fork_pub
            )
            await fork_rt.get_ledger("orders_ledger", stream_key="stream_key").append(
                {"ok": False}, actor="svc", notes="forked v1", stream_key="ord-1"
            )
            fork = fork_pub.events[0].model_dump(mode="json")
            cp_storage.put_cursor_errors = [
                PreconditionFailedError("c1"),
                PreconditionFailedError("c2"),
                PreconditionFailedError("c3"),
            ]
            self.assertEqual((await receiver.handle_event(fork)).action, "RETRY")
            raw_before, _ = await cp_storage.get_cursor("orders", "orders_ledger", "ord-1")
            assert raw_before is not None
            self.assertEqual(raw_before.status, "active")
            cur_before = await receiver.get_cursor("orders", "orders_ledger", "ord-1")
            assert cur_before is not None
            self.assertEqual(cur_before.status, "halted")

            # Transient halt conflict recovers via bounded CAS retry and halts stream
            cp_storage.put_cursor_errors = [PreconditionFailedError("c1")]
            res = await receiver.handle_event(fork)
            self.assertEqual((res.action, res.detail), ("DROP", "fork_detected:v1"))
            cur_after = await receiver.get_cursor("orders", "orders_ledger", "ord-1")
            assert cur_after is not None
            self.assertEqual(cur_after.status, "halted")
            raw_after, _ = await cp_storage.get_cursor("orders", "orders_ledger", "ord-1")
            assert raw_after is not None
            self.assertEqual(raw_after.status, "halted")
            self.assertEqual(receiver._stream_locks, {})

            # Blob naming preserves standard paths and escapes '/' segments safely
            self.assertEqual(
                checkpoint_blob_name("app", "ldg", "ord-1", 1),
                "app/ldg/ord-1/0000000001.json",
            )
            self.assertEqual(
                checkpoint_blob_name("app", "ldg", "a/b", 1),
                "app/ldg/a%2Fb/0000000001.json",
            )
            self.assertEqual(
                cursor_blob_name("app", "ldg", "a/b"),
                "cursors/app/ldg/a%2Fb.json",
            )

    async def test_list_cursors_filtering_and_pagination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            priv_pem = Path(tmp) / "priv.pem"
            pub_dir = Path(tmp) / "pub"
            pub_dir.mkdir()
            signer = LocalSigner(priv_pem, public_key_export_path=pub_dir / "k1.pub.pem")
            resolver = LocalPemKeyResolver(key_path=pub_dir)
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app-a": AppAllowlistEntry(ledgers=["l1", "l2"], key_ids=[signer.key_id]),
                        "app-b": AppAllowlistEntry(ledgers=["l1"], key_ids=[signer.key_id]),
                    }
                )
            )
            cp_storage = InMemoryCheckpointStorage()
            receiver = CheckpointReceiver(storage=cp_storage, key_resolver=resolver, policy=policy)

            for app_id, ledger_id, stream_key in (
                ("app-a", "l1", "s1"),
                ("app-a", "l1", "s2"),
                ("app-a", "l2", "s3"),
                ("app-b", "l1", "s4"),
            ):
                pub = InMemoryEventPublisher()
                ledger = Ledger(
                    app_id=app_id,
                    ledger_id=ledger_id,
                    stream_key="stream_key",
                    storage=InMemoryLedgerStorage(),
                    signer=signer,
                    publisher=pub,
                )
                await ledger.append({"ok": True}, actor="a", notes="v1", stream_key=stream_key)
                res = await receiver.handle_event(pub.events[0].model_dump(mode="json"))
                self.assertEqual(res.action, "SUCCESS")

            # Halt app-a/l1/s2 with a fork
            fork_pub = InMemoryEventPublisher()
            fork_ledger = Ledger(
                app_id="app-a",
                ledger_id="l1",
                stream_key="stream_key",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=fork_pub,
            )
            await fork_ledger.append({"ok": False}, actor="m", notes="fork", stream_key="s2")
            self.assertEqual(
                (await receiver.handle_event(fork_pub.events[0].model_dump(mode="json"))).action,
                "DROP",
            )

            all_page = await receiver.list_cursors()
            self.assertEqual(all_page.total, 4)
            self.assertFalse(all_page.has_more)

            halted = await receiver.list_cursors(status="halted")
            self.assertEqual(halted.total, 1)
            self.assertEqual(halted.items[0].stream_key, "s2")

            active_a = await receiver.list_cursors(app_id="app-a", status="active")
            self.assertEqual([c.stream_key for c in active_a.items], ["s1", "s3"])

            l1_page1 = await receiver.list_cursors(ledger_id="l1", limit=2, offset=0)
            self.assertEqual(l1_page1.total, 3)
            self.assertTrue(l1_page1.has_more)
            self.assertEqual([c.stream_key for c in l1_page1.items], ["s1", "s2"])

            l1_page2 = await receiver.list_cursors(ledger_id="l1", limit=2, offset=2)
            self.assertFalse(l1_page2.has_more)
            self.assertEqual([c.stream_key for c in l1_page2.items], ["s4"])

            with self.assertRaises(ValueError):
                await receiver.list_cursors(app_id="../bad")
            with self.assertRaises(ValueError):
                await receiver.list_cursors(limit=0)
            with self.assertRaises(ValueError):
                await receiver.list_cursors(offset=-1)


if __name__ == "__main__":
    unittest.main()
