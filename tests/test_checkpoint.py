from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    AllowlistConfig,
    AllowlistPolicy,
    AppAllowlistEntry,
    BlobAlreadyExistsError,
    CheckpointReceiver,
    InMemoryCheckpointStorage,
    InMemoryLedgerStorage,
    LedgerEntryAppendedEvent,
    LocalPemKeyResolver,
    LocalSigner,
    PreconditionFailedError,
)


class _CapturingPublisher:
    def __init__(self) -> None:
        self.events: list[LedgerEntryAppendedEvent] = []

    async def publish(self, topic: str, event: LedgerEntryAppendedEvent) -> None:
        self.events.append(event)


class TestCheckpointReceiver(unittest.IsolatedAsyncioTestCase):
    def tearDown(self) -> None:
        dapr_ledger.reset()

    async def test_producer_to_receiver_end_to_end_and_cloudevent_unwrap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "producer.pub.pem"
            signer = LocalSigner(Path(tmp) / "producer.pem", public_key_export_path=pub_path)
            pub = _CapturingPublisher()
            dapr_ledger.configure(
                app_id="config-ledger",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            ledger = dapr_ledger.get_ledger("app_config_ledger")

            await ledger.append("rate-limits", {"rps": 100.0}, actor="alice", notes="v1")
            await ledger.append("rate-limits", {"rps": 250.0}, actor="bob", notes="v2")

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

    async def test_incident_halts_stream_and_allows_key_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            s1 = LocalSigner(Path(tmp) / "k1.pem", public_key_export_path=Path(tmp) / "k1.pub.pem")
            s2 = LocalSigner(Path(tmp) / "k2.pem", public_key_export_path=Path(tmp) / "k2.pub.pem")
            pub = _CapturingPublisher()
            storage = InMemoryLedgerStorage()

            dapr_ledger.configure(app_id="orders", storage=storage, signer=s1, publisher=pub)
            await dapr_ledger.get_ledger("orders_ledger").append(
                "ord-1", {"total": 10}, actor="svc", notes="created"
            )
            # Rotate key on producer
            dapr_ledger.configure(app_id="orders", storage=storage, signer=s2, publisher=pub)
            await dapr_ledger.get_ledger("orders_ledger").append(
                "ord-1", {"total": 20}, actor="svc", notes="updated"
            )

            cp_storage = InMemoryCheckpointStorage()
            receiver = CheckpointReceiver(
                storage=cp_storage,
                key_resolver=LocalPemKeyResolver(
                    keys_by_id={
                        s1.key_id: Path(tmp) / "k1.pub.pem",
                        s2.key_id: Path(tmp) / "k2.pub.pem",
                    }
                ),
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

            # Tamper a copy of event 1 -> DROP & halt stream
            tampered = pub.events[0].model_dump(mode="json")
            tampered["entry"]["notes"] = "evil"
            res = await receiver.handle_event(tampered)
            self.assertEqual(res.action, "DROP")
            cursor = await receiver.get_cursor("orders", "orders_ledger", "ord-1")
            assert cursor
            self.assertEqual(cursor.status, "halted")

    async def test_crash_recovery_between_blob_and_cursor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            s1 = LocalSigner(Path(tmp) / "k1.pem", public_key_export_path=Path(tmp) / "k1.pub.pem")
            pub = _CapturingPublisher()
            dapr_ledger.configure(
                app_id="orders", storage=InMemoryLedgerStorage(), signer=s1, publisher=pub
            )
            await dapr_ledger.get_ledger("orders_ledger").append(
                "ord-1", {"ok": True}, actor="svc", notes="v1"
            )

            cp_storage = InMemoryCheckpointStorage()
            receiver = CheckpointReceiver(
                storage=cp_storage,
                key_resolver=LocalPemKeyResolver(key_path=Path(tmp) / "k1.pub.pem"),
                policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
            )
            ev = pub.events[0].model_dump(mode="json")
            cp_storage.fail_next_put_cursor = PreconditionFailedError("simulated crash")
            self.assertEqual((await receiver.handle_event(ev)).action, "RETRY")

            recovered = await receiver.handle_event(ev)
            self.assertEqual(recovered.action, "SUCCESS")
            self.assertEqual(recovered.detail, "recovered_existing_checkpoint")

            cp = await receiver.get_checkpoint("orders", "orders_ledger", "ord-1", 1)
            assert cp
            with self.assertRaises(BlobAlreadyExistsError):
                await cp_storage.put_checkpoint_if_absent(cp)


if __name__ == "__main__":
    unittest.main()
