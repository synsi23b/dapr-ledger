from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    Ledger,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    cutover_stream_epoch,
    load_worm_checkpoints_for_stream,
    reconcile_stream,
    restore_stream_from_worm,
)
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)


class TestReconcileAndHaltRecovery(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.signer = LocalSigner(
            self.root / "key.pem", public_key_export_path=self.root / "key.pub.pem"
        )
        self.resolver = LocalPemKeyResolver(
            inline_pems={self.signer.key_id: self.signer.public_pem}
        )
        self.policy = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])}
            )
        )
        self.pub = InMemoryEventPublisher()
        self.prod_storage = InMemoryLedgerStorage()
        self.ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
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

    async def _flush_to_receiver(self, start_idx: int = 0) -> None:
        for ev in self.pub.events[start_idx:]:
            res = await self.receiver.handle_event(ev.model_dump(mode="json"))
            self.assertEqual(res.action, "SUCCESS")

    async def test_reconcile_in_sync_and_producer_ahead(self) -> None:
        empty_report = await reconcile_stream(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            producer_storage=self.prod_storage,
            worm_checkpoints=[],
            key_resolver=self.resolver,
        )
        self.assertEqual(empty_report.classification, "empty")
        self.assertEqual(empty_report.recommended_action, "none")

        await self.ledger.append({"step": 1}, actor="a", notes="v1", stream_key="s1")
        await self.ledger.append({"step": 2}, actor="a", notes="v2", stream_key="s1")
        await self._flush_to_receiver()

        # Append v3 only on producer (not yet delivered to receiver)
        await self.ledger.append({"step": 3}, actor="a", notes="v3", stream_key="s1")

        worm, cursor, halt = await load_worm_checkpoints_for_stream(
            checkpoint_storage=self.cp_storage,
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
        )
        ahead = await reconcile_stream(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            producer_storage=self.prod_storage,
            worm_checkpoints=worm,
            key_resolver=self.resolver,
            cursor=cursor,
            halt_incident=halt,
        )
        self.assertEqual(ahead.classification, "producer_ahead")
        self.assertEqual(ahead.recommended_action, "retry_unpublished")
        self.assertEqual(ahead.common_prefix_version, 2)
        self.assertEqual(ahead.missing_in_worm_versions, [3])

        await self._flush_to_receiver(start_idx=2)
        worm2, cursor2, _ = await load_worm_checkpoints_for_stream(
            checkpoint_storage=self.cp_storage,
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
        )
        synced = await reconcile_stream(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            producer_storage=self.prod_storage,
            worm_checkpoints=worm2,
            key_resolver=self.resolver,
            cursor=cursor2,
        )
        self.assertEqual(synced.classification, "in_sync")
        self.assertEqual(synced.common_prefix_version, 3)

    async def test_rollback_partial_and_full_wipe_restore_from_worm(self) -> None:
        e1 = await self.ledger.append({"v": 1}, actor="alice", notes="one", stream_key="rb")
        e2 = await self.ledger.append({"v": 2}, actor="alice", notes="two", stream_key="rb")
        e3 = await self.ledger.append({"v": 3}, actor="alice", notes="three", stream_key="rb")
        await self._flush_to_receiver()

        # Partial rollback: delete v2 and v3 from producer storage
        self.prod_storage._docs["orders"] = [
            d for d in self.prod_storage._docs["orders"] if d["version"] == 1
        ]
        worm, cursor, halt = await load_worm_checkpoints_for_stream(
            checkpoint_storage=self.cp_storage,
            app_id="app1",
            ledger_id="orders",
            stream_key="rb",
        )
        report = await reconcile_stream(
            app_id="app1",
            ledger_id="orders",
            stream_key="rb",
            producer_storage=self.prod_storage,
            worm_checkpoints=worm,
            key_resolver=self.resolver,
            cursor=cursor,
            halt_incident=halt,
        )
        self.assertEqual(report.classification, "rollback_detected")
        self.assertEqual(report.recommended_action, "restore_from_worm")
        self.assertEqual(report.common_prefix_version, 1)
        self.assertEqual(report.missing_in_producer_versions, [2, 3])

        # Dry run leaves storage untouched
        dry = await restore_stream_from_worm(
            ledger_id="orders",
            stream_key="rb",
            producer_storage=self.prod_storage,
            worm_checkpoints=worm,
            key_resolver=self.resolver,
            dry_run=True,
        )
        self.assertTrue(dry.dry_run)
        self.assertEqual(dry.restored_versions, [2, 3])
        self.assertEqual(len(await self.prod_storage.get_history("orders", "rb")), 1)

        # Actual restore recovers exact signatures and marks entries published
        res = await restore_stream_from_worm(
            ledger_id="orders",
            stream_key="rb",
            producer_storage=self.prod_storage,
            worm_checkpoints=worm,
            key_resolver=self.resolver,
        )
        self.assertEqual(res.restored_versions, [2, 3])
        self.assertEqual(res.already_present_versions, [1])
        self.assertEqual(res.new_head_version, 3)

        fresh_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=self.prod_storage,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
        )
        history = await fresh_ledger.get_history("rb")
        self.assertEqual(
            [e.entry_hash for e in history], [e1.entry_hash, e2.entry_hash, e3.entry_hash]
        )
        self.assertEqual(await self.prod_storage.list_unpublished("orders"), [])

        # Full wipe restore
        self.prod_storage._docs["orders"] = []
        full_res = await restore_stream_from_worm(
            ledger_id="orders",
            stream_key="rb",
            producer_storage=self.prod_storage,
            worm_checkpoints=worm,
            key_resolver=self.resolver,
        )
        self.assertEqual(full_res.restored_versions, [1, 2, 3])
        self.assertEqual((await fresh_ledger.get_latest("rb")).entry_hash, e3.entry_hash)  # type: ignore[union-attr]

    async def test_fork_detection_refuses_restore_and_supports_epoch_cutover(self) -> None:
        await self.ledger.append({"v": 1}, actor="alice", notes="v1", stream_key="fk")
        await self.ledger.append({"v": 2}, actor="alice", notes="v2", stream_key="fk")
        await self._flush_to_receiver()

        # Roll back producer to v1, then append conflicting v2 and deliver it to halt receiver
        self.prod_storage._docs["orders"] = [
            d for d in self.prod_storage._docs["orders"] if d["version"] == 1
        ]
        fork_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=self.prod_storage,
            signer=self.signer,
            publisher=self.pub,
            key_resolver=self.resolver,
        )
        await fork_ledger.append({"v": 999}, actor="mallory", notes="forked", stream_key="fk")
        fork_ev = self.pub.events[-1].model_dump(mode="json")
        halt_res = await self.receiver.handle_event(fork_ev)
        self.assertEqual(halt_res.action, "DROP")

        worm, cursor, halt = await load_worm_checkpoints_for_stream(
            checkpoint_storage=self.cp_storage,
            app_id="app1",
            ledger_id="orders",
            stream_key="fk",
        )
        self.assertIsNotNone(cursor)
        self.assertEqual(cursor.status, "halted")  # type: ignore[union-attr]
        self.assertIsNotNone(halt)

        report = await reconcile_stream(
            app_id="app1",
            ledger_id="orders",
            stream_key="fk",
            producer_storage=self.prod_storage,
            worm_checkpoints=worm,
            key_resolver=self.resolver,
            cursor=cursor,
            halt_incident=halt,
        )
        self.assertEqual(report.classification, "fork_detected")
        self.assertEqual(report.recommended_action, "cutover_new_epoch")
        self.assertEqual(report.forked_versions, [2])
        self.assertEqual(report.common_prefix_version, 1)
        self.assertEqual(report.first_divergence_version, 2)

        with self.assertRaises(LedgerTamperedError):
            await restore_stream_from_worm(
                ledger_id="orders",
                stream_key="fk",
                producer_storage=self.prod_storage,
                worm_checkpoints=worm,
                key_resolver=self.resolver,
            )

        # Cut over to a new epoch stream anchored to WORM v2
        cut_pub = InMemoryEventPublisher()
        cut_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=self.prod_storage,
            signer=self.signer,
            publisher=cut_pub,
            key_resolver=self.resolver,
        )
        cutover = await cutover_stream_epoch(
            ledger=cut_ledger,
            old_stream_key="fk",
            new_stream_key="fk-epoch2",
            worm_checkpoints=worm,
            key_resolver=self.resolver,
            actor="sre@example.com",
            notes="cutover after fork halt",
            halt_incident=halt,
            extra_payload={"ticket": "INC-42"},
        )
        self.assertEqual(cutover.anchored_from_version, 2)
        self.assertEqual(cutover.genesis_version, 1)
        self.assertEqual(await self.prod_storage.list_unpublished("orders"), [])

        # Receiver accepts new epoch while old stream remains halted
        rcv_cut = await self.receiver.handle_event(cut_pub.events[0].model_dump(mode="json"))
        self.assertEqual(rcv_cut.action, "SUCCESS")
        new_cur = await self.receiver.get_cursor("app1", "orders", "fk-epoch2")
        old_cur = await self.receiver.get_cursor("app1", "orders", "fk")
        self.assertIsNotNone(new_cur)
        self.assertEqual(new_cur.status, "active")  # type: ignore[union-attr]
        self.assertEqual(old_cur.status, "halted")  # type: ignore[union-attr]

        # Cutover refuses overwriting an existing stream
        with self.assertRaises(ValueError):
            await cutover_stream_epoch(
                ledger=cut_ledger,
                old_stream_key="fk",
                new_stream_key="fk-epoch2",
                worm_checkpoints=worm,
                key_resolver=self.resolver,
                actor="sre@example.com",
                notes="duplicate",
            )

    async def test_tampered_producer_or_worm_reports_tampered(self) -> None:
        await self.ledger.append({"v": 1}, actor="alice", notes="v1", stream_key="tm")
        await self._flush_to_receiver()

        # Mutate producer payload in place without re-signing
        self.prod_storage._docs["orders"][0]["payload"]["v"] = 999
        worm, cursor, _ = await load_worm_checkpoints_for_stream(
            checkpoint_storage=self.cp_storage,
            app_id="app1",
            ledger_id="orders",
            stream_key="tm",
        )
        report = await reconcile_stream(
            app_id="app1",
            ledger_id="orders",
            stream_key="tm",
            producer_storage=self.prod_storage,
            worm_checkpoints=worm,
            key_resolver=self.resolver,
            cursor=cursor,
        )
        self.assertEqual(report.classification, "tampered")
        self.assertEqual(report.recommended_action, "manual_investigation")
        self.assertTrue(report.producer_tamper_reasons)

        # Tampered WORM record raises on restore
        bad_worm = [worm[0].model_copy(update={"checkpoint_hash": "0" * 64})]
        with self.assertRaises(LedgerTamperedError):
            await restore_stream_from_worm(
                ledger_id="orders",
                stream_key="tm",
                producer_storage=self.prod_storage,
                worm_checkpoints=bad_worm,
                key_resolver=self.resolver,
            )

        # Check type sanity for Any unused imports
        sample: dict[str, Any] = report.model_dump(mode="json")
        self.assertEqual(sample["stream_key"], "tm")


if __name__ == "__main__":
    unittest.main()
