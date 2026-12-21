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
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    SecurityIncident,
)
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
        await self.ledger.flush()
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

        loaded = await load_worm_checkpoints_for_stream(
            reader=self.cp_storage,
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
        )
        worm, cursor, halt = loaded.records, loaded.cursor, loaded.halt_incident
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
        loaded2 = await load_worm_checkpoints_for_stream(
            reader=self.cp_storage,
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
        )
        worm2, cursor2 = loaded2.records, loaded2.cursor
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
        self.prod_storage.docs["orders"] = [
            d for d in self.prod_storage.docs["orders"] if d["version"] == 1
        ]
        loaded_rb = await load_worm_checkpoints_for_stream(
            reader=self.cp_storage,
            app_id="app1",
            ledger_id="orders",
            stream_key="rb",
        )
        worm, cursor, halt = loaded_rb.records, loaded_rb.cursor, loaded_rb.halt_incident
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
        self.prod_storage.docs["orders"] = []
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
        self.prod_storage.docs["orders"] = [
            d for d in self.prod_storage.docs["orders"] if d["version"] == 1
        ]
        self.prod_storage.pub_cursors[("orders", "fk")] = {"published_through": 1}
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
        await fork_ledger.flush()
        fork_ev = self.pub.events[-1].model_dump(mode="json")
        halt_res = await self.receiver.handle_event(fork_ev)
        self.assertEqual(halt_res.action, "DROP")

        loaded_fk = await load_worm_checkpoints_for_stream(
            reader=self.cp_storage,
            app_id="app1",
            ledger_id="orders",
            stream_key="fk",
        )
        worm, cursor, halt = loaded_fk.records, loaded_fk.cursor, loaded_fk.halt_incident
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
        self.prod_storage.docs["orders"][0]["payload"]["v"] = 999
        loaded_tm = await load_worm_checkpoints_for_stream(
            reader=self.cp_storage,
            app_id="app1",
            ledger_id="orders",
            stream_key="tm",
        )
        worm, cursor = loaded_tm.records, loaded_tm.cursor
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

    async def test_reconcile_worm_validation_bounds_restore_and_cutover_edges(self) -> None:
        e1 = await self.ledger.append({"v": 1}, actor="alice", notes="v1", stream_key="ed")
        e2 = await self.ledger.append({"v": 2}, actor="alice", notes="v2", stream_key="ed")
        await self._flush_to_receiver()

        loaded_ed = await load_worm_checkpoints_for_stream(
            reader=self.cp_storage,
            app_id="app1",
            ledger_id="orders",
            stream_key="ed",
        )
        worm = loaded_ed.records
        cp1, cp2 = worm

        # Non-empty WORM with start_version mismatch, genesis, metadata, mid-stream errors
        bad_cp1 = cp1.model_copy(
            update={
                "format_version": 2,
                "start_version": 2,
                "prev_checkpoint_hash": "f" * 64,
                "accepted_at": "bad-ts",
                "entry": cp1.entry.model_copy(
                    update={
                        "ledger_id": "wrong-ledger",
                        "stream_key": "wrong-stream",
                        "actor": " ",
                        "notes": " ",
                        "timestamp": "bad-ts",
                        "prev_hash": "0" * 64,
                    }
                ),
            }
        )
        pinned_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])},
                expected_start_versions={"app1/orders/ed": 5},
            )
        )
        bad_cp2 = cp2.model_copy(
            update={
                "start_version": 3,
                "prev_checkpoint_hash": "e" * 64,
                "entry": cp2.entry.model_copy(update={"version": 4, "prev_hash": "e" * 64}),
            }
        )
        rep_bad_worm = await reconcile_stream(
            app_id="app1",
            ledger_id="orders",
            stream_key="ed",
            producer_storage=self.prod_storage,
            worm_checkpoints=[bad_cp1, bad_cp2],
            key_resolver=self.resolver,
            policy=pinned_policy,
        )
        self.assertEqual(rep_bad_worm.classification, "tampered")
        joined = "\n".join(rep_bad_worm.worm_tamper_reasons)
        for reason in (
            "context_mismatch:ledger_id",
            "context_mismatch:stream_key",
            "unsupported_format_version:2",
            "start_version_mismatch:expected_2_got_1",
            "invalid_genesis_prev_checkpoint_hash",
            "invalid_genesis_prev_hash",
            "start_version_below_pin:expected_5_got_2",
            "actor_missing_or_invalid",
            "notes_missing_or_invalid",
            "timestamp_missing_or_invalid",
            "accepted_at_missing_or_invalid",
            "start_version_changed:expected_2_got_2" if False else "start_version_changed",
            "version_gap:expected_2_got_4",
            "prev_hash_mismatch",
            "prev_checkpoint_hash_mismatch",
        ):
            self.assertIn(reason, joined)

        # start_version > 1 without prev_hash -> invalid_non_genesis_prev_hash
        bad_non_v1 = cp2.model_copy(
            update={
                "start_version": 2,
                "prev_checkpoint_hash": None,
                "entry": cp2.entry.model_copy(update={"prev_hash": None}),
            }
        )
        rep_non_v1 = await reconcile_stream(
            app_id="app1",
            ledger_id="orders",
            stream_key="ed",
            producer_storage=self.prod_storage,
            worm_checkpoints=[bad_non_v1],
            key_resolver=self.resolver,
        )
        self.assertIn("invalid_non_genesis_prev_hash", "\n".join(rep_non_v1.worm_tamper_reasons))

        # Producer invalid version + duplicate version in _index_producer_docs
        dup_store = InMemoryLedgerStorage()
        for doc in self.prod_storage.docs["orders"]:
            if doc["stream_key"] == "ed":
                dup_store.docs.setdefault("orders", []).append(dict(doc))
        dup_store.docs["orders"].append(dict(dup_store.docs["orders"][0]))
        dup_store.docs["orders"].append({"stream_key": "ed", "version": "bad"})
        rep_dup_prod = await reconcile_stream(
            app_id="app1",
            ledger_id="orders",
            stream_key="ed",
            producer_storage=dup_store,
            worm_checkpoints=worm,
            key_resolver=self.resolver,
        )
        self.assertEqual(rep_dup_prod.classification, "tampered")
        prod_joined = "\n".join(rep_dup_prod.producer_tamper_reasons)
        self.assertIn("invalid_version", prod_joined)
        self.assertIn("duplicate_version:v1", prod_joined)

        # load_worm_checkpoints_for_stream bounds expansion (missing v1 probe, ahead end_ver)
        e3 = await self.ledger.append({"v": 3}, actor="alice", notes="v3", stream_key="ed")
        await self._flush_to_receiver(start_idx=2)
        loaded_ed3 = await load_worm_checkpoints_for_stream(
            reader=self.cp_storage,
            app_id="app1",
            ledger_id="orders",
            stream_key="ed",
        )
        worm3 = loaded_ed3.records
        # Re-build storage returning cp2 for latest while cp3 exists at end_ver+1
        bounds_cp = InMemoryCheckpointStorage()
        await bounds_cp.put_checkpoint_if_absent(worm3[0])
        await bounds_cp.put_checkpoint_if_absent(worm3[1].model_copy(update={"start_version": 2}))
        await bounds_cp.put_checkpoint_if_absent(worm3[2])

        class _BoundsStorage(InMemoryCheckpointStorage):
            async def get_latest_checkpoint(self, app_id: str, ledger_id: str, stream_key: str):
                return await self.get_checkpoint(app_id, ledger_id, stream_key, 2)

        bs = _BoundsStorage()
        bs.checkpoints = dict(bounds_cp.checkpoints)
        loaded_bounds = (
            await load_worm_checkpoints_for_stream(
                reader=bs,
                app_id="app1",
                ledger_id="orders",
                stream_key="ed",
            )
        ).records
        self.assertEqual([r.entry.version for r in loaded_bounds], [1, 2, 3])

        # Missing mid-range version and missing min_rec_start are tracked in missing_versions
        gap_cp = InMemoryCheckpointStorage()
        await gap_cp.put_checkpoint_if_absent(worm3[1].model_copy(update={"start_version": 2}))
        await gap_cp.put_checkpoint_if_absent(worm3[2].model_copy(update={"start_version": 1}))
        gap_loaded = await load_worm_checkpoints_for_stream(
            reader=gap_cp,
            app_id="app1",
            ledger_id="orders",
            stream_key="ed",
        )
        self.assertEqual(gap_loaded.missing_versions, [1])

        # Backfill min_rec_start < start_ver with a gap in the backfilled range (v3 missing)
        class _BackfillReader(InMemoryCheckpointStorage):
            async def get_latest_checkpoint(self, app_id: str, ledger_id: str, stream_key: str):
                return await self.get_checkpoint(app_id, ledger_id, stream_key, 4)

        bf_reader = _BackfillReader()
        await bf_reader.put_checkpoint_if_absent(worm3[1].model_copy(update={"start_version": 2}))
        await bf_reader.put_checkpoint_if_absent(
            worm3[2].model_copy(
                update={
                    "entry": worm3[2].entry.model_copy(update={"version": 4}),
                    "start_version": 4,
                }
            )
        )
        await bf_reader.put_checkpoint_if_absent(
            worm3[2].model_copy(
                update={
                    "entry": worm3[2].entry.model_copy(update={"version": 5}),
                    "start_version": 2,
                }
            )
        )
        bf_loaded = await load_worm_checkpoints_for_stream(
            reader=bf_reader,
            app_id="app1",
            ledger_id="orders",
            stream_key="ed",
        )
        self.assertEqual([r.entry.version for r in bf_loaded.records], [2, 4, 5])
        self.assertEqual(bf_loaded.missing_versions, [3])

        # Reader without get_latest_checkpoint (like HTTP reader): empty & populated with cursor
        class _NoLatestReader(InMemoryCheckpointStorage):
            async def get_latest_checkpoint(self, app_id: str, ledger_id: str, stream_key: str):
                return None

        no_latest = _NoLatestReader()
        empty_loaded = await load_worm_checkpoints_for_stream(
            reader=no_latest,
            app_id="app1",
            ledger_id="orders",
            stream_key="empty-stream",
        )
        self.assertEqual(empty_loaded.records, [])
        self.assertEqual(empty_loaded.missing_versions, [])

        await no_latest.put_checkpoint_if_absent(worm3[0])
        cur_base, _ = await self.cp_storage.get_cursor("app1", "orders", "ed")
        assert cur_base is not None
        await no_latest.put_cursor(
            cur_base.model_copy(update={"start_version": 1, "last_version": 1}), None
        )
        await no_latest.put_incident(
            SecurityIncident(
                incident_id="inc-v0",
                app_id="app1",
                ledger_id="orders",
                stream_key="ed",
                reason="halt_v0",
                version=0,
                halted=True,
                detected_at="2026-12-12T12:00:00Z",
                raw_event={},
            )
        )
        no_latest_loaded = await load_worm_checkpoints_for_stream(
            reader=no_latest,
            app_id="app1",
            ledger_id="orders",
            stream_key="ed",
        )
        self.assertEqual([r.entry.version for r in no_latest_loaded.records], [1])

        # restore_stream_from_worm edge cases:
        # 1) empty worm_checkpoints -> no-op RestoreResult
        noop = await restore_stream_from_worm(
            ledger_id="orders",
            stream_key="ed",
            producer_storage=self.prod_storage,
            worm_checkpoints=[],
            key_resolver=self.resolver,
        )
        self.assertEqual(noop.restored_versions, [])
        self.assertIsNone(noop.new_head_version)

        # 2) tampered producer -> LedgerTamperedError
        tampered_prod = InMemoryLedgerStorage()
        for doc in self.prod_storage.docs["orders"]:
            if doc["stream_key"] == "ed":
                d = dict(doc)
                if d["version"] == 1:
                    d["payload"] = {"v": 999}
                tampered_prod.docs.setdefault("orders", []).append(d)
        with self.assertRaises(LedgerTamperedError):
            await restore_stream_from_worm(
                ledger_id="orders",
                stream_key="ed",
                producer_storage=tampered_prod,
                worm_checkpoints=worm,
                key_resolver=self.resolver,
            )

        # 3) producer has extra version beyond WORM -> producer_extra_version
        with self.assertRaisesRegex(LedgerTamperedError, "producer_extra_version:v3"):
            await restore_stream_from_worm(
                ledger_id="orders",
                stream_key="ed",
                producer_storage=self.prod_storage,
                worm_checkpoints=worm,
                key_resolver=self.resolver,
            )

        # 4) worm_start_ver > 1 with forked pre-worm prefix -> fork_detected:v1
        forked_prefix_store = InMemoryLedgerStorage()
        for doc in self.prod_storage.docs["orders"]:
            if doc["stream_key"] == "ed" and doc["version"] == 1:
                forked_prefix_store.docs.setdefault("orders", []).append(dict(doc))
        # Build a validly pinned stream starting at v2 to test pinned prefix mismatch
        p_store = InMemoryLedgerStorage()
        p_pub = InMemoryEventPublisher()
        p_led = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=p_store,
            signer=self.signer,
            publisher=p_pub,
            key_resolver=self.resolver,
        )
        pe1 = await p_led.append({"v": 1}, actor="a", notes="v1", stream_key="p1")
        await p_led.append({"v": 2}, actor="a", notes="v2", stream_key="p1")
        await p_led.flush()
        pinned_cp_store = InMemoryCheckpointStorage()
        pinned_rcv = CheckpointReceiver(
            storage=pinned_cp_store,
            key_resolver=self.resolver,
            policy=AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id])
                    },
                    expected_start_versions={"app1/orders/p1": 2},
                )
            ),
        )
        self.assertEqual(
            (await pinned_rcv.handle_event(p_pub.events[1].model_dump(mode="json"))).action,
            "SUCCESS",
        )
        p_worm = (
            await load_worm_checkpoints_for_stream(
                reader=pinned_cp_store,
                app_id="app1",
                ledger_id="orders",
                stream_key="p1",
            )
        ).records
        # Replace producer v1 with a validly signed different v1 -> fork_detected:v1
        alt_store = InMemoryLedgerStorage()
        alt_led = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=alt_store,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
        )
        alt_e1 = await alt_led.append({"v": 999}, actor="a", notes="alt", stream_key="p1")
        self.assertNotEqual(alt_e1.entry_hash, pe1.entry_hash)
        with self.assertRaisesRegex(LedgerTamperedError, "fork_detected:v1"):
            await restore_stream_from_worm(
                ledger_id="orders",
                stream_key="p1",
                producer_storage=alt_store,
                worm_checkpoints=p_worm,
                key_resolver=self.resolver,
            )

        # cutover_stream_epoch ValueErrors (same stream_key, empty worm_checkpoints)
        with self.assertRaisesRegex(ValueError, "must differ"):
            await cutover_stream_epoch(
                ledger=self.ledger,
                old_stream_key="ed",
                new_stream_key="ed",
                worm_checkpoints=worm,
                key_resolver=self.resolver,
                actor="a",
                notes="n",
            )
        with self.assertRaisesRegex(ValueError, "must not be empty"):
            await cutover_stream_epoch(
                ledger=self.ledger,
                old_stream_key="ed",
                new_stream_key="ed-2",
                worm_checkpoints=[],
                key_resolver=self.resolver,
                actor="a",
                notes="n",
            )
        self.assertEqual((e1.version, e2.version, e3.version), (1, 2, 3))


if __name__ == "__main__":
    unittest.main()
