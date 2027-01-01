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
    Reconciler,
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


class _CountingLedgerStorage(InMemoryLedgerStorage):
    def __init__(self) -> None:
        super().__init__()
        self.get_history_calls = 0

    async def get_history(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        min_version: int = 1,
        max_version: int | None = None,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        self.get_history_calls += 1
        return await super().get_history(
            ledger_id,
            stream_key,
            min_version=min_version,
            max_version=max_version,
            limit=limit,
        )


class _CountingKeyResolver:
    def __init__(self, inner: LocalPemKeyResolver) -> None:
        self._inner = inner
        self.calls = 0

    async def get_public_key(self, key_id: str):  # type: ignore[no-untyped-def]
        self.calls += 1
        return await self._inner.get_public_key(key_id)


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

    def _reconciler(
        self,
        *,
        storage: InMemoryLedgerStorage | None = None,
        reader: Any = None,
        resolver: Any = None,
        publisher: Any = None,
        allowed_key_ids: Any = None,
        policy: AllowlistPolicy | None = None,
    ) -> Reconciler:
        return Reconciler(
            app_id="app1",
            producer_storage=storage if storage is not None else self.prod_storage,
            worm_reader=reader,
            key_resolver=resolver if resolver is not None else self.resolver,
            publisher=publisher,
            allowed_key_ids=allowed_key_ids,
            policy=policy,
        )

    async def _flush_to_receiver(self, start_idx: int = 0) -> None:
        await self.ledger.flush()
        for ev in self.pub.events[start_idx:]:
            res = await self.receiver.handle_event(ev.model_dump(mode="json"))
            self.assertEqual(res.action, "SUCCESS")

    async def test_reconcile_in_sync_and_producer_ahead(self) -> None:
        empty_report = (
            await self._reconciler().inspect("orders", "s1", worm_checkpoints=[])
        ).report
        self.assertEqual(empty_report.status, "empty")
        self.assertEqual(empty_report.recommended_action, "none")

        with self.assertRaisesRegex(ValueError, "worm_reader or explicit worm_checkpoints"):
            await self._reconciler().inspect("orders", "s1")

        await self.ledger.append({"step": 1}, actor="a", notes="v1", stream_key="s1")
        await self.ledger.append({"step": 2}, actor="a", notes="v2", stream_key="s1")
        await self._flush_to_receiver()

        # Append v3 only on producer (not yet delivered to receiver)
        await self.ledger.append({"step": 3}, actor="a", notes="v3", stream_key="s1")

        reconciler = self._reconciler(reader=self.cp_storage)
        ahead_rec = await reconciler.inspect("orders", "s1")
        ahead = ahead_rec.report
        self.assertEqual(ahead.status, "producer_ahead")
        self.assertEqual(ahead.recommended_action, "retry_unpublished")
        self.assertEqual(ahead.common_prefix_version, 2)
        self.assertEqual(ahead.missing_in_worm_versions, [3])

        await self._flush_to_receiver(start_idx=2)
        synced = (await reconciler.inspect("orders", "s1")).report
        self.assertEqual(synced.status, "in_sync")
        self.assertEqual(synced.common_prefix_version, 3)

    async def test_rollback_partial_and_full_wipe_restore_from_worm(self) -> None:
        e1 = await self.ledger.append({"v": 1}, actor="alice", notes="one", stream_key="rb")
        e2 = await self.ledger.append({"v": 2}, actor="alice", notes="two", stream_key="rb")
        e3 = await self.ledger.append({"v": 3}, actor="alice", notes="three", stream_key="rb")
        await self._flush_to_receiver()

        # Partial rollback: delete v2 and v3 from producer storage
        counting_store = _CountingLedgerStorage()
        counting_store.docs["orders"] = [
            d for d in self.prod_storage.docs["orders"] if d["version"] == 1
        ]
        counting_resolver = _CountingKeyResolver(self.resolver)
        reconciler = self._reconciler(
            storage=counting_store, reader=self.cp_storage, resolver=counting_resolver
        )
        rb_rec = await reconciler.inspect("orders", "rb")
        report = rb_rec.report
        self.assertEqual(report.status, "rollback_detected")
        self.assertEqual(report.recommended_action, "restore_from_worm")
        self.assertEqual(report.common_prefix_version, 1)
        self.assertEqual(report.missing_in_producer_versions, [2, 3])
        self.assertEqual(counting_store.get_history_calls, 1)
        crypto_calls_after_inspect = counting_resolver.calls

        # Dry run leaves storage untouched and does zero extra DB reads or crypto checks
        dry = await rb_rec.restore(dry_run=True)
        self.assertTrue(dry.dry_run)
        self.assertEqual(dry.restored_versions, [2, 3])
        self.assertEqual(counting_store.get_history_calls, 1)
        self.assertEqual(counting_resolver.calls, crypto_calls_after_inspect)
        self.assertEqual(len(counting_store.docs["orders"]), 1)

        # Actual restore recovers exact signatures with zero extra get_history/crypto calls
        res = await rb_rec.restore()
        self.assertEqual(res.restored_versions, [2, 3])
        self.assertEqual(res.already_present_versions, [1])
        self.assertEqual(res.new_head_version, 3)
        self.assertEqual(counting_store.get_history_calls, 1)
        self.assertEqual(counting_resolver.calls, crypto_calls_after_inspect)

        fresh_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=counting_store,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
        )
        history = await fresh_ledger.get_history("rb")
        self.assertEqual(
            [e.entry_hash for e in history], [e1.entry_hash, e2.entry_hash, e3.entry_hash]
        )
        self.assertEqual(await counting_store.list_unpublished("orders"), [])

        # Full wipe restore (re-inspect immutable handle after storage wipe)
        counting_store.docs["orders"] = []
        full_rec = await reconciler.inspect("orders", "rb")
        full_res = await full_rec.restore()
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

        counting_resolver = _CountingKeyResolver(self.resolver)
        fk_rec = await self._reconciler(reader=self.cp_storage, resolver=counting_resolver).inspect(
            "orders", "fk"
        )
        self.assertIsNotNone(fk_rec.cursor)
        self.assertEqual(fk_rec.cursor.status, "halted")  # type: ignore[union-attr]
        self.assertIsNotNone(fk_rec.halt_incident)
        crypto_after_inspect = counting_resolver.calls

        report = fk_rec.report
        self.assertEqual(report.status, "halted")
        self.assertEqual(report.recommended_action, "cutover_new_epoch")
        self.assertEqual(report.forked_versions, [2])
        self.assertEqual(report.common_prefix_version, 1)
        self.assertEqual(report.first_divergence_version, 2)

        with self.assertRaisesRegex(LedgerTamperedError, "stream_halted:"):
            await fk_rec.restore()
        with self.assertRaisesRegex(LedgerTamperedError, "stream_halted:"):
            await fk_rec.replay_ahead()

        # Non-halted forked snapshot also refuses restore with fork_detected
        unhalted_fork = await self._reconciler().inspect(
            "orders", "fk", worm_checkpoints=fk_rec.worm_records
        )
        with self.assertRaises(LedgerTamperedError):
            await unhalted_fork.restore()

        # Cut over to a new epoch stream anchored to WORM v2 (0 extra WORM crypto calls)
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
        cutover = await fk_rec.cutover(
            ledger=cut_ledger,
            new_stream_key="fk-epoch2",
            actor="sre@example.com",
            notes="cutover after fork halt",
            extra_payload={"ticket": "INC-42"},
        )
        self.assertEqual(counting_resolver.calls, crypto_after_inspect)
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

        # Cutover resumes an identical v1 genesis, refuses non-matching stream or wrong ledger
        resumed = await fk_rec.cutover(
            ledger=cut_ledger,
            new_stream_key="fk-epoch2",
            actor="sre@example.com",
            notes="duplicate",
        )
        self.assertEqual(resumed.genesis_entry_hash, cutover.genesis_entry_hash)
        await cut_ledger.append({"amount": 99}, stream_key="existing-s", actor="sre", notes="v1")
        with self.assertRaises(ValueError):
            await fk_rec.cutover(
                ledger=cut_ledger,
                new_stream_key="existing-s",
                actor="sre@example.com",
                notes="overwrite",
            )
        wrong_ledger = Ledger(
            app_id="app1",
            ledger_id="payments",
            stream_key="stream_key",
            storage=self.prod_storage,
            signer=self.signer,
            publisher=cut_pub,
            key_resolver=self.resolver,
        )
        with self.assertRaisesRegex(ValueError, "does not match"):
            await fk_rec.cutover(
                ledger=wrong_ledger,
                new_stream_key="fk-epoch3",
                actor="sre@example.com",
                notes="wrong ledger",
            )

        # Cutover enforces ledger.allowed_key_ids when Reconciler.allowed_key_ids is None
        restricted_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=self.prod_storage,
            signer=self.signer,
            publisher=cut_pub,
            key_resolver=self.resolver,
            allowed_key_ids=["some-other-key"],
        )
        with self.assertRaisesRegex(LedgerTamperedError, "key_id_not_allowed"):
            await fk_rec.cutover(
                ledger=restricted_ledger,
                new_stream_key="fk-epoch4",
                actor="sre@example.com",
                notes="disallowed key",
            )

    async def test_tampered_producer_or_worm_reports_tampered(self) -> None:
        await self.ledger.append({"v": 1}, actor="alice", notes="v1", stream_key="tm")
        await self._flush_to_receiver()

        # Mutate producer payload in place without re-signing
        self.prod_storage.docs["orders"][0]["payload"]["v"] = 999
        reconciler = self._reconciler(reader=self.cp_storage)
        tm_rec = await reconciler.inspect("orders", "tm")
        report = tm_rec.report
        self.assertEqual(report.status, "tampered")
        self.assertEqual(report.recommended_action, "manual_investigation")
        self.assertTrue(report.producer_tamper_reasons)

        # Tampered WORM record raises on restore and replay_ahead
        bad_worm = [tm_rec.worm_records[0].model_copy(update={"checkpoint_hash": "0" * 64})]
        bad_rec = await reconciler.inspect("orders", "tm", worm_checkpoints=bad_worm)
        with self.assertRaises(LedgerTamperedError):
            await bad_rec.restore()
        with self.assertRaises(LedgerTamperedError):
            await bad_rec.replay_ahead()

        # Check type sanity for Any unused imports
        sample: dict[str, Any] = report.model_dump(mode="json")
        self.assertEqual(sample["stream_key"], "tm")

    async def test_reconcile_worm_validation_bounds_restore_and_cutover_edges(self) -> None:
        e1 = await self.ledger.append({"v": 1}, actor="alice", notes="v1", stream_key="ed")
        e2 = await self.ledger.append({"v": 2}, actor="alice", notes="v2", stream_key="ed")
        await self._flush_to_receiver()

        loaded_ed = await self._reconciler(reader=self.cp_storage).inspect("orders", "ed")
        worm = loaded_ed.worm_records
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
        rep_bad_worm = (
            await self._reconciler(policy=pinned_policy).inspect(
                "orders", "ed", worm_checkpoints=[bad_cp1, bad_cp2]
            )
        ).report
        self.assertEqual(rep_bad_worm.status, "tampered")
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
            "start_version_changed",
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
        rep_non_v1 = (
            await self._reconciler().inspect("orders", "ed", worm_checkpoints=[bad_non_v1])
        ).report
        self.assertIn("invalid_non_genesis_prev_hash", "\n".join(rep_non_v1.worm_tamper_reasons))

        # Producer invalid version + duplicate version in _index_producer_docs
        dup_store = InMemoryLedgerStorage()
        for doc in self.prod_storage.docs["orders"]:
            if doc["stream_key"] == "ed":
                dup_store.docs.setdefault("orders", []).append(dict(doc))
        dup_store.docs["orders"].append(dict(dup_store.docs["orders"][0]))
        dup_store.docs["orders"].append({"stream_key": "ed", "version": "bad"})
        rep_dup_prod = (
            await self._reconciler(storage=dup_store).inspect("orders", "ed", worm_checkpoints=worm)
        ).report
        self.assertEqual(rep_dup_prod.status, "tampered")
        prod_joined = "\n".join(rep_dup_prod.producer_tamper_reasons)
        self.assertIn("invalid_version", prod_joined)
        self.assertIn("duplicate_version:v1", prod_joined)

        # _load_worm bounds expansion (missing v1 probe, ahead end_ver)
        e3 = await self.ledger.append({"v": 3}, actor="alice", notes="v3", stream_key="ed")
        await self._flush_to_receiver(start_idx=2)
        worm3 = (
            await self._reconciler(reader=self.cp_storage).inspect("orders", "ed")
        ).worm_records
        bounds_cp = InMemoryCheckpointStorage()
        await bounds_cp.put_checkpoint_if_absent(worm3[0])
        await bounds_cp.put_checkpoint_if_absent(worm3[1].model_copy(update={"start_version": 2}))
        await bounds_cp.put_checkpoint_if_absent(worm3[2])

        class _BoundsStorage(InMemoryCheckpointStorage):
            async def get_latest_checkpoint(self, app_id: str, ledger_id: str, stream_key: str):
                return await self.get_checkpoint(app_id, ledger_id, stream_key, 2)

        bs = _BoundsStorage()
        bs.checkpoints = dict(bounds_cp.checkpoints)
        loaded_bounds = (await self._reconciler(reader=bs).inspect("orders", "ed")).worm_records
        self.assertEqual([r.entry.version for r in loaded_bounds], [1, 2, 3])

        # Missing mid-range version and missing min_rec_start are tracked in missing_worm_versions
        gap_cp = InMemoryCheckpointStorage()
        await gap_cp.put_checkpoint_if_absent(worm3[1].model_copy(update={"start_version": 2}))
        await gap_cp.put_checkpoint_if_absent(worm3[2].model_copy(update={"start_version": 1}))
        gap_loaded = await self._reconciler(reader=gap_cp).inspect("orders", "ed")
        self.assertEqual(gap_loaded.report.missing_worm_versions, [1])
        self.assertIn("missing_worm_checkpoint:v1", gap_loaded.report.worm_tamper_reasons)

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
        bf_loaded = await self._reconciler(reader=bf_reader).inspect("orders", "ed")
        self.assertEqual([r.entry.version for r in bf_loaded.worm_records], [2, 4, 5])
        self.assertEqual(bf_loaded.report.missing_worm_versions, [3])

        # Reader without get_latest_checkpoint (like HTTP reader): empty & populated with cursor
        class _NoLatestReader(InMemoryCheckpointStorage):
            async def get_latest_checkpoint(self, app_id: str, ledger_id: str, stream_key: str):
                return None

        no_latest = _NoLatestReader()
        empty_loaded = await self._reconciler(reader=no_latest).inspect("orders", "empty-stream")
        self.assertEqual(empty_loaded.worm_records, ())
        self.assertEqual(empty_loaded.report.missing_worm_versions, [])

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
        no_latest_loaded = await self._reconciler(reader=no_latest).inspect("orders", "ed")
        self.assertEqual([r.entry.version for r in no_latest_loaded.worm_records], [1])

        # restore edge cases:
        # 1) empty worm_checkpoints -> no-op RestoreResult
        noop = await (
            await self._reconciler().inspect("orders", "ed", worm_checkpoints=[])
        ).restore()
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
            await (
                await self._reconciler(storage=tampered_prod).inspect(
                    "orders", "ed", worm_checkpoints=worm
                )
            ).restore()

        # 3) producer has extra version beyond WORM -> producer_extra_version
        with self.assertRaisesRegex(LedgerTamperedError, "producer_extra_version:v3"):
            await (
                await self._reconciler().inspect("orders", "ed", worm_checkpoints=worm)
            ).restore()

        # 4) worm_start_ver > 1 with forked pre-worm prefix -> fork_detected:v1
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
            await self._reconciler(reader=pinned_cp_store).inspect("orders", "p1")
        ).worm_records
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
        alt_rec = await self._reconciler(storage=alt_store).inspect(
            "orders", "p1", worm_checkpoints=p_worm
        )
        with self.assertRaisesRegex(LedgerTamperedError, "fork_detected:v1"):
            await alt_rec.restore()
        with self.assertRaisesRegex(LedgerTamperedError, "fork_detected:v1"):
            await alt_rec.replay_ahead()

        # cutover ValueErrors (same stream_key, empty worm_checkpoints)
        with self.assertRaisesRegex(ValueError, "must differ"):
            await loaded_ed.cutover(
                ledger=self.ledger,
                new_stream_key="ed",
                actor="a",
                notes="n",
            )
        empty_ed = await self._reconciler().inspect("orders", "ed", worm_checkpoints=[])
        with self.assertRaisesRegex(ValueError, "must not be empty"):
            await empty_ed.cutover(
                ledger=self.ledger,
                new_stream_key="ed-2",
                actor="a",
                notes="n",
            )
        self.assertEqual((e1.version, e2.version, e3.version), (1, 2, 3))

    async def test_replay_ahead_cutover_and_missing_prefix_coverage_edges(self) -> None:
        from dapr_ledger.models import POLICY_STREAM_KEY

        # 1. replay_ahead on missing_in_producer_versions (rollback) & producer tamper
        await self.ledger.append({"v": 1}, actor="a", notes="v1", stream_key="ra")
        await self._flush_to_receiver()
        cp_ra = await self.cp_storage.get_checkpoint("app1", "orders", "ra", 1)
        assert cp_ra is not None
        empty_db = InMemoryLedgerStorage()
        rb_rec = await self._reconciler(storage=empty_db).inspect(
            "orders", "ra", worm_checkpoints=[cp_ra]
        )
        with self.assertRaisesRegex(LedgerTamperedError, "rollback_detected:missing_v1"):
            await rb_rec.replay_ahead()

        tamp_db = InMemoryLedgerStorage()
        tamp_db.docs["orders"] = [
            dict(d, payload={"v": 999}) if d["stream_key"] == "ra" else dict(d)
            for d in self.prod_storage.docs["orders"]
            if d["stream_key"] == "ra"
        ]
        tamp_rec = await self._reconciler(storage=tamp_db).inspect(
            "orders", "ra", worm_checkpoints=[cp_ra]
        )
        with self.assertRaisesRegex(LedgerTamperedError, "entry_hash_mismatch"):
            await tamp_rec.replay_ahead()

        # 2. replay_ahead with policy_reasons non-empty
        pol_db = InMemoryLedgerStorage()
        pol_ldg = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=pol_db,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        await pol_ldg.append({"stream_key": "rp", "v": 1}, actor="a", notes="v1")
        pol_snap = pol_db.snapshots[("orders", POLICY_STREAM_KEY)]
        pol_db.snapshots[("orders", POLICY_STREAM_KEY)] = pol_snap.model_copy(
            update={"signature": "A" * 88}
        )
        pol_rec = await self._reconciler(storage=pol_db).inspect(
            "orders", "rp", worm_checkpoints=[]
        )
        with self.assertRaisesRegex(LedgerTamperedError, "policy:"):
            await pol_rec.replay_ahead()

        # 3. replay_ahead reset_at_next=True with tampered ahead entry
        rst_db = InMemoryLedgerStorage()
        rst_pub = InMemoryEventPublisher()
        rst_ldg = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=rst_db,
            signer=self.signer,
            publisher=rst_pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        await rst_ldg.append({"stream_key": "rr", "v": 1}, actor="a", notes="v1")
        await rst_ldg.flush(stream_keys=["rr"])
        await self.receiver.handle_event(rst_pub.events[-1].model_dump(mode="json"))
        rst_db.docs["orders"][0]["payload"] = {"stream_key": "rr", "v": 999}
        await rst_ldg.append({"stream_key": "rr", "v": 2}, actor="a", notes="v2-reset")
        rst_db.docs["orders"][1]["payload"] = {"stream_key": "rr", "v": 888}
        rst_rec = await self._reconciler(storage=rst_db, reader=self.cp_storage).inspect(
            "orders", "rr"
        )
        with self.assertRaisesRegex(LedgerTamperedError, "v2:entry_hash_mismatch"):
            await rst_rec.replay_ahead()

        # 4. cutover succeeds when ledger.allowed_key_ids permits all WORM records
        allowed_ldg = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=self.prod_storage,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
            allowed_key_ids=[self.signer.key_id],
        )
        ra_rec = await self._reconciler(reader=self.cp_storage).inspect("orders", "ra")
        cut_ok = await ra_rec.cutover(
            ledger=allowed_ldg, new_stream_key="ra-e2", actor="a", notes="ok"
        )
        self.assertEqual(cut_ok.genesis_version, 1)

        # 5. _load_worm records missing min_rec_start when backfilled anchor is absent
        miss_cp = InMemoryCheckpointStorage()
        await miss_cp.put_checkpoint_if_absent(cp_ra.model_copy(update={"start_version": 2}))
        await miss_cp.put_checkpoint_if_absent(
            cp_ra.model_copy(
                update={
                    "entry": cp_ra.entry.model_copy(update={"version": 2}),
                    "start_version": 1,
                }
            )
        )

        # Re-build reader whose get_latest_checkpoint returns v2 (start_version=2) and v1 missing
        class _MissMinReader(InMemoryCheckpointStorage):
            async def get_latest_checkpoint(self, app_id: str, ledger_id: str, stream_key: str):
                return await self.get_checkpoint(app_id, ledger_id, stream_key, 2)

        mm = _MissMinReader()
        await mm.put_checkpoint_if_absent(
            cp_ra.model_copy(
                update={
                    "entry": cp_ra.entry.model_copy(update={"version": 2}),
                    "start_version": 2,
                }
            )
        )
        await mm.put_checkpoint_if_absent(
            cp_ra.model_copy(
                update={
                    "entry": cp_ra.entry.model_copy(update={"version": 3}),
                    "start_version": 1,
                }
            )
        )
        # Remove v1 -> min_rec_start=1 < start_ver=2 and _probe(1) is None
        mm_rec = await self._reconciler(reader=mm).inspect("orders", "ra")
        self.assertIn(1, mm_rec.report.missing_worm_versions)

    async def test_stream_inspection_helpers_and_unauthorized_producer_policy(self) -> None:
        await self.ledger.append({"stream_key": "ih", "v": 1}, actor="a", notes="v1")
        await self.ledger.flush(stream_keys=["ih"])
        for ev in self.pub.events:
            if ev.entry.stream_key == "ih":
                await self.receiver.handle_event(ev.model_dump(mode="json"))

        insp = await self._reconciler(reader=self.cp_storage).inspect("orders", "ih")
        self.assertTrue(insp.ok)
        self.assertEqual(insp.status, "in_sync")
        self.assertEqual(insp.problems, [])
        self.assertIn(1, insp.producer_docs)
        self.assertIsNotNone(insp.worm_record(1))
        self.assertIsNone(insp.worm_record(999))
        self.assertIsNone(insp.require_intact_worm())

        # require_intact_worm fails closed on missing WORM versions
        miss_store = InMemoryCheckpointStorage()
        cp1 = await self.cp_storage.get_checkpoint("app1", "orders", "ih", 1)
        assert cp1 is not None
        await miss_store.put_checkpoint_if_absent(
            cp1.model_copy(update={"entry": cp1.entry.model_copy(update={"version": 2})})
        )
        miss_insp = await self._reconciler(reader=miss_store).inspect("orders", "ih")
        with self.assertRaisesRegex(LedgerTamperedError, "missing_worm_checkpoint:v1"):
            miss_insp.require_intact_worm()

        # require_intact_worm fails closed on WORM tamper reasons
        bad_cp = cp1.model_copy(update={"checkpoint_hash": "bad-hash"})
        bad_insp = await self._reconciler().inspect("orders", "ih", worm_checkpoints=[bad_cp])
        with self.assertRaisesRegex(LedgerTamperedError, "checkpoint_hash_mismatch"):
            bad_insp.require_intact_worm()

        # Reconciler with AllowlistPolicy rejecting producer key_id
        deny_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=["other-key"])}
            )
        )
        unauth_rec = Reconciler(
            app_id="app1",
            producer_storage=self.prod_storage,
            worm_reader=self.cp_storage,
            key_resolver=self.resolver,
            policy=deny_policy,
        )
        unauth_insp = await unauth_rec.inspect("orders", "ih")
        self.assertFalse(unauth_insp.ok)
        self.assertEqual(unauth_insp.status, "tampered")
        self.assertTrue(
            any("not allowed" in p or "unauthorized" in p for p in unauth_insp.problems)
        )

    async def test_corrupted_producer_head_preserves_worm_evidence_for_cutover(self) -> None:
        await self.ledger.append({"stream_key": "ch", "v": 1}, actor="a", notes="v1")
        await self.ledger.flush(stream_keys=["ch"])
        for ev in self.pub.events:
            if ev.entry.stream_key == "ch":
                await self.receiver.handle_event(ev.model_dump(mode="json"))

        # Corrupt the producer's latest stored entry so extract_stored_head() raises ValueError.
        for doc in self.prod_storage.docs["orders"]:
            if doc.get("stream_key") == "ch":
                doc["entry_hash"] = ""

        inspection = await self._reconciler(reader=self.cp_storage).inspect("orders", "ch")
        self.assertEqual(inspection.report.status, "tampered")
        self.assertIn("corrupted_head", inspection.report.problems)
        self.assertGreaterEqual(len(inspection.worm_records), 1)

        cut_pub = InMemoryEventPublisher()
        cut_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="ch-epoch2",
            storage=self.prod_storage,
            signer=self.signer,
            publisher=cut_pub,
            key_resolver=self.resolver,
        )
        cutover = await inspection.cutover(
            ledger=cut_ledger,
            new_stream_key="ch-epoch2",
            actor="sre@example.com",
            notes="cutover after corrupted producer head",
        )
        self.assertEqual(cutover.anchored_from_version, 1)
        self.assertEqual(cutover.genesis_version, 1)


if __name__ == "__main__":
    unittest.main()
