from __future__ import annotations

import unittest
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

from dapr_ledger._reconcile_eval import (
    StreamEvidence,
    build_forensic_report,
    check_ahead_policy,
    evaluate_chain_reset_continuation,
    evaluate_stream,
)
from dapr_ledger.policy import ProducerPolicyStatus
from dapr_ledger.watermark import (
    InMemoryWatermarkStore,
    VerificationWatermark,
    WatermarkAnchor,
    advance_watermark,
    verify_against_watermark,
)

_CLEAN = ProducerPolicyStatus(state="unset", allows_chain_reset=False)
_OPT_IN = ProducerPolicyStatus(state="opt_in", allows_chain_reset=True)
_SEALED = ProducerPolicyStatus(state="sealed", allows_chain_reset=False)


class TestWatermarkSeam(unittest.IsolatedAsyncioTestCase):
    def _wm(self, *, ver: int = 3, cp_hash: str | None = "cp3") -> VerificationWatermark:
        return VerificationWatermark(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            verified_version=ver,
            verified_entry_hash="eh3",
            verified_checkpoint_hash=cp_hash,
            verified_at="2026-01-01T00:00:00Z",
        )

    def test_verify_against_watermark_all_invariants(self) -> None:
        wm = self._wm()
        # Clean match
        self.assertTrue(
            verify_against_watermark(
                wm,
                worm_head_version=5,
                producer_head_version=5,
                anchor=WatermarkAnchor(3, "eh3", "cp3"),
            ).ok
        )
        # WORM regression
        rb_w = verify_against_watermark(
            wm,
            worm_head_version=2,
            producer_head_version=5,
            anchor=WatermarkAnchor(3, "eh3", "cp3"),
        )
        self.assertEqual((rb_w.ok, rb_w.issue_kind), (False, "rollback_detected"))

        # Producer regression blocked in verify, allowed in restore
        rb_p = verify_against_watermark(
            wm,
            worm_head_version=5,
            producer_head_version=2,
            anchor=WatermarkAnchor(3, "eh3", "cp3"),
            require_producer_at_watermark=True,
        )
        self.assertEqual((rb_p.ok, rb_p.issue_kind), (False, "rollback_detected"))
        self.assertTrue(
            verify_against_watermark(
                wm,
                worm_head_version=5,
                producer_head_version=2,
                anchor=WatermarkAnchor(3, "eh3", "cp3"),
                require_producer_at_watermark=False,
            ).ok
        )

        # Missing anchor version
        miss = verify_against_watermark(
            wm, worm_head_version=5, producer_head_version=5, anchor=None
        )
        self.assertEqual((miss.ok, miss.issue_kind), (False, "tampered"))
        self.assertEqual(miss.reasons, ("missing_worm_checkpoint:v3",))

        # Format downgrade (CheckpointRecord -> Direct-to-WORM)
        downgrade = verify_against_watermark(
            wm,
            worm_head_version=5,
            producer_head_version=5,
            anchor=WatermarkAnchor(3, "eh3", None),
            is_direct_records=True,
        )
        self.assertEqual((downgrade.ok, downgrade.issue_kind), (False, "tampered"))
        self.assertEqual(downgrade.reasons, ("mixed_worm_record_formats",))

        # Entry hash fork & checkpoint hash fork
        efork = verify_against_watermark(
            wm,
            worm_head_version=5,
            producer_head_version=5,
            anchor=WatermarkAnchor(3, "WRONG", "cp3"),
        )
        self.assertEqual((efork.ok, efork.issue_kind), (False, "fork_detected"))
        cfork = verify_against_watermark(
            wm,
            worm_head_version=5,
            producer_head_version=5,
            anchor=WatermarkAnchor(3, "eh3", "WRONG"),
        )
        self.assertEqual((cfork.ok, cfork.issue_kind), (False, "fork_detected"))

    async def test_advance_watermark_noops_and_persists(self) -> None:
        store = InMemoryWatermarkStore()
        target = WatermarkAnchor(2, "eh2", "cp2")
        self.assertIsNone(
            await advance_watermark(None, app_id="a", ledger_id="l", stream_key="s", target=target)
        )
        self.assertIsNone(
            await advance_watermark(
                store, app_id="a", ledger_id="l", stream_key="s", target=target, dry_run=True
            )
        )
        self.assertIsNone(
            await advance_watermark(store, app_id="a", ledger_id="l", stream_key="s", target=None)
        )
        written = await advance_watermark(
            store, app_id="a", ledger_id="l", stream_key="s", target=target
        )
        assert written is not None
        self.assertEqual(written.verified_version, 2)
        # Same version/hashes is a no-op returning None
        self.assertIsNone(
            await advance_watermark(
                store, app_id="a", ledger_id="l", stream_key="s", target=target, current=written
            )
        )


class TestReconcileEval(unittest.TestCase):
    def test_chain_reset_continuation_post_seal_and_ahead(self) -> None:
        # Historical WORM-accepted Chain Reset remains eligible even after forward seal.
        ev_sealed = StreamEvidence(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            policy_status=_SEALED,
            worm_head_version=3,
            worm_head_entry_hash="h3",
            worm_head_checkpoint_hash="c3",
            worm_hashes={1: "h1", 2: "h2", 3: "h3"},
            worm_reset_versions=frozenset({2}),
            producer_head_version=3,
            producer_docs={
                1: {"entry_hash": "BAD"},
                2: {"entry_hash": "h2"},
                3: {"entry_hash": "h3"},
            },
            producer_reasons_by_version={1: ("entry_hash_mismatch",)},
            producer_tamper_reasons=("v1:entry_hash_mismatch",),
        )
        cont = evaluate_chain_reset_continuation(ev_sealed)
        self.assertTrue(cont.eligible)
        self.assertEqual((cont.start_version, cont.reset_at_next), (2, False))

        dec_verify = evaluate_stream(ev_sealed, intent="verify")
        self.assertTrue(dec_verify.can_proceed)
        self.assertEqual(dec_verify.status, "in_sync")

        # Uncheckpointed reset at worm_head + 1 requires active opt-in policy.
        ev_ahead = StreamEvidence(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            policy_status=_OPT_IN,
            worm_head_version=2,
            worm_head_entry_hash="h2",
            worm_head_checkpoint_hash="c2",
            worm_hashes={1: "h1", 2: "h2"},
            producer_head_version=3,
            producer_docs={
                1: {"entry_hash": "BAD"},
                2: {"entry_hash": "h2"},
                3: {"entry_hash": "h3", "timestamp": "2026-01-01T00:00:00Z"},
            },
            producer_reasons_by_version={1: ("entry_hash_mismatch",)},
            producer_tamper_reasons=("v1:entry_hash_mismatch",),
            producer_is_reset={3: True},
        )
        cont_ahead = evaluate_chain_reset_continuation(ev_ahead)
        self.assertTrue(cont_ahead.eligible)
        self.assertEqual((cont_ahead.start_version, cont_ahead.reset_at_next), (3, True))
        self.assertEqual(evaluate_stream(ev_ahead, intent="verify").status, "producer_ahead")
        self.assertEqual(evaluate_stream(ev_ahead, intent="verify").replay_rejection_reasons, ())

        # Same evidence is NOT eligible once sealed.
        ev_ahead_sealed = StreamEvidence(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            policy_status=_SEALED,
            worm_head_version=2,
            worm_head_entry_hash="h2",
            worm_head_checkpoint_hash="c2",
            worm_hashes={1: "h1", 2: "h2"},
            producer_head_version=3,
            producer_docs=ev_ahead.producer_docs,
            producer_reasons_by_version=ev_ahead.producer_reasons_by_version,
            producer_tamper_reasons=ev_ahead.producer_tamper_reasons,
            producer_is_reset={3: True},
        )
        self.assertFalse(evaluate_chain_reset_continuation(ev_ahead_sealed).eligible)
        self.assertFalse(evaluate_stream(ev_ahead_sealed, intent="verify").can_proceed)

    def test_missing_worm_without_reasons_and_halted_report(self) -> None:
        ev_missing = StreamEvidence(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            policy_status=_CLEAN,
            worm_head_version=2,
            missing_worm_versions=(1,),
        )
        dec = evaluate_stream(ev_missing, intent="verify")
        self.assertFalse(dec.can_proceed)
        self.assertEqual(dec.status, "tampered")
        self.assertEqual(dec.reasons, ("missing_worm_checkpoint:v1",))

        wm_v1 = VerificationWatermark(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            verified_version=1,
            verified_entry_hash="expected-h1",
            verified_checkpoint_hash="cp1",
            verified_at="2026-01-01T00:00:00Z",
        )
        ev_missing_wm_fork = StreamEvidence(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            policy_status=_CLEAN,
            worm_head_version=2,
            missing_worm_versions=(1,),
            producer_head_version=1,
            producer_docs={1: {"entry_hash": "forked-h1"}},
        )
        dec_wm_fork = evaluate_stream(ev_missing_wm_fork, intent="verify", watermark=wm_v1)
        self.assertFalse(dec_wm_fork.can_proceed)
        self.assertEqual(dec_wm_fork.status, "fork_detected")
        self.assertEqual(dec_wm_fork.reasons, ("fork_detected:v1",))

        ev_halted = StreamEvidence(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            policy_status=_CLEAN,
            is_halted=True,
            halted_reason="fork_detected:v2",
            full_history_loaded=True,
        )
        rep = build_forensic_report(ev_halted)
        self.assertEqual(rep.status, "halted")
        self.assertFalse(rep.ok)
        self.assertFalse(rep.is_lagging)
        self.assertTrue(rep.worm_intact)
        self.assertEqual(rep.recommended_action, "cutover_new_epoch")
        self.assertIn("fork_detected:v2", rep.problems)

        ev_corrupt_head = StreamEvidence(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            policy_status=_CLEAN,
            producer_head_corrupted=True,
            full_history_loaded=True,
        )
        rep_head = build_forensic_report(ev_corrupt_head)
        self.assertEqual(rep_head.status, "tampered")
        self.assertIn("corrupted_head", rep_head.problems)

        # Halted stream with both forked and missing-in-producer versions
        w_recs: dict[int, Any] = {
            1: SimpleNamespace(entry_hash="h1", entry=SimpleNamespace(prev_hash=None)),
            2: SimpleNamespace(entry_hash="h2", entry=SimpleNamespace(prev_hash="h1")),
        }
        ev_halted_both = StreamEvidence(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            policy_status=_CLEAN,
            is_halted=True,
            halted_reason="fork_detected:v1",
            worm_head_version=2,
            worm_hashes={1: "h1", 2: "h2"},
            worm_records_by_version=w_recs,
            producer_head_version=1,
            producer_docs={1: {"entry_hash": "BAD"}},
            full_history_loaded=True,
        )
        rep_hb = build_forensic_report(ev_halted_both)
        self.assertEqual(rep_hb.status, "halted")
        self.assertIn("fork_detected:v1", rep_hb.problems)
        self.assertIn("rollback_detected:missing_v2", rep_hb.problems)

    def test_restore_rejections_and_verify_edge_branches(self) -> None:
        # restore_from_worm blocked when restore_rejections is non-empty
        # (e.g. missing v2 while producer also has extra v3 beyond WORM).
        w_recs: dict[int, Any] = {
            1: SimpleNamespace(entry_hash="h1", entry=SimpleNamespace(prev_hash=None)),
            2: SimpleNamespace(entry_hash="h2", entry=SimpleNamespace(prev_hash="h1")),
        }
        ev_restore_rej = StreamEvidence(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            policy_status=_CLEAN,
            worm_head_version=2,
            worm_hashes={1: "h1", 2: "h2"},
            worm_records_by_version=w_recs,
            producer_head_version=3,
            producer_docs={
                1: {"entry_hash": "h1"},
                3: {"entry_hash": "h3"},
            },
            full_history_loaded=True,
        )
        dec_rej = evaluate_stream(ev_restore_rej, intent="restore")
        self.assertFalse(dec_rej.can_proceed)
        self.assertEqual(dec_rej.status, "tampered")
        self.assertEqual(dec_rej.reasons, ("cutover_new_epoch_required",))

        # Verify: prod_head not present in producer_docs
        ev_miss_head = StreamEvidence(
            app_id="app1",
            ledger_id="orders",
            stream_key="s1",
            policy_status=_CLEAN,
            worm_head_version=1,
            worm_hashes={1: "h1"},
            producer_head_version=2,
            producer_docs={1: {"entry_hash": "h1"}},
        )
        dec_mh = evaluate_stream(ev_miss_head, intent="verify")
        self.assertFalse(dec_mh.can_proceed)
        self.assertEqual(dec_mh.status, "tampered")
        self.assertEqual(dec_mh.reasons, ("missing_version:v2",))

        # Verify with eligible Chain Reset continuation:
        # skips worm_hashes below effective_floor, detects missing & forked versions >= floor.
        base_reset = {
            "app_id": "app1",
            "ledger_id": "orders",
            "stream_key": "s1",
            "policy_status": _SEALED,
            "worm_head_version": 4,
            "worm_head_entry_hash": "h4",
            "worm_head_checkpoint_hash": "c4",
            "worm_hashes": {1: "h1", 2: "h2", 3: "h3", 4: "h4"},
            "worm_reset_versions": frozenset({2}),
            "producer_head_version": 4,
            "producer_reasons_by_version": {1: ("entry_hash_mismatch",)},
            "producer_tamper_reasons": ("v1:entry_hash_mismatch",),
        }
        ev_reset_miss = StreamEvidence(
            **base_reset,
            producer_docs={
                1: {"entry_hash": "BAD"},
                2: {"entry_hash": "h2"},
                4: {"entry_hash": "h4"},
            },
        )
        # Verify with Chain Reset history where post-reset v3 is missing or forked:
        # continuation is ineligible, so pre-reset tampering stays fail-closed.
        dec_rm = evaluate_stream(ev_reset_miss, intent="verify")
        self.assertFalse(dec_rm.can_proceed)
        self.assertFalse(dec_rm.continuation.eligible)
        self.assertEqual(dec_rm.status, "tampered")
        self.assertEqual(dec_rm.reasons, ("v1:entry_hash_mismatch",))

        ev_reset_fork = StreamEvidence(
            **base_reset,
            producer_docs={
                1: {"entry_hash": "BAD"},
                2: {"entry_hash": "h2"},
                3: {"entry_hash": "WRONG"},
                4: {"entry_hash": "h4"},
            },
        )
        dec_rf = evaluate_stream(ev_reset_fork, intent="verify")
        self.assertFalse(dec_rf.can_proceed)
        self.assertFalse(dec_rf.continuation.eligible)
        self.assertEqual(dec_rf.status, "tampered")
        self.assertEqual(dec_rf.reasons, ("v1:entry_hash_mismatch",))

    def test_check_ahead_policy_stale_and_fresh(self) -> None:
        now = datetime(2026, 1, 1, 0, 1, 0, tzinfo=UTC)
        ok, reasons = check_ahead_policy(
            ahead=[2],
            prod_by_ver={2: {"timestamp": "2026-01-01T00:00:50Z"}},
            fail_on_ahead=False,
            max_ahead_age_seconds=30.0,
            now_fn=lambda: now,
        )
        self.assertTrue(ok)
        self.assertEqual(reasons, [])

        stale_ok, stale_reasons = check_ahead_policy(
            ahead=[2],
            prod_by_ver={2: {"timestamp": "2026-01-01T00:00:00Z"}},
            fail_on_ahead=False,
            max_ahead_age_seconds=30.0,
            now_fn=lambda: now,
        )
        self.assertFalse(stale_ok)
        self.assertEqual(stale_reasons, ["producer_ahead_stale:v2:age_60s"])


if __name__ == "__main__":
    unittest.main()
