from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    ConcurrentWriteError,
    Ledger,
    LedgerRollbackError,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    reconcile_stream,
    verify_worm_jsonl,
)
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    LedgerEntryData,
    StoredLedgerEntry,
)
from dapr_ledger.reconcile import reconcile_ledgers, replay_ahead_entries  # noqa: E402
from dapr_ledger.reconcile_io import JsonlWormReader, ReconcileGateConfig  # noqa: E402
from dapr_ledger.storage import validate_append_continuity  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.verification import verify_chain  # noqa: E402

_HAS_FASTAPI = importlib.util.find_spec("fastapi") is not None


class _MutableStorage(InMemoryLedgerStorage):
    """In-memory storage helper permitting simulated out-of-band tampering."""

    def tamper(self, ledger_id: str, index: int, **updates: Any) -> None:
        self.docs[ledger_id][index].update(updates)


class TestOptInInPlaceChainReset(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.pub_dir = self.root / "pub"
        self.pub_dir.mkdir()
        self.signer = LocalSigner(
            self.root / "signer.pem",
            public_key_export_path=self.pub_dir / "signer.pub.pem",
        )
        self.resolver = LocalPemKeyResolver(key_path=self.pub_dir)
        self.policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "app1": AppAllowlistEntry(
                        ledgers=["orders"],
                        key_ids=[self.signer.key_id],
                    )
                }
            )
        )

    def tearDown(self) -> None:
        dapr_ledger.reset()
        self._tmp.cleanup()

    async def _flush(
        self,
        pub: InMemoryEventPublisher,
        storage: InMemoryLedgerStorage,
        rx: CheckpointReceiver,
    ) -> list[str]:
        actions: list[str] = []
        for _topic, ev in list(pub.records):
            res = await rx.handle_event(ev.model_dump(mode="json"))
            actions.append(f"{res.action}:{res.detail}")
            if hasattr(ev, "entry") and res.action == "SUCCESS":
                await storage.mark_published(
                    ev.entry.ledger_id, ev.entry.stream_key, ev.entry.version
                )
        pub.clear()
        return actions

    async def test_config_validation_and_storage_continuity(self) -> None:
        storage = InMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        with self.assertRaisesRegex(ValueError, "on_tamper"):
            Ledger(
                app_id="app1",
                ledger_id="orders",
                stream_key="stream_key",
                storage=storage,
                signer=self.signer,
                publisher=pub,
                on_tamper="invalid",  # type: ignore[arg-type]
            )
        with self.assertRaisesRegex(ValueError, "on_tamper"):
            dapr_ledger.configure(
                app_id="app1",
                storage=storage,
                signer=self.signer,
                publisher=pub,
                on_tamper="invalid",  # type: ignore[arg-type]
            )

        dapr_ledger.configure(
            app_id="app1",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            on_tamper="continue",
            background_worker=False,
        )
        ldg = dapr_ledger.get_ledger("orders", stream_key="stream_key")
        self.assertEqual(ldg.on_tamper, "continue")

        # validate_append_continuity: non-genesis prev_hash=None is valid when version > head
        rec_reset = StoredLedgerEntry(
            app_id="app1",
            ledger_id="orders",
            ledger_module_version="0.3.0",
            stream_key="s1",
            version=6,
            payload={"stream_key": "s1", "n": 6},
            notes="reset",
            actor="a",
            timestamp="2026-12-18T00:00:00Z",
            prev_hash=None,
            entry_hash="a" * 64,
            key_id=self.signer.key_id,
            algorithm="ES256",
            signature="b" * 88,
        )
        validate_append_continuity("s1", rec_reset, None)
        validate_append_continuity("s1", rec_reset, (5, "c" * 64))
        with self.assertRaises(ConcurrentWriteError):
            validate_append_continuity("s1", rec_reset, (6, "c" * 64))

        # verify_chain allows prev_hash=None only when allow_chain_reset=True and version > 1
        e1 = await ldg.append({"stream_key": "vc", "n": 1}, actor="a", notes="v1")
        reset_raw = {
            **rec_reset.model_dump(mode="json"),
            "stream_key": "vc",
            "version": 2,
            "entry_hash": e1.entry_hash,
            "signature": e1.signature,
        }
        res_strict = await verify_chain(
            [e1.model_dump(mode="json"), reset_raw],
            key_resolver=self.resolver,
            allow_chain_reset=False,
        )
        self.assertIn("prev_hash_mismatch", res_strict[1].tamper_reasons)

    async def test_in_place_continuation_end_to_end_and_worm_restore(self) -> None:
        prod = _MutableStorage()
        pub = InMemoryEventPublisher()
        cp_store = InMemoryCheckpointStorage()
        rx_strict = CheckpointReceiver(
            storage=cp_store, key_resolver=self.resolver, policy=self.policy
        )
        self.assertFalse(rx_strict.allow_chain_reset)

        rx = CheckpointReceiver(
            storage=cp_store,
            key_resolver=self.resolver,
            policy=self.policy,
            allow_chain_reset=True,
        )
        self.assertTrue(rx.allow_chain_reset)

        ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )

        # 1. Append v1..v5 cleanly and checkpoint to WORM
        for v in range(1, 6):
            await ledger.append({"stream_key": "alice", "val": v}, actor="a", notes=f"v{v}")
        await self._flush(pub, prod, rx)

        # 2. Tamper v3 and v5 in producer storage
        prod.tamper("orders", 2, notes="tampered-v3")
        prod.tamper("orders", 4, notes="tampered-v5")

        # Fail-closed default receiver / ledger refuses continuation
        strict_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="halt",
        )
        with self.assertRaises(LedgerTamperedError):
            await strict_ledger.append({"stream_key": "alice", "val": 99}, actor="a", notes="fail")

        # 3. Continue in-place on the same stream_key='alice': v6 (prev_hash=None), v7, v8
        e6 = await ledger.append({"stream_key": "alice", "val": 6}, actor="a", notes="v6")
        self.assertEqual(e6.version, 6)
        self.assertIsNone(e6.prev_hash)
        e7 = await ledger.append({"stream_key": "alice", "val": 7}, actor="a", notes="v7")
        self.assertEqual(e7.version, 7)
        self.assertEqual(e7.prev_hash, e6.entry_hash)
        e8 = await ledger.append({"stream_key": "alice", "val": 8}, actor="a", notes="v8")
        self.assertEqual(e8.version, 8)
        self.assertEqual(e8.prev_hash, e7.entry_hash)

        # Strict receiver on its own storage drops v6 with prev_hash_mismatch
        strict_store = InMemoryCheckpointStorage()
        for v in range(1, 6):
            cp = await cp_store.get_checkpoint("app1", "orders", "alice", v)
            assert cp is not None
            await strict_store.put_checkpoint_if_absent(cp)
        strict_rx = CheckpointReceiver(
            storage=strict_store, key_resolver=self.resolver, policy=self.policy
        )
        with self.assertLogs("dapr_ledger.checkpoint", level="ERROR"):
            res_drop = await strict_rx.handle_event(pub.events[0].model_dump(mode="json"))
        self.assertEqual(res_drop.action, "DROP")

        # Receiver with allow_chain_reset=True accepts v6..v8 & records non-halting incident
        actions = await self._flush(pub, prod, rx)
        self.assertEqual(
            actions,
            [
                "SUCCESS:checkpoint_created",
                "SUCCESS:checkpoint_created",
                "SUCCESS:checkpoint_created",
            ],
        )
        cur2 = await rx.get_cursor("app1", "orders", "alice")
        assert cur2 is not None
        self.assertEqual(cur2.status, "active")
        self.assertEqual(cur2.last_version, 8)
        incidents2 = await rx.list_incidents(limit=10)
        self.assertTrue(
            any(i.reason == "chain_reset_detected:v6_after_v5" and not i.halted for i in incidents2)
        )

        # 4. Cold-start get_latest works both WITH snapshot and WITHOUT snapshots
        cold = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        latest_snap = await cold.get_latest("alice")
        assert latest_snap is not None
        self.assertEqual(latest_snap.version, 8)

        prod.snapshots.clear()
        cold_no_snap = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        latest_nosnap = await cold_no_snap.get_latest("alice")
        assert latest_nosnap is not None
        self.assertEqual(latest_nosnap.version, 8)

        # Cold-start append onto intact post-reset tip (v8) chains to v9 cleanly
        e9 = await cold_no_snap.append({"stream_key": "alice", "val": 9}, actor="a", notes="v9")
        self.assertEqual(e9.version, 9)
        self.assertEqual(e9.prev_hash, e8.entry_hash)
        await self._flush(pub, prod, rx)

        # 5. Offline WORM JSONL verifier & restore_stream_from_worm into clean DB
        worm_recs = [
            await cp_store.get_checkpoint("app1", "orders", "alice", v) for v in range(1, 10)
        ]
        worm_path = self.root / "worm.jsonl"
        worm_path.write_text(
            "\n".join(c.model_dump_json() for c in worm_recs if c is not None) + "\n",
            encoding="utf-8",
        )
        rep_strict = await verify_worm_jsonl(
            worm_path, key_resolver=self.resolver, allow_chain_reset=False
        )
        self.assertFalse(rep_strict.valid)
        rep_ok = await verify_worm_jsonl(
            worm_path, key_resolver=self.resolver, allow_chain_reset=True
        )
        self.assertTrue(rep_ok.valid)

        clean_db = InMemoryLedgerStorage()
        rec_report = await reconcile_stream(
            app_id="app1",
            ledger_id="orders",
            stream_key="alice",
            producer_storage=clean_db,
            worm_checkpoints=[c for c in worm_recs if c is not None],
            key_resolver=self.resolver,
            allow_chain_reset=True,
        )
        self.assertEqual(rec_report.classification, "rollback_detected")
        self.assertEqual(rec_report.recommended_action, "restore_from_worm")

        gate_rep = await reconcile_ledgers(
            app_id="app1",
            ledger_ids=["orders"],
            producer_storage=clean_db,
            worm_reader=JsonlWormReader(worm_path),
            key_resolver=self.resolver,
            mode="restore",
            allow_chain_reset=True,
        )
        self.assertTrue(gate_rep.ok)

        restored_cold = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=clean_db,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        full_hist = await restored_cold.get_history("alice")
        self.assertEqual([e.version for e in full_hist], list(range(1, 10)))

    async def test_multi_replica_peer_adoption_rollback_legacy_and_ahead_replay(self) -> None:
        prod = _MutableStorage()
        pub = InMemoryEventPublisher()
        cp_store = InMemoryCheckpointStorage()
        rx = CheckpointReceiver(
            storage=cp_store,
            key_resolver=self.resolver,
            policy=self.policy,
            allow_chain_reset=True,
        )

        # Pod A appends v1..v3
        pod_a = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        for v in range(1, 4):
            await pod_a.append({"stream_key": "m1", "v": v}, actor="a", notes=f"v{v}")
        await self._flush(pub, prod, rx)

        # Tamper v2 & v3; Pod B issues chain reset at v4
        prod.tamper("orders", 1, notes="tampered-v2")
        prod.tamper("orders", 2, notes="tampered-v3")
        pod_b = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        e4 = await pod_b.append({"stream_key": "m1", "v": 4}, actor="b", notes="v4-reset")
        self.assertEqual(e4.version, 4)
        self.assertIsNone(e4.prev_hash)

        # Pod A (stale _known_heads at v3) adopts peer Pod B's reset v4 and writes v5!
        e5 = await pod_a.append({"stream_key": "m1", "v": 5}, actor="a", notes="v5-after-peer")
        self.assertEqual(e5.version, 5)
        self.assertEqual(e5.prev_hash, e4.entry_hash)

        # replay_ahead_entries(allow_chain_reset=True) publishes v4..v5 despite tampered v3
        replayed = await replay_ahead_entries(
            app_id="app1",
            ledger_id="orders",
            stream_key="m1",
            producer_storage=prod,
            publisher=pub,
            key_resolver=self.resolver,
            after_version=3,
            expected_anchor_hash=(
                await cp_store.get_checkpoint("app1", "orders", "m1", 3)
            ).entry_hash,  # type: ignore[union-attr]
            allow_chain_reset=True,
        )
        self.assertEqual(replayed, [4, 5])
        await self._flush(pub, prod, rx)
        cur_m1 = await rx.get_cursor("app1", "orders", "m1")
        assert cur_m1 is not None
        self.assertEqual(cur_m1.last_version, 5)

        # Rollback while _resolve_reset_version sees snapshot at v5 (rows deleted back to v2)
        prod.docs["orders"] = [d for d in prod.docs["orders"] if d["version"] <= 2]
        e6 = await pod_a.append({"stream_key": "m1", "v": 6}, actor="a", notes="v6-after-delete")
        self.assertEqual(e6.version, 6)
        self.assertIsNone(e6.prev_hash)
        await self._flush(pub, prod, rx)

        # Head attestation rollback with allow_chain_reset=True logs incident without halting
        e7_ev = LedgerEntryData(
            app_id="app1",
            ledger_id="orders",
            ledger_module_version="0.3.0",
            stream_key="att",
            version=1,
            actor="a",
            notes="v1",
            timestamp="2025-01-01T00:00:00Z",
            prev_hash=None,
            payload={"stream_key": "att", "v": 1},
        )
        att_store = InMemoryLedgerStorage()
        att_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=att_store,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        await att_ledger.append(e7_ev.payload, actor="a", notes="v1")
        await att_ledger.append({"stream_key": "att", "v": 2}, actor="a", notes="v2")
        await self._flush(pub, att_store, rx)
        # Simulate rollback on att_store (delete v2) and publish attestation
        att_store.docs["orders"] = [att_store.docs["orders"][0]]
        with self.assertRaises(LedgerRollbackError):
            await att_ledger.publish_head_attestation()
        await self._flush(pub, att_store, rx)
        att_cur = await rx.get_cursor("app1", "orders", "att")
        assert att_cur is not None
        self.assertEqual(att_cur.status, "active")

        # Legacy unsigned doc in DB at v49 + allow_chain_reset on empty WORM stream at v50
        any_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "app1": AppAllowlistEntry(ledgers=["orders"], key_ids=[self.signer.key_id]),
                },
                expected_start_versions={"*/*/*": "any"},
            )
        )
        rx_any = CheckpointReceiver(
            storage=InMemoryCheckpointStorage(),
            key_resolver=self.resolver,
            policy=any_policy,
            allow_chain_reset=True,
        )
        prod.docs["orders"].append(
            {
                "stream_key": "legacy",
                "version": 49,
                "payload": {"stream_key": "legacy", "raw": True},
            }
        )
        e50 = await pod_a.append({"stream_key": "legacy", "v": 50}, actor="a", notes="adopt")
        self.assertEqual(e50.version, 50)
        self.assertIsNone(e50.prev_hash)
        res50 = await self._flush(pub, prod, rx_any)
        self.assertEqual(res50, ["SUCCESS:checkpoint_created"])

        # ReconcileGateConfig parses ALLOW_CHAIN_RESET and --allow-chain-reset
        cfg_env = ReconcileGateConfig.from_env_and_args(
            [], environ={"APP_ID": "app1", "LEDGER_IDS": "orders", "ALLOW_CHAIN_RESET": "true"}
        )
        self.assertTrue(cfg_env.allow_chain_reset)
        cfg_cli = ReconcileGateConfig.from_env_and_args(
            ["--allow-chain-reset"], environ={"APP_ID": "app1", "LEDGER_IDS": "orders"}
        )
        self.assertTrue(cfg_cli.allow_chain_reset)

    @unittest.skipUnless(_HAS_FASTAPI, "fastapi extra not installed")
    async def test_reference_config_and_app_wire_allow_chain_reset(self) -> None:
        from dapr_ledger.reference.app import create_app
        from dapr_ledger.reference.config import ReferenceConfig

        cfg = ReferenceConfig.from_env(
            {
                "DAPR_LEDGER_INSECURE_DEV": "1",
                "DEV_JWT_SECRET": "test-dev-jwt-secret-at-least-32-bytes",
                "ALLOW_CHAIN_RESET": "true",
            }
        )
        self.assertTrue(cfg.allow_chain_reset)
        app = create_app(
            storage=InMemoryCheckpointStorage(),
            key_resolver=self.resolver,
            policy=self.policy,
            config=cfg,
        )
        async with app.router.lifespan_context(app):
            self.assertTrue(app.state.receiver.allow_chain_reset)

    async def test_chain_reset_remaining_ledger_branches(self) -> None:
        prod = _MutableStorage()
        pub = InMemoryEventPublisher()
        pod_1 = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        pod_2 = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )

        # 1. _active_verified_segment on intact stream with no resets and no snapshots
        await pod_1.append({"stream_key": "intact", "v": 1}, actor="a", notes="v1")
        await pod_1.append({"stream_key": "intact", "v": 2}, actor="a", notes="v2")
        cold_intact = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        latest_intact = await cold_intact.get_latest("intact")
        assert latest_intact is not None
        self.assertEqual(latest_intact.version, 2)

        # 2. _verify_append_base when peer appended a normal non-reset entry above known_ver
        await pod_1.append({"stream_key": "norm", "v": 1}, actor="a", notes="v1")
        e2 = await pod_2.append({"stream_key": "norm", "v": 2}, actor="b", notes="v2")
        e3 = await pod_1.append({"stream_key": "norm", "v": 3}, actor="a", notes="v3")
        self.assertEqual(e3.version, 3)
        self.assertEqual(e3.prev_hash, e2.entry_hash)

        # 3. _verify_append_base when peer wrote reset v2, then v2 was tampered before pod_1 wrote
        await pod_1.append({"stream_key": "re_tamper", "v": 1}, actor="a", notes="v1")
        prod.docs["orders"][-1]["notes"] = "corrupted-v1"
        r2 = await pod_2.append({"stream_key": "re_tamper", "v": 2}, actor="b", notes="v2-reset")
        self.assertIsNone(r2.prev_hash)
        prod.docs["orders"][-1]["notes"] = "corrupted-reset"
        r3 = await pod_1.append({"stream_key": "re_tamper", "v": 3}, actor="a", notes="v3-reset")
        self.assertEqual(r3.version, 3)
        self.assertIsNone(r3.prev_hash)

        # 4. _resolve_reset_version uses snapshot version when snapshot > remaining DB head
        for v in range(1, 5):
            await pod_1.append({"stream_key": "snap_hi", "v": v}, actor="a", notes=f"v{v}")
        await pod_1.create_snapshot("snap_hi")
        prod.docs["orders"] = [
            d
            for d in prod.docs["orders"]
            if not (d.get("stream_key") == "snap_hi" and d.get("version", 0) >= 3)
        ]
        for d in prod.docs["orders"]:
            if d.get("stream_key") == "snap_hi" and d.get("version") == 2:
                d["notes"] = "tampered-v2"
        cold_snap = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        s5 = await cold_snap.append({"stream_key": "snap_hi", "v": 5}, actor="a", notes="v5-reset")
        self.assertEqual(s5.version, 5)
        self.assertIsNone(s5.prev_hash)


if __name__ == "__main__":
    unittest.main()
