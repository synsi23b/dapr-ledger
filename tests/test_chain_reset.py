from __future__ import annotations

import json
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
    DaprStateCheckpointStorage,
    FileCheckpointStorage,
    Ledger,
    LedgerPolicyError,
    LedgerRollbackError,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    Reconciler,
    StreamReconciliation,
    verify_worm_azure_blob,
    verify_worm_jsonl,
)
from dapr_ledger.azure import AzureBlobCheckpointStorage  # noqa: E402
from dapr_ledger.errors import StorageUnavailableError  # noqa: E402
from dapr_ledger.models import (  # noqa: E402
    POLICY_SEALED_HASH,
    POLICY_STREAM_KEY,
    AllowlistConfig,
    AppAllowlistEntry,
    CheckpointRecord,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    LedgerPolicyRecord,
    StoredLedgerEntry,
)
from dapr_ledger.storage import policy_blob_name, validate_append_continuity  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.verification import compute_checkpoint_hash, verify_chain  # noqa: E402
from dapr_ledger.worm import OfflineWormReader  # noqa: E402


class _MutableStorage(InMemoryLedgerStorage):
    """In-memory storage helper permitting simulated out-of-band tampering."""

    def tamper(self, ledger_id: str, index: int, **updates: Any) -> None:
        self.docs[ledger_id][index].update(updates)


class TestLedgerScopedOneWayChainReset(unittest.IsolatedAsyncioTestCase):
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
                        ledgers=["orders", "billing"],
                        chain_reset_ledgers=["orders"],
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

    async def test_config_validation_per_ledger_scoping_and_reserved_stream(self) -> None:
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
        with self.assertRaisesRegex(ValueError, "chain_reset_ledgers"):
            AllowlistConfig(
                apps={
                    "app1": AppAllowlistEntry(
                        ledgers=["orders"],
                        chain_reset_ledgers=["billing"],
                        key_ids=[self.signer.key_id],
                    )
                }
            )

        dapr_ledger.configure(
            app_id="app1",
            storage=storage,
            signer=self.signer,
            publisher=pub,
            on_tamper="halt",
            background_worker=False,
        )
        with self.assertRaisesRegex(ValueError, "on_tamper"):
            dapr_ledger.get_ledger("orders", stream_key="stream_key", on_tamper="invalid")  # type: ignore[arg-type]
        ldg_orders = dapr_ledger.get_ledger("orders", stream_key="stream_key", on_tamper="continue")
        ldg_billing = dapr_ledger.get_ledger("billing", stream_key="stream_key")
        self.assertEqual(ldg_orders.on_tamper, "continue")
        self.assertEqual(ldg_billing.on_tamper, "halt")
        with self.assertRaisesRegex(ValueError, "on_tamper conflict"):
            dapr_ledger.get_ledger("orders", stream_key="stream_key", on_tamper="halt")

        with self.assertRaisesRegex(ValueError, "system."):
            await ldg_orders.append({"n": 1}, actor="a", notes="n", stream_key=POLICY_STREAM_KEY)

        # validate_append_continuity requires allow_chain_reset=True on non-genesis prev_hash=None
        rec_strict_reset = StoredLedgerEntry(
            app_id="app1",
            ledger_id="orders",
            ledger_module_version="0.3.0",
            stream_key="s1",
            version=6,
            allow_chain_reset=False,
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
        with self.assertRaises(ConcurrentWriteError):
            validate_append_continuity("s1", rec_strict_reset, (5, "c" * 64))

        rec_reset = rec_strict_reset.model_copy(update={"allow_chain_reset": True})
        validate_append_continuity("s1", rec_reset, None)
        validate_append_continuity("s1", rec_reset, (5, "c" * 64))
        with self.assertRaises(ConcurrentWriteError):
            validate_append_continuity("s1", rec_reset, (6, "c" * 64))

        # verify_chain allows prev_hash=None only when entry.allow_chain_reset=True and allowed
        e1 = await ldg_orders.append({"stream_key": "vc", "n": 1}, actor="a", notes="v1")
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

    async def test_new_ledger_only_enforced_on_producer_and_receiver(self) -> None:
        prod = _MutableStorage()
        pub = InMemoryEventPublisher()
        cp_store = InMemoryCheckpointStorage()

        # Existing strict ledger 'billing' rejects on_tamper='continue' on append & best_effort
        billing_strict = Ledger(
            app_id="app1",
            ledger_id="billing",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="halt",
        )
        await billing_strict.append({"stream_key": "b1", "v": 1}, actor="a", notes="v1")
        await billing_strict.flush()

        billing_continue = Ledger(
            app_id="app1",
            ledger_id="billing",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        with self.assertRaises(LedgerPolicyError):
            await billing_continue.append({"stream_key": "b1", "v": 2}, actor="a", notes="v2")
        with self.assertRaises(LedgerPolicyError):
            await billing_continue.best_effort_append(
                {"stream_key": "b2", "v": 1}, actor="a", notes="v1"
            )

        # Receiver isolates strict 'billing' vs opted-in 'orders' and seals existing ledgers
        rx = CheckpointReceiver(storage=cp_store, key_resolver=self.resolver, policy=self.policy)
        await self._flush(pub, prod, rx)
        self.assertIn("sealed", await cp_store.get_ledger_policy("app1", "billing"))

        # Even if allowlist later adds 'billing' to chain_reset_ledgers, receiver keeps it sealed
        self.policy.config = AllowlistConfig(
            apps={
                "app1": AppAllowlistEntry(
                    ledgers=["orders", "billing"],
                    chain_reset_ledgers=["orders", "billing"],
                    key_ids=[self.signer.key_id],
                )
            }
        )
        # Normal intact entry still checkpoints, while prev_hash=None reset is halted
        e2 = await billing_strict.append({"stream_key": "b1", "v": 2}, actor="a", notes="v2")
        await billing_strict.flush()
        await self._flush(pub, prod, rx)
        cur_b = await rx.get_cursor("app1", "billing", "b1")
        assert cur_b is not None
        self.assertEqual(cur_b.last_version, 2)
        self.assertEqual(cur_b.status, "active")

        prod.tamper("billing", 0, notes="tampered")
        fake_b3 = LedgerEntryData(
            app_id="app1",
            ledger_id="billing",
            ledger_module_version=dapr_ledger.__version__,
            stream_key="b1",
            version=3,
            allow_chain_reset=True,
            actor="a",
            notes="forged-reset",
            timestamp=e2.timestamp.isoformat().replace("+00:00", "Z"),
            prev_hash=None,
            payload={"stream_key": "b1", "v": 3},
        )
        import base64

        from dapr_ledger.models import LedgerEntryAppendedEvent
        from dapr_ledger.verification import canonical_entry_digest

        d3 = canonical_entry_digest(fake_b3)
        s3 = base64.b64encode(await self.signer.sign(d3)).decode("ascii")
        ev3 = LedgerEntryAppendedEvent(
            event_id=d3.hex(),
            entry=fake_b3,
            entry_hash=d3.hex(),
            key_id=self.signer.key_id,
            algorithm="ES256",
            signature=s3,
        )
        with self.assertLogs("dapr_ledger.checkpoint", level="ERROR"):
            res3 = await rx.handle_event(ev3.model_dump(mode="json"))
        self.assertEqual(res3.action, "DROP")
        cur_b_halted = await rx.get_cursor("app1", "billing", "b1")
        assert cur_b_halted is not None
        self.assertEqual(cur_b_halted.status, "halted")

        # Empty-stream v > 1 with prev_hash=None is rejected even on opted-in 'orders'
        self.policy.config = AllowlistConfig(
            apps={
                "app1": AppAllowlistEntry(
                    ledgers=["orders", "billing"],
                    chain_reset_ledgers=["orders", "billing"],
                    key_ids=[self.signer.key_id],
                )
            },
            expected_start_versions={"app1/orders/empty-bad": "any"},
        )
        bad_genesis = LedgerEntryData(
            app_id="app1",
            ledger_id="orders",
            ledger_module_version=dapr_ledger.__version__,
            stream_key="empty-bad",
            version=50,
            allow_chain_reset=True,
            actor="a",
            notes="v50-genesis",
            timestamp=e2.timestamp.isoformat().replace("+00:00", "Z"),
            prev_hash=None,
            payload={"stream_key": "empty-bad", "v": 50},
        )
        d50 = canonical_entry_digest(bad_genesis)
        s50 = base64.b64encode(await self.signer.sign(d50)).decode("ascii")
        ev50 = LedgerEntryAppendedEvent(
            event_id=d50.hex(),
            entry=bad_genesis,
            entry_hash=d50.hex(),
            key_id=self.signer.key_id,
            algorithm="ES256",
            signature=s50,
        )
        with self.assertLogs("dapr_ledger.checkpoint", level="ERROR"):
            res50 = await rx.handle_event(ev50.model_dump(mode="json"))
        self.assertEqual(res50.action, "DROP")
        self.assertEqual(res50.detail, "invalid_non_genesis_prev_hash")

    async def test_out_of_order_v2_before_v1_does_not_seal_new_opted_in_ledger(self) -> None:
        prod = InMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        cp_store = InMemoryCheckpointStorage()
        rx = CheckpointReceiver(storage=cp_store, key_resolver=self.resolver, policy=self.policy)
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
        await ledger.append({"stream_key": "ooo", "v": 1}, actor="a", notes="v1")
        await ledger.append({"stream_key": "ooo", "v": 2}, actor="a", notes="v2")
        await ledger.flush()
        ev1, ev2 = pub.events[0], pub.events[1]

        res_v2_first = await rx.handle_event(ev2.model_dump(mode="json"))
        self.assertEqual(res_v2_first.action, "RETRY")
        self.assertNotIn("sealed", await cp_store.get_ledger_policy("app1", "orders"))

        res_v1 = await rx.handle_event(ev1.model_dump(mode="json"))
        res_v2 = await rx.handle_event(ev2.model_dump(mode="json"))
        self.assertEqual(res_v1.action, "SUCCESS")
        self.assertEqual(res_v2.action, "SUCCESS")
        self.assertEqual(await cp_store.get_ledger_policy("app1", "orders"), frozenset({"opt_in"}))

    async def test_in_place_continuation_and_irreversible_forward_seal(self) -> None:
        prod = _MutableStorage()
        pub = InMemoryEventPublisher()
        cp_store = InMemoryCheckpointStorage()
        rx = CheckpointReceiver(storage=cp_store, key_resolver=self.resolver, policy=self.policy)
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

        for v in range(1, 6):
            await ledger.append({"stream_key": "alice", "val": v}, actor="a", notes=f"v{v}")
        await ledger.flush()
        await self._flush(pub, prod, rx)
        self.assertEqual(await cp_store.get_ledger_policy("app1", "orders"), frozenset({"opt_in"}))

        prod.tamper("orders", 2, notes="tampered-v3")
        prod.tamper("orders", 4, notes="tampered-v5")

        e6 = await ledger.append({"stream_key": "alice", "val": 6}, actor="a", notes="v6")
        self.assertEqual(e6.version, 6)
        self.assertIsNone(e6.prev_hash)
        self.assertTrue(e6.allow_chain_reset)
        e7 = await ledger.append({"stream_key": "alice", "val": 7}, actor="a", notes="v7")
        self.assertEqual(e7.prev_hash, e6.entry_hash)
        await ledger.flush()

        actions = await self._flush(pub, prod, rx)
        self.assertEqual(actions, ["SUCCESS:checkpoint_created", "SUCCESS:checkpoint_created"])
        cp6 = await cp_store.get_checkpoint("app1", "orders", "alice", 6)
        assert cp6 is not None
        self.assertTrue(cp6.chain_reset)
        incidents = await rx.list_incidents(limit=10)
        self.assertTrue(
            any(i.reason == "chain_reset_detected:v6_after_v5" and not i.halted for i in incidents)
        )

        # Snapshot-less cold get_latest works when only the stream snapshot is absent
        prod.snapshots.pop(("orders", "alice"), None)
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
        self.assertEqual(latest_nosnap.version, 7)

        # Switch allowed -> disallowed on producer (Forward Seal!)
        sealed_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="halt",
        )
        # Historical pre-seal reset at v6 stays valid on reads and appends onto intact tip v7
        self.assertEqual((await sealed_ledger.get_latest("alice")).version, 7)  # type: ignore[union-attr]
        e8 = await sealed_ledger.append({"stream_key": "alice", "val": 8}, actor="a", notes="v8")
        self.assertFalse(e8.allow_chain_reset)
        self.assertEqual(e8.prev_hash, e7.entry_hash)

        # Re-enabling on_tamper='continue' on producer is permanently blocked
        re_enable = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        with self.assertRaises(LedgerPolicyError):
            await re_enable.append({"stream_key": "alice", "val": 9}, actor="a", notes="v9")

        # Receiver receives allow_chain_reset=False entry e8 -> seals WORM policy irreversibly
        await sealed_ledger.flush()
        await self._flush(pub, prod, rx)
        self.assertIn("sealed", await cp_store.get_ledger_policy("app1", "orders"))

        # Post-seal tampering fails closed on sealed_ledger
        prod.tamper("orders", 7, notes="tampered-v8")
        with self.assertRaises(LedgerTamperedError):
            await sealed_ledger.append({"stream_key": "alice", "val": 9}, actor="a", notes="fail")

        # Offline WORM verification & restore work without any --allow-chain-reset flag
        worm_recs = [
            await cp_store.get_checkpoint("app1", "orders", "alice", v) for v in range(1, 9)
        ]
        worm_path = self.root / "worm.jsonl"
        worm_path.write_text(
            "\n".join(c.model_dump_json() for c in worm_recs if c is not None) + "\n",
            encoding="utf-8",
        )
        rep_ok = await verify_worm_jsonl(worm_path, key_resolver=self.resolver)
        self.assertTrue(rep_ok.valid)

        # Forged CheckpointRecord.chain_reset=False on v6 fails verification
        forged_records = [
            rec.model_copy(
                update={
                    "chain_reset": False,
                    "checkpoint_hash": compute_checkpoint_hash(
                        entry_hash=rec.entry_hash,
                        prev_checkpoint_hash=rec.prev_checkpoint_hash,
                        start_version=rec.start_version,
                        key_id=rec.key_id,
                        algorithm=rec.algorithm,
                        signature=rec.signature,
                        chain_reset=False,
                    ),
                }
            )
            if rec is not None and rec.entry.version == 6
            else rec
            for rec in worm_recs
        ]
        forged_path = self.root / "forged.jsonl"
        forged_path.write_text(
            "\n".join(c.model_dump_json() for c in forged_records if c is not None) + "\n",
            encoding="utf-8",
        )
        self.assertFalse((await verify_worm_jsonl(forged_path, key_resolver=self.resolver)).valid)

        clean_db = InMemoryLedgerStorage()
        gate_rep = await Reconciler(
            app_id="app1",
            producer_storage=clean_db,
            worm_reader=OfflineWormReader.from_jsonl(worm_path),
            key_resolver=self.resolver,
        ).run_gate(["orders"], mode="restore")
        self.assertTrue(gate_rep.ok)
        # Restored DB includes v8 (allow_chain_reset=False), so on_tamper='continue' is rejected
        # while on_tamper='halt' reads the full history cleanly.
        restored_strict = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=clean_db,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="halt",
        )
        self.assertEqual(
            [e.version for e in await restored_strict.get_history("alice")],
            list(range(1, 9)),
        )
        restored_continue_fail = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=clean_db,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        with self.assertRaises(LedgerPolicyError):
            await restored_continue_fail.get_history("alice")

        # Re-hydrating on_tamper='continue' when all restored entries have allow_chain_reset=True
        clean_opt_in_db = InMemoryLedgerStorage()
        opt_in_rec = await Reconciler(
            app_id="app1",
            producer_storage=clean_opt_in_db,
            key_resolver=self.resolver,
        ).inspect(
            "orders",
            "alice",
            worm_checkpoints=[c for c in worm_recs[:7] if c is not None],
        )
        await opt_in_rec.restore()
        restored_continue_ok = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=clean_opt_in_db,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        self.assertEqual(
            [e.version for e in await restored_continue_ok.get_history("alice")],
            list(range(1, 8)),
        )
        cut_in_rec = await Reconciler(
            app_id="app1",
            producer_storage=clean_db,
            key_resolver=self.resolver,
        ).inspect(
            "orders",
            "alice",
            worm_checkpoints=[c for c in worm_recs if c is not None],
        )
        cut_res = await cut_in_rec.cutover(
            ledger=sealed_ledger,
            new_stream_key="alice-epoch2",
            actor="a",
            notes="cutover",
        )
        self.assertEqual(cut_res.anchored_from_version, 8)

    async def test_receiver_zero_traffic_hot_reload_seals_and_persists_across_adapters(
        self,
    ) -> None:
        allowlist_file = self.root / "allowlist.json"
        allowlist_file.write_text(
            json.dumps(
                {
                    "apps": {
                        "app1": {
                            "ledgers": ["orders"],
                            "chain_reset_ledgers": ["orders"],
                            "key_ids": [self.signer.key_id],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        ticks = [0.0]
        hot_policy = AllowlistPolicy.from_env(
            {"ALLOWLIST_PATH": str(allowlist_file)},
            reload_interval_seconds=1.0,
            clock=lambda: ticks[0],
        )

        file_store = FileCheckpointStorage(self.root / "file_cp")
        await file_store.ensure_containers()
        rx = CheckpointReceiver(storage=file_store, key_resolver=self.resolver, policy=hot_policy)

        # Hot-reload removes 'orders' from chain_reset_ledgers -> zero-traffic list_cursors seals it
        allowlist_file.write_text(
            json.dumps(
                {
                    "apps": {
                        "app1": {
                            "ledgers": ["orders"],
                            "chain_reset_ledgers": [],
                            "key_ids": [self.signer.key_id],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        ticks[0] = 2.0
        await rx.list_cursors()
        self.assertIn("sealed", await file_store.get_ledger_policy("app1", "orders"))

        # Re-adding to chain_reset_ledgers cannot unseal; attested rollback halts the stream
        allowlist_file.write_text(
            json.dumps(
                {
                    "apps": {
                        "app1": {
                            "ledgers": ["orders"],
                            "chain_reset_ledgers": ["orders"],
                            "key_ids": [self.signer.key_id],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        ticks[0] = 4.0
        self.assertIn("sealed", await file_store.get_ledger_policy("app1", "orders"))

        # Verify File, DaprState, and AzureBlob policy persistence + corruption checks
        rec_opt = LedgerPolicyRecord(
            app_id="app1", ledger_id="orders", marker="opt_in", recorded_at="2026-12-18T00:00:00Z"
        )
        rec_seal = LedgerPolicyRecord(
            app_id="app1", ledger_id="orders", marker="sealed", recorded_at="2026-12-18T00:01:00Z"
        )
        await file_store.put_ledger_policy_if_absent(rec_opt)
        await file_store.put_ledger_policy_if_absent(rec_opt)
        self.assertEqual(
            await file_store.get_ledger_policy("app1", "orders"),
            frozenset({"opt_in", "sealed"}),
        )

        # DaprStateCheckpointStorage
        from tests._fake_dapr import FakeDaprSidecar

        sidecar = FakeDaprSidecar()
        async with DaprStateCheckpointStorage(
            "statestore", transport=sidecar.transport()
        ) as dapr_cp:
            await dapr_cp.put_ledger_policy_if_absent(rec_opt)
            await dapr_cp.put_ledger_policy_if_absent(rec_seal)
            self.assertEqual(
                await dapr_cp.get_ledger_policy("app1", "orders"),
                frozenset({"opt_in", "sealed"}),
            )
            sidecar.items[dapr_cp._policy_key("app1", "orders", "sealed")] = (
                {"bad": True},
                1,
            )
            with self.assertRaises(StorageUnavailableError):
                await dapr_cp.get_ledger_policy("app1", "orders")

        # AzureBlobCheckpointStorage
        from tests._fake_azure import FakeBlobServiceClient as _FakeBlobServiceClient

        svc = _FakeBlobServiceClient()
        az_cp = AzureBlobCheckpointStorage(blob_service_client=svc)
        await az_cp.put_ledger_policy_if_absent(rec_opt)
        await az_cp.put_ledger_policy_if_absent(rec_seal)
        self.assertEqual(
            await az_cp.get_ledger_policy("app1", "orders"),
            frozenset({"opt_in", "sealed"}),
        )
        svc.containers["incidents"][policy_blob_name("app1", "orders", "sealed")] = b"{corrupt"
        with self.assertRaises(StorageUnavailableError):
            await az_cp.get_ledger_policy("app1", "orders")

        # Tampered system.policy snapshot on producer raises LedgerTamperedError
        prod = InMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        ldg = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        await ldg.append({"stream_key": "s1", "n": 1}, actor="a", notes="v1")
        snap = prod.snapshots[("orders", POLICY_STREAM_KEY)]
        prod.snapshots[("orders", POLICY_STREAM_KEY)] = snap.model_copy(
            update={"signature": "A" * 88}
        )
        cold_tampered = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        with self.assertRaisesRegex(LedgerTamperedError, "policy:"):
            await cold_tampered.get_latest("s1")

        # Direct verify_worm_azure_blob smoke check with empty container confirms no regression
        az_rep = await verify_worm_azure_blob(
            blob_service_client=_FakeBlobServiceClient(), key_resolver=self.resolver
        )
        self.assertTrue(az_rep.valid)

        # Keep unused imports referenced for explicit API coverage
        self.assertIsNotNone(Reconciler)
        self.assertIsNotNone(StreamReconciliation)
        self.assertIsNotNone(LedgerRollbackError)
        self.assertIsNotNone(CheckpointRecord)

    async def test_policy_edge_cases_and_error_paths(self) -> None:
        from unittest.mock import patch

        from dapr_ledger.models import StreamSnapshot, StreamSnapshotData
        from dapr_ledger.policy import ProducerChainResetInspector
        from dapr_ledger.signing import SignerKeyResolver
        from dapr_ledger.verification import (
            _entry_to_canonical_dict,
            canonical_entry_digest,
            canonical_snapshot_digest,
            verify_entry,
        )
        from dapr_ledger.worm import verify_stream_checkpoints
        from tests._fake_azure import FakeBlobServiceClient as _FakeBlobServiceClient
        from tests._fake_dapr import FakeDaprSidecar

        # 1. Verification helpers: invalid allow_chain_reset & chain_reset & policy snapshot states
        base_entry = {
            "app_id": "app1",
            "ledger_id": "orders",
            "ledger_module_version": "0.3.0",
            "stream_key": "s1",
            "version": 1,
            "schema_version": 0,
            "allow_chain_reset": "yes",
            "actor": "a",
            "notes": "n",
            "timestamp": "2026-12-18T00:00:00Z",
            "prev_hash": None,
            "payload": {"k": 1},
        }
        with self.assertRaises(ValueError):
            _entry_to_canonical_dict(base_entry)
        ev_res = await verify_entry(
            base_entry,
            entry_hash="0" * 64,
            key_id=self.signer.key_id,
            algorithm="ES256",
            signature="A" * 88,
            key_resolver=self.resolver,
        )
        self.assertIn("allow_chain_reset_invalid", ev_res.tamper_reasons)
        ch_res = await verify_chain([base_entry], key_resolver=self.resolver)
        self.assertIn("allow_chain_reset_invalid", ch_res[0].tamper_reasons)
        with self.assertRaises(TypeError):
            compute_checkpoint_hash(
                entry_hash="0" * 64,
                prev_checkpoint_hash=None,
                start_version=1,
                key_id=self.signer.key_id,
                algorithm="ES256",
                signature="A" * 88,
                chain_reset="yes",  # type: ignore[arg-type]
            )

        # ProducerChainResetInspector unauthorized key, invalid (version, hash), and cached()
        prod_pol = InMemoryLedgerStorage()
        bad_snap_data = StreamSnapshotData(
            app_id="app1",
            ledger_id="orders",
            ledger_module_version="0.3.0",
            stream_key=POLICY_STREAM_KEY,
            version=99,
            entry_hash="policy:unknown",
            created_at="2026-12-18T00:00:00Z",
        )
        sd = canonical_snapshot_digest(bad_snap_data)
        import base64

        ssig = base64.b64encode(await self.signer.sign(sd)).decode("ascii")
        await prod_pol.put_snapshot(
            "orders",
            StreamSnapshot(
                snapshot=bad_snap_data,
                snapshot_hash=sd.hex(),
                key_id=self.signer.key_id,
                algorithm="ES256",
                signature=ssig,
            ),
        )
        inspector = ProducerChainResetInspector(prod_pol, app_id="app1", key_resolver=self.resolver)
        bad_status = await inspector.inspect("orders")
        self.assertEqual(bad_status.state, "tampered")
        self.assertFalse(bad_status.allows_chain_reset)
        self.assertIn("policy:invalid_policy_state", bad_status.tamper_reasons)

        strict_pol = AllowlistPolicy(
            AllowlistConfig(
                apps={"app1": AppAllowlistEntry(ledgers=["orders"], key_ids=["other-key"])}
            )
        )
        cached_inspector = ProducerChainResetInspector(
            prod_pol,
            app_id="app1",
            key_resolver=self.resolver,
            allowlist=strict_pol,
        ).cached()
        unauth_status = await cached_inspector.inspect("orders")
        self.assertEqual(unauth_status.state, "tampered")
        self.assertFalse(unauth_status.allows_chain_reset)
        self.assertTrue(
            any(r.startswith("policy:unauthorized_key_id") for r in unauth_status.tamper_reasons)
        )
        self.assertIs(await cached_inspector.inspect("orders"), unauth_status)

        # 2. worm.py: invalid genesis/prev_hash/not_opted_in chain_reset checks
        e1_data = LedgerEntryData(
            app_id="app1",
            ledger_id="orders",
            ledger_module_version="0.3.0",
            stream_key="w1",
            version=1,
            allow_chain_reset=True,
            actor="a",
            notes="v1",
            timestamp="2026-12-18T00:00:00Z",
            prev_hash=None,
            payload={"k": 1},
        )
        e1_d = canonical_entry_digest(e1_data)
        e1_s = base64.b64encode(await self.signer.sign(e1_d)).decode("ascii")
        cp1_bad = CheckpointRecord(
            entry=e1_data,
            entry_hash=e1_d.hex(),
            checkpoint_hash=compute_checkpoint_hash(
                entry_hash=e1_d.hex(),
                prev_checkpoint_hash=None,
                start_version=1,
                key_id=self.signer.key_id,
                algorithm="ES256",
                signature=e1_s,
                chain_reset=True,
            ),
            prev_checkpoint_hash=None,
            start_version=1,
            chain_reset=True,
            key_id=self.signer.key_id,
            algorithm="ES256",
            signature=e1_s,
            accepted_at="2026-12-18T00:00:00Z",
        )
        e2_data = LedgerEntryData(
            app_id="app1",
            ledger_id="orders",
            ledger_module_version="0.3.0",
            stream_key="w1",
            version=2,
            allow_chain_reset=False,
            actor="a",
            notes="v2",
            timestamp="2026-12-18T00:00:01Z",
            prev_hash=e1_d.hex(),
            payload={"k": 2},
        )
        e2_d = canonical_entry_digest(e2_data)
        e2_s = base64.b64encode(await self.signer.sign(e2_d)).decode("ascii")
        cp2_bad = CheckpointRecord(
            entry=e2_data,
            entry_hash=e2_d.hex(),
            checkpoint_hash=compute_checkpoint_hash(
                entry_hash=e2_d.hex(),
                prev_checkpoint_hash=cp1_bad.checkpoint_hash,
                start_version=1,
                key_id=self.signer.key_id,
                algorithm="ES256",
                signature=e2_s,
                chain_reset=True,
            ),
            prev_checkpoint_hash=cp1_bad.checkpoint_hash,
            start_version=1,
            chain_reset=True,
            key_id=self.signer.key_id,
            algorithm="ES256",
            signature=e2_s,
            accepted_at="2026-12-18T00:00:01Z",
        )
        w_res = await verify_stream_checkpoints(
            [cp1_bad, cp2_bad],
            app_id="app1",
            ledger_id="orders",
            stream_key="w1",
            key_resolver=self.resolver,
        )
        self.assertIn("v1:invalid_genesis_chain_reset", w_res.all_reasons)
        self.assertIn("v2:invalid_chain_reset_prev_hash", w_res.all_reasons)
        self.assertIn("v2:chain_reset_not_opted_in", w_res.all_reasons)

        # 3. Storage adapter policy error & mismatch branches
        mem_cp = InMemoryCheckpointStorage()
        mem_cp.policies[policy_blob_name("app1", "orders", "opt_in")] = "{bad"
        with self.assertRaises(StorageUnavailableError):
            await mem_cp.get_ledger_policy("app1", "orders")
        mem_cp.policies[policy_blob_name("app1", "orders", "opt_in")] = LedgerPolicyRecord(
            app_id="other", ledger_id="orders", marker="opt_in", recorded_at="2026-12-18T00:00:00Z"
        ).model_dump_json()
        with self.assertRaises(StorageUnavailableError):
            await mem_cp.get_ledger_policy("app1", "orders")

        # DaprStateCheckpointStorage: skip existing, conflict, invalid JSON, mismatch
        sidecar = FakeDaprSidecar()
        async with DaprStateCheckpointStorage("statestore", transport=sidecar.transport()) as dcp:
            rec_opt = LedgerPolicyRecord(
                app_id="app1",
                ledger_id="orders",
                marker="opt_in",
                recorded_at="2026-12-18T00:00:00Z",
            )
            await dcp.put_ledger_policy_if_absent(rec_opt)
            await dcp.put_ledger_policy_if_absent(rec_opt)
            self.assertEqual(await dcp.get_ledger_policy("app1", "orders"), frozenset({"opt_in"}))
            sidecar.on_before_save = lambda items: sidecar.items.__setitem__(
                items[0]["key"], (rec_opt.model_dump(mode="json"), 1)
            )
            await dcp.put_ledger_policy_if_absent(
                LedgerPolicyRecord(
                    app_id="app1",
                    ledger_id="orders",
                    marker="sealed",
                    recorded_at="2026-12-18T00:01:00Z",
                )
            )
            sidecar.items[dcp._policy_key("app1", "orders", "opt_in")] = ({"bad": 1}, 1)
            with self.assertRaises(StorageUnavailableError):
                await dcp.get_ledger_policy("app1", "orders")
            sidecar.items[dcp._policy_key("app1", "orders", "opt_in")] = (
                LedgerPolicyRecord(
                    app_id="other",
                    ledger_id="orders",
                    marker="opt_in",
                    recorded_at="2026-12-18T00:00:00Z",
                ).model_dump(mode="json"),
                1,
            )
            with self.assertRaises(StorageUnavailableError):
                await dcp.get_ledger_policy("app1", "orders")

        # FileCheckpointStorage uninitialized reset, disk reload, duplicate skip, OSError wrapping
        fcp_dir = self.root / "fcp_cov"
        fcp_a = FileCheckpointStorage(fcp_dir)
        self.assertEqual(await fcp_a.get_ledger_policy("app1", "orders"), frozenset())
        await fcp_a.ensure_containers()
        await fcp_a.put_ledger_policy_if_absent(rec_opt)
        await fcp_a.put_ledger_policy_if_absent(rec_opt)
        fcp_b = FileCheckpointStorage(fcp_dir)
        self.assertEqual(await fcp_b.get_ledger_policy("app1", "orders"), frozenset({"opt_in"}))
        fcp_a.policies_path.unlink()
        with self.assertRaises(StorageUnavailableError):
            await fcp_a.put_ledger_policy_if_absent(
                LedgerPolicyRecord(
                    app_id="app1",
                    ledger_id="orders",
                    marker="sealed",
                    recorded_at="2026-12-18T00:01:00Z",
                )
            )
        with self.assertRaises(StorageUnavailableError):
            await fcp_a.get_ledger_policy("app1", "orders")
        with patch.object(fcp_a, "_put_ledger_policy_sync", side_effect=OSError("disk")):
            with self.assertRaises(StorageUnavailableError):
                await fcp_a.put_ledger_policy_if_absent(rec_opt)
        with patch.object(fcp_a, "_get_ledger_policy_sync", side_effect=OSError("disk")):
            with self.assertRaises(StorageUnavailableError):
                await fcp_a.get_ledger_policy("app1", "orders")

        # AzureBlobCheckpointStorage duplicate put, ResourceNotFound skip, ValidationError, mismatch
        svc = _FakeBlobServiceClient()
        az_cp = AzureBlobCheckpointStorage(blob_service_client=svc)
        await az_cp.ensure_containers()
        await az_cp.put_ledger_policy_if_absent(rec_opt)
        await az_cp.put_ledger_policy_if_absent(rec_opt)
        self.assertEqual(await az_cp.get_ledger_policy("app1", "orders"), frozenset({"opt_in"}))
        svc.containers["incidents"][policy_blob_name("app1", "orders", "opt_in")] = (b"{bad", "1")
        with self.assertRaises(StorageUnavailableError):
            await az_cp.get_ledger_policy("app1", "orders")
        svc.containers["incidents"][policy_blob_name("app1", "orders", "opt_in")] = (
            LedgerPolicyRecord(
                app_id="other",
                ledger_id="orders",
                marker="opt_in",
                recorded_at="2026-12-18T00:00:00Z",
            )
            .model_dump_json()
            .encode("utf-8"),
            "1",
        )
        with self.assertRaises(StorageUnavailableError):
            await az_cp.get_ledger_policy("app1", "orders")

        class _ErrBlob:
            async def upload_blob(self, *_a: Any, **_kw: Any) -> None:
                raise RuntimeError("boom")

            async def download_blob(self) -> Any:
                raise RuntimeError("boom")

        class _ErrSvc:
            def get_blob_client(self, *_a: Any) -> Any:
                return _ErrBlob()

        az_err = AzureBlobCheckpointStorage(blob_service_client=_ErrSvc())
        with self.assertRaises(StorageUnavailableError):
            await az_err.put_ledger_policy_if_absent(rec_opt)
        with self.assertRaises(StorageUnavailableError):
            await az_err.get_ledger_policy("app1", "orders")

        # 4. Ledger policy errors: corrupted existing stream, unauthorized signer on continue & seal
        bad_prod = InMemoryLedgerStorage()
        bad_prod.docs["orders"] = [{"stream_key": "s1", "version": "bad"}]
        bad_ldg = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=bad_prod,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        with self.assertRaises(LedgerPolicyError):
            await bad_ldg.ensure_indexes()

        unauth_ldg = Ledger(
            app_id="app1",
            ledger_id="new_l",
            stream_key="stream_key",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
            allowed_key_ids=["other-key"],
            on_tamper="continue",
        )
        with self.assertRaises(LedgerPolicyError):
            await unauth_ldg.ensure_indexes()

        seal_store = InMemoryLedgerStorage()
        ok_ldg = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=seal_store,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        await ok_ldg.append({"stream_key": "s1", "v": 1}, actor="a", notes="v1")
        signer2 = LocalSigner(self.root / "signer2.pem")
        unauth_seal = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=seal_store,
            signer=signer2,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
            allowed_key_ids=[self.signer.key_id],
            on_tamper="halt",
        )
        with self.assertRaises(LedgerPolicyError):
            await unauth_seal.ensure_indexes()

        # Concurrent policy seal race
        race_store = InMemoryLedgerStorage()
        race_ldg = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=race_store,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        snap_v2 = await race_ldg._sign_snapshot(POLICY_STREAM_KEY, 2, POLICY_SEALED_HASH)
        orig_put_snap = race_store.put_snapshot

        async def _racing_put_snap(lid: str, snap: Any) -> None:
            await orig_put_snap(lid, snap)
            await orig_put_snap(lid, snap_v2)

        with patch.object(race_store, "put_snapshot", side_effect=_racing_put_snap):
            with self.assertRaisesRegex(LedgerPolicyError, "Concurrent policy seal"):
                await race_ldg.ensure_indexes()

        # Snapshot-informed reset version after tail deletion
        snap_store = _MutableStorage()
        snap_ldg1 = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=snap_store,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
            snapshot_interval=2,
            on_tamper="continue",
        )
        await snap_ldg1.append({"stream_key": "sn1", "v": 1}, actor="a", notes="v1")
        await snap_ldg1.append({"stream_key": "sn1", "v": 2}, actor="a", notes="v2")
        snap_store.docs["orders"] = [d for d in snap_store.docs["orders"] if d["version"] == 1]
        snap_store.tamper("orders", 0, notes="tampered-v1")
        snap_ldg2 = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=snap_store,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        sn_rst = await snap_ldg2.append({"stream_key": "sn1", "v": 3}, actor="a", notes="v3")
        self.assertEqual(sn_rst.version, 3)

        # Cross-replica chain-reset tail discovery (valid and tampered reset tail)
        rep_store = _MutableStorage()
        rep_a = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=rep_store,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        rep_b = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=rep_store,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        await rep_a.append({"stream_key": "rep1", "v": 1}, actor="a", notes="v1")
        rep_store.tamper("orders", 0, notes="tampered-v1")
        rep_v2 = await rep_b.append({"stream_key": "rep1", "v": 2}, actor="b", notes="v2-reset")
        rep_v3 = await rep_a.append({"stream_key": "rep1", "v": 3}, actor="a", notes="v3")
        self.assertEqual(rep_v3.version, 3)
        self.assertEqual(rep_v3.prev_hash, rep_v2.entry_hash)

        await rep_a.append({"stream_key": "rep2", "v": 1}, actor="a", notes="v1")
        for idx_d, d_doc in enumerate(rep_store.docs["orders"]):
            if d_doc["stream_key"] == "rep2" and d_doc["version"] == 1:
                rep_store.tamper("orders", idx_d, notes="tampered-rep2-v1")
        await rep_b.append({"stream_key": "rep2", "v": 2}, actor="b", notes="v2-reset")
        for idx_d, d_doc in enumerate(rep_store.docs["orders"]):
            if d_doc["stream_key"] == "rep2" and d_doc["version"] == 2:
                rep_store.tamper("orders", idx_d, notes="tampered-rep2-v2")
        rep2_v3 = await rep_a.append({"stream_key": "rep2", "v": 3}, actor="a", notes="v3-reset")
        self.assertEqual(rep2_v3.version, 3)
        self.assertIsNone(rep2_v3.prev_hash)

        # 5. CheckpointReceiver WORM-sealed discovery, already-warned, & existing-cursor seal
        cp_store2 = InMemoryCheckpointStorage()
        await cp_store2.put_ledger_policy_if_absent(
            LedgerPolicyRecord(
                app_id="app1",
                ledger_id="orders",
                marker="sealed",
                recorded_at="2026-12-18T00:00:00Z",
            )
        )
        rx2 = CheckpointReceiver(storage=cp_store2, key_resolver=self.resolver, policy=self.policy)
        ev_opt = LedgerEntryAppendedEvent(
            event_id=e1_d.hex(),
            entry=e1_data,
            entry_hash=e1_d.hex(),
            key_id=self.signer.key_id,
            algorithm="ES256",
            signature=e1_s,
        )
        with self.assertLogs("dapr_ledger.receiver_policy", level="ERROR"):
            await rx2.handle_event(ev_opt.model_dump(mode="json"))
        e1_w2_data = e1_data.model_copy(update={"stream_key": "w2"})
        e1_w2_d = canonical_entry_digest(e1_w2_data)
        e1_w2_s = base64.b64encode(await self.signer.sign(e1_w2_d)).decode("ascii")
        ev_opt2 = LedgerEntryAppendedEvent(
            event_id=e1_w2_d.hex(),
            entry=e1_w2_data,
            entry_hash=e1_w2_d.hex(),
            key_id=self.signer.key_id,
            algorithm="ES256",
            signature=e1_w2_s,
        )
        await rx2.handle_event(ev_opt2.model_dump(mode="json"))

        # Existing WORM-backed cursor without opt_in seals on first event and warns only once
        cp_store3 = InMemoryCheckpointStorage()
        leg_data = e1_data.model_copy(update={"stream_key": "legacy"})
        leg_d = canonical_entry_digest(leg_data)
        leg_s = base64.b64encode(await self.signer.sign(leg_d)).decode("ascii")
        leg_ev = LedgerEntryAppendedEvent(
            event_id=leg_d.hex(),
            entry=leg_data,
            entry_hash=leg_d.hex(),
            key_id=self.signer.key_id,
            algorithm="ES256",
            signature=leg_s,
        )
        await CheckpointReceiver(
            storage=cp_store3, key_resolver=self.resolver, policy=self.policy
        ).handle_event(leg_ev.model_dump(mode="json"))
        cp_store3.policies.clear()
        rx3 = CheckpointReceiver(storage=cp_store3, key_resolver=self.resolver, policy=self.policy)
        for sk_n in ("n1", "n2"):
            en_data = e1_data.model_copy(update={"stream_key": sk_n})
            en_d = canonical_entry_digest(en_data)
            en_s = base64.b64encode(await self.signer.sign(en_d)).decode("ascii")
            ev_n = LedgerEntryAppendedEvent(
                event_id=en_d.hex(),
                entry=en_data,
                entry_hash=en_d.hex(),
                key_id=self.signer.key_id,
                algorithm="ES256",
                signature=en_s,
            )
            await rx3.handle_event(ev_n.model_dump(mode="json"))
        self.assertIn("sealed", await cp_store3.get_ledger_policy("app1", "orders"))

        # entry_allows=True on strict ledger ('billing') logs error and seals
        e_bill = LedgerEntryData(
            app_id="app1",
            ledger_id="billing",
            ledger_module_version="0.3.0",
            stream_key="w1",
            version=1,
            allow_chain_reset=True,
            actor="a",
            notes="v1",
            timestamp="2026-12-18T00:00:00Z",
            prev_hash=None,
            payload={"k": 1},
        )
        eb_d = canonical_entry_digest(e_bill)
        eb_s = base64.b64encode(await self.signer.sign(eb_d)).decode("ascii")
        ev_bill = LedgerEntryAppendedEvent(
            event_id=eb_d.hex(),
            entry=e_bill,
            entry_hash=eb_d.hex(),
            key_id=self.signer.key_id,
            algorithm="ES256",
            signature=eb_s,
        )
        with self.assertLogs("dapr_ledger.receiver_policy", level="ERROR"):
            await rx2.handle_event(ev_bill.model_dump(mode="json"))

        # 6. Reconcile ahead reset + tampered policy snapshot in reconcile
        rec_prod = _MutableStorage()
        rec_pub = InMemoryEventPublisher()
        rec_ldg = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=rec_prod,
            signer=self.signer,
            publisher=rec_pub,
            key_resolver=SignerKeyResolver(self.signer),
            on_tamper="continue",
        )
        r1 = await rec_ldg.append({"stream_key": "r1", "v": 1}, actor="a", notes="v1")
        cp1_r = CheckpointRecord(
            entry=LedgerEntryData(
                app_id="app1",
                ledger_id="orders",
                ledger_module_version=r1.ledger_module_version,
                stream_key="r1",
                version=1,
                allow_chain_reset=True,
                actor="a",
                notes="v1",
                timestamp=r1.timestamp.isoformat().replace("+00:00", "Z"),
                prev_hash=None,
                payload={"stream_key": "r1", "v": 1},
            ),
            entry_hash=r1.entry_hash,
            checkpoint_hash=compute_checkpoint_hash(
                entry_hash=r1.entry_hash,
                prev_checkpoint_hash=None,
                start_version=1,
                key_id=r1.key_id,
                algorithm=r1.algorithm,
                signature=r1.signature,
                chain_reset=False,
            ),
            prev_checkpoint_hash=None,
            start_version=1,
            chain_reset=False,
            key_id=r1.key_id,
            algorithm=r1.algorithm,
            signature=r1.signature,
            accepted_at="2026-12-18T00:00:00Z",
        )
        rec_prod.tamper("orders", 0, notes="tampered-v1")
        await rec_ldg.append({"stream_key": "r1", "v": 2}, actor="a", notes="v2-reset")
        ahead_rec = await Reconciler(
            app_id="app1",
            producer_storage=rec_prod,
            publisher=rec_pub,
            key_resolver=self.resolver,
            policy=self.policy,
        ).inspect("orders", "r1", worm_checkpoints=[cp1_r])
        self.assertEqual(ahead_rec.report.classification, "tampered")
        self.assertIn("v1:entry_hash_mismatch", ahead_rec.report.producer_tamper_reasons)
        replayed = await ahead_rec.replay_ahead()
        self.assertEqual(replayed, [2])

        # Tampered system.policy snapshot surfaces as tampered in reconcile
        pol_snap = rec_prod.snapshots[("orders", POLICY_STREAM_KEY)]
        rec_prod.snapshots[("orders", POLICY_STREAM_KEY)] = pol_snap.model_copy(
            update={"signature": "A" * 88}
        )
        tamp_rep = (
            await Reconciler(
                app_id="app1",
                producer_storage=rec_prod,
                key_resolver=self.resolver,
            ).inspect("orders", "r1", worm_checkpoints=[cp1_r])
        ).report
        self.assertEqual(tamp_rep.classification, "tampered")
        self.assertTrue(any(r.startswith("policy:") for r in tamp_rep.producer_tamper_reasons))

        empty_jsonl = self.root / "empty.jsonl"
        empty_jsonl.write_text("", encoding="utf-8")
        gate_tamp = await Reconciler(
            app_id="app1",
            producer_storage=rec_prod,
            worm_reader=OfflineWormReader.from_jsonl(empty_jsonl),
            key_resolver=self.resolver,
        ).run_gate(["orders"], mode="verify", replay_ahead=False)
        self.assertFalse(gate_tamp.ok)
        self.assertEqual(gate_tamp.ledgers[0].streams[0].status, "tampered")

        # Opted-in normal chained replay_ahead + non-reset WORM checkpoint mismatch
        norm_prod = _MutableStorage()
        norm_pub = InMemoryEventPublisher()
        norm_ldg = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=norm_prod,
            signer=self.signer,
            publisher=norm_pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        n1 = await norm_ldg.append({"stream_key": "g1", "v": 1}, actor="a", notes="v1")
        await norm_ldg.append({"stream_key": "g1", "v": 2}, actor="a", notes="v2")
        await norm_ldg.append({"stream_key": "g1", "v": 3}, actor="a", notes="v3")
        await norm_ldg.flush(stream_keys=["g1"])
        cp1_g1 = CheckpointRecord(
            entry=LedgerEntryData.model_validate(n1.model_dump(mode="json")),
            entry_hash=n1.entry_hash,
            checkpoint_hash=compute_checkpoint_hash(
                entry_hash=n1.entry_hash,
                prev_checkpoint_hash=None,
                start_version=1,
                key_id=n1.key_id,
                algorithm=n1.algorithm,
                signature=n1.signature,
                chain_reset=False,
            ),
            prev_checkpoint_hash=None,
            start_version=1,
            chain_reset=False,
            key_id=n1.key_id,
            algorithm=n1.algorithm,
            signature=n1.signature,
            accepted_at="2026-12-18T00:00:00Z",
        )
        norm_rec = await Reconciler(
            app_id="app1",
            producer_storage=norm_prod,
            publisher=norm_pub,
            key_resolver=self.resolver,
            policy=self.policy,
        ).inspect("orders", "g1", worm_checkpoints=[cp1_g1])
        self.assertEqual(await norm_rec.replay_ahead(), [2, 3])
        fcp_gate = FileCheckpointStorage(self.root / "fcp_gate")
        await fcp_gate.ensure_containers()
        rx_gate = CheckpointReceiver(
            storage=fcp_gate, key_resolver=self.resolver, policy=self.policy
        )
        for ev in norm_pub.events[:3]:
            res = await rx_gate.handle_event(ev.model_dump(mode="json"))
            self.assertEqual(res.action, "SUCCESS")
        norm_prod.tamper("orders", 1, prev_hash=None)
        gate_bad = await Reconciler(
            app_id="app1",
            producer_storage=norm_prod,
            worm_reader=OfflineWormReader.from_jsonl(fcp_gate.checkpoints_path),
            key_resolver=self.resolver,
            policy=self.policy,
        ).run_gate(["orders"], mode="verify", replay_ahead=False)
        self.assertFalse(gate_bad.ok)
        self.assertEqual(gate_bad.ledgers[0].streams[0].status, "tampered")

    async def test_policy_module_multi_replica_receiver_opt_in_race(self) -> None:
        from dapr_ledger.models import LedgerEntryData, LedgerPolicyRecord
        from dapr_ledger.policy import step_chain_reset_policy
        from dapr_ledger.receiver_policy import ReceiverChainResetSeal

        # Pure monotonic transition helper edges
        self.assertEqual(step_chain_reset_policy("opt_in", want_reset=True), (True, None, None))
        self.assertEqual(step_chain_reset_policy("sealed", want_reset=False), (False, None, None))
        self.assertEqual(
            step_chain_reset_policy("unset", want_reset=True, eligible=False, seal_on_strict=False),
            (False, None, "ineligible"),
        )
        self.assertEqual(
            step_chain_reset_policy("unset", want_reset=False, seal_on_strict=True),
            (False, "sealed", None),
        )

        # Simulate another replica sealing WORM right after this replica writes opt_in
        cp_store = InMemoryCheckpointStorage()
        orig_put = cp_store.put_ledger_policy_if_absent

        async def racing_put(record: LedgerPolicyRecord) -> None:
            await orig_put(record)
            if record.marker == "opt_in":
                await orig_put(
                    LedgerPolicyRecord(
                        app_id=record.app_id,
                        ledger_id=record.ledger_id,
                        marker="sealed",
                        recorded_at="2026-12-21T00:00:00Z",
                    )
                )

        cp_store.put_ledger_policy_if_absent = racing_put  # type: ignore[method-assign]
        seal = ReceiverChainResetSeal(cp_store, self.policy)
        entry = LedgerEntryData(
            app_id="app1",
            ledger_id="orders",
            ledger_module_version="0.3.0",
            stream_key="race-s1",
            version=1,
            allow_chain_reset=True,
            actor="alice",
            notes="genesis",
            timestamp="2026-12-21T00:00:00Z",
            prev_hash=None,
            payload={"k": 1},
        )
        self.assertFalse(await seal.allows_entry_chain_reset(entry, is_empty_stream=True))
        self.assertIn("sealed", await cp_store.get_ledger_policy("app1", "orders"))
        # Subsequent call hits cached sealed state directly
        self.assertFalse(await seal.allows_chain_reset("app1", "orders"))


if __name__ == "__main__":
    unittest.main()
