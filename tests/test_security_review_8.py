from __future__ import annotations

import importlib.util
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
    LocalPemKeyResolver,
    LocalSigner,
    Reconciler,
)
from dapr_ledger.errors import PreconditionFailedError  # noqa: E402
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    AppAllowlistEntry,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)
from dapr_ledger.worm_readers import FileWormReader  # noqa: E402
from dapr_ledger.worm_state import WormStreamCoordinator  # noqa: E402


class _ConcurrentHaltCpStorage(InMemoryCheckpointStorage):
    """Simulates a sibling replica halting a stream right before put_cursor CAS."""

    def __init__(self, *, write_halt_marker: bool = True, halt_version: int = 2) -> None:
        super().__init__()
        self.write_halt_marker = write_halt_marker
        self.halt_version = halt_version
        self.inject_halt_on_next_put_cursor = False

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> None:
        if self.inject_halt_on_next_put_cursor:
            self.inject_halt_on_next_put_cursor = False
            inc = SecurityIncident(
                incident_id="inc-race-halt",
                detected_at="2026-12-21T12:00:00Z",
                reason="fork_detected:v2",
                app_id=cursor.app_id,
                ledger_id=cursor.ledger_id,
                stream_key=cursor.stream_key,
                version=self.halt_version,
                halted=True,
                raw_event={},
            )
            if self.write_halt_marker:
                await self.put_incident(inc)
            halted_cur = cursor.model_copy(
                update={
                    "status": "halted",
                    "last_version": self.halt_version,
                    "halted_reason": inc.reason,
                    "halted_at": inc.detected_at,
                }
            )
            _, cur_etag = await self.get_cursor(cursor.app_id, cursor.ledger_id, cursor.stream_key)
            await super().put_cursor(halted_cur, cur_etag)
            raise PreconditionFailedError("concurrent halt won CAS")
        await super().put_cursor(cursor, etag)


class TestSecurityReview8(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.signer = LocalSigner(
            self.root / "key.pem",
            public_key_export_path=self.root / "key.pub.pem",
        )
        self.resolver = LocalPemKeyResolver(
            inline_pems={self.signer.key_id: self.signer.public_pem}
        )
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

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    async def _append_events(
        self, count: int, *, stream_key: str = "s1", ledger_id: str = "orders"
    ) -> tuple[InMemoryLedgerStorage, InMemoryEventPublisher, list[dict[str, Any]]]:
        store = InMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id="app1",
            ledger_id=ledger_id,
            stream_key="stream_key",
            storage=store,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        for i in range(1, count + 1):
            await ledger.append({"seq": i}, actor="alice", notes=f"n{i}", stream_key=stream_key)
        await ledger.flush()
        return store, pub, [ev.model_dump(mode="json") for ev in pub.events]

    async def test_f1_heal_worm_stream_fast_forward_cas_halt_race(self) -> None:
        _, _, events = await self._append_events(3)
        cp_store = _ConcurrentHaltCpStorage(write_halt_marker=True, halt_version=2)
        rx = CheckpointReceiver(storage=cp_store, key_resolver=self.resolver, policy=self.policy)
        self.assertEqual((await rx.handle_event(events[0])).action, "SUCCESS")
        self.assertEqual((await rx.handle_event(events[1])).action, "SUCCESS")

        # Rewind mutable cursor back to v1 while WORM holds v1..v2
        cp1 = await cp_store.get_checkpoint("app1", "orders", "s1", 1)
        assert cp1 is not None
        cur2, etag2 = await cp_store.get_cursor("app1", "orders", "s1")
        assert cur2 is not None
        await cp_store.put_cursor(
            cur2.model_copy(
                update={
                    "last_version": 1,
                    "last_entry_hash": cp1.entry_hash,
                    "last_checkpoint_hash": cp1.checkpoint_hash,
                }
            ),
            etag2,
        )

        # Simulate concurrent replica halting stream before fast-forward CAS succeeds
        cp_store.inject_halt_on_next_put_cursor = True
        res = await rx.handle_event(events[2])
        self.assertEqual(res.action, "DROP")
        self.assertTrue(res.detail.startswith("stream_halted:"))
        self.assertIsNone(await cp_store.get_checkpoint("app1", "orders", "s1", 3))
        cur_after, _ = await cp_store.get_cursor("app1", "orders", "s1")
        assert cur_after is not None
        self.assertEqual(cur_after.status, "halted")

        # Without a WORM halt marker, CAS conflict seeing halted cursor must RETRY
        cp_store_spoof = _ConcurrentHaltCpStorage(write_halt_marker=False, halt_version=2)
        rx_spoof = CheckpointReceiver(
            storage=cp_store_spoof, key_resolver=self.resolver, policy=self.policy
        )
        self.assertEqual((await rx_spoof.handle_event(events[0])).action, "SUCCESS")
        self.assertEqual((await rx_spoof.handle_event(events[1])).action, "SUCCESS")
        cur2_s, etag2_s = await cp_store_spoof.get_cursor("app1", "orders", "s1")
        assert cur2_s is not None
        await cp_store_spoof.put_cursor(
            cur2_s.model_copy(
                update={
                    "last_version": 1,
                    "last_entry_hash": cp1.entry_hash,
                    "last_checkpoint_hash": cp1.checkpoint_hash,
                }
            ),
            etag2_s,
        )
        cp_store_spoof.inject_halt_on_next_put_cursor = True
        res_retry = await rx_spoof.handle_event(events[2])
        self.assertEqual(res_retry.action, "RETRY")
        self.assertIsNone(await cp_store_spoof.get_checkpoint("app1", "orders", "s1", 3))

    async def test_f1_heal_worm_stream_recover_cas_halt_race(self) -> None:
        _, _, events = await self._append_events(2)
        cp_store = _ConcurrentHaltCpStorage(write_halt_marker=True, halt_version=1)
        rx = CheckpointReceiver(storage=cp_store, key_resolver=self.resolver, policy=self.policy)
        self.assertEqual((await rx.handle_event(events[0])).action, "SUCCESS")
        # Delete mutable cursor so _recover runs via probe_versions
        cp_store.cursors.clear()
        cp_store.inject_halt_on_next_put_cursor = True
        st = await WormStreamCoordinator(cp_store).heal("app1", "orders", "s1", hint=1)
        self.assertEqual(st.status, "halted")
        assert st.status == "halted"
        self.assertIsNotNone(st.halt_incident)
        self.assertEqual(st.cursor.status, "halted")

        # Uncorroborated halted cursor recovery hitting concurrent halt CAS
        cp_store2 = _ConcurrentHaltCpStorage(write_halt_marker=True, halt_version=1)
        rx2 = CheckpointReceiver(storage=cp_store2, key_resolver=self.resolver, policy=self.policy)
        self.assertEqual((await rx2.handle_event(events[0])).action, "SUCCESS")
        cur, etag = await cp_store2.get_cursor("app1", "orders", "s1")
        assert cur is not None
        await cp_store2.put_cursor(cur.model_copy(update={"status": "halted"}), etag)
        cp_store2.inject_halt_on_next_put_cursor = True
        st2 = await WormStreamCoordinator(cp_store2).heal("app1", "orders", "s1", hint=1)
        self.assertEqual(st2.status, "halted")
        assert st2.status == "halted"
        self.assertIsNotNone(st2.halt_incident)

        # Mismatched active cursor recovery hitting concurrent halt CAS
        cp_store3 = _ConcurrentHaltCpStorage(write_halt_marker=True, halt_version=1)
        rx3 = CheckpointReceiver(storage=cp_store3, key_resolver=self.resolver, policy=self.policy)
        self.assertEqual((await rx3.handle_event(events[0])).action, "SUCCESS")
        cur3, etag3 = await cp_store3.get_cursor("app1", "orders", "s1")
        assert cur3 is not None
        await cp_store3.put_cursor(cur3.model_copy(update={"last_entry_hash": "bad"}), etag3)
        cp_store3.inject_halt_on_next_put_cursor = True
        st3 = await WormStreamCoordinator(cp_store3).heal("app1", "orders", "s1", hint=1)
        self.assertEqual(st3.status, "halted")
        assert st3.status == "halted"
        self.assertIsNotNone(st3.halt_incident)

    async def test_f2_reconcile_gate_producer_ahead_prefix_and_missing_head(self) -> None:
        # 1. Opted-in chain-reset ledger: normal v4 ahead with tampered v2 or deleted v1 must fail
        opt_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "app1": AppAllowlistEntry(
                        ledgers=["orders"],
                        chain_reset_ledgers=["orders"],
                        key_ids=[self.signer.key_id],
                    )
                }
            )
        )
        prod = InMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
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
        for i in range(1, 5):
            await ledger.append({"seq": i}, actor="alice", notes=f"n{i}", stream_key="s1")
        await ledger.flush()

        cp_store = InMemoryCheckpointStorage()
        rx = CheckpointReceiver(storage=cp_store, key_resolver=self.resolver, policy=opt_policy)
        for ev in pub.events[:3]:
            self.assertEqual((await rx.handle_event(ev.model_dump(mode="json"))).action, "SUCCESS")
        cp_file = self.root / "f2.jsonl"
        cp_file.write_text("\n".join(cp_store.checkpoints.values()) + "\n", encoding="utf-8")

        # Tamper v2 in producer storage (v4 is a normal entry, NOT a chain reset)
        saved_docs = [dict(d) for d in prod.docs["orders"]]
        prod.docs["orders"][1]["notes"] = "tampered"
        replay_pub = InMemoryEventPublisher()
        rep_tamper = await Reconciler(
            app_id="app1",
            producer_storage=prod,
            worm_reader=FileWormReader(cp_file),
            key_resolver=self.resolver,
            publisher=replay_pub,
            policy=opt_policy,
        ).verify(["orders"])
        self.assertFalse(rep_tamper.ok)
        self.assertEqual(rep_tamper.ledgers[0].streams[0].status, "tampered")
        self.assertEqual(replay_pub.events, [])

        # Delete v1 in producer storage
        prod.docs["orders"] = [dict(d) for d in saved_docs if d["version"] != 1]
        rep_del = await Reconciler(
            app_id="app1",
            producer_storage=prod,
            worm_reader=FileWormReader(cp_file),
            key_resolver=self.resolver,
            publisher=replay_pub,
            policy=opt_policy,
        ).verify(["orders"])
        self.assertFalse(rep_del.ok)
        self.assertEqual(rep_del.ledgers[0].streams[0].status, "tampered")
        self.assertEqual(replay_pub.events, [])

        # Valid Chain Reset at v4 after tampering v2 and v3 still passes and replays v4
        prod.docs["orders"] = [dict(d) for d in saved_docs[:3]]
        prod.docs["orders"][1]["notes"] = "tampered"
        prod.docs["orders"][2]["notes"] = "tampered"
        reset_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        await reset_ledger.append({"seq": 4}, actor="alice", notes="reset", stream_key="s1")
        rep_reset = await Reconciler(
            app_id="app1",
            producer_storage=prod,
            worm_reader=FileWormReader(cp_file),
            key_resolver=self.resolver,
            publisher=replay_pub,
            policy=opt_policy,
        ).verify(["orders"])
        self.assertTrue(rep_reset.ok)
        self.assertEqual(rep_reset.ledgers[0].streams[0].status, "producer_ahead")
        self.assertEqual(rep_reset.ledgers[0].streams[0].replayed_versions, [4])

        # 2. Reported head entry vanishes between get_latest and get_history -> fail closed
        class _VanishingHistoryStorage(InMemoryLedgerStorage):
            async def get_history(self, *args: Any, **kwargs: Any) -> list[Any]:
                return []

        vanishing = _VanishingHistoryStorage()
        v_ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=vanishing,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
        )
        await v_ledger.append({"seq": 1}, actor="alice", notes="n1", stream_key="s2")
        empty_file = self.root / "f2_empty.jsonl"
        empty_file.write_text("", encoding="utf-8")
        rep_missing = await Reconciler(
            app_id="app1",
            producer_storage=vanishing,
            worm_reader=FileWormReader(empty_file),
            key_resolver=self.resolver,
        ).verify(["orders"])
        self.assertFalse(rep_missing.ok)
        self.assertEqual(rep_missing.ledgers[0].streams[0].status, "tampered")
        self.assertEqual(rep_missing.ledgers[0].streams[0].reasons, ["missing_version:v1"])

    async def test_f3_in_memory_list_unpublished_missing_prefix_and_round_robin(self) -> None:
        def _sv(e: Any) -> tuple[str, int]:
            return (
                (e["stream_key"], e["version"])
                if isinstance(e, dict)
                else (e.stream_key, e.version)
            )

        store = InMemoryLedgerStorage()
        ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=store,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
        )
        await ledger.append({"seq": 1}, actor="a", notes="n1", stream_key="gap")
        await ledger.append({"seq": 1}, actor="a", notes="b1", stream_key="b")
        await ledger.append({"seq": 2}, actor="a", notes="b2", stream_key="b")
        doc = dict(store.docs["orders"][0])
        doc["version"] = 51
        store.docs["orders"] = [doc, store.docs["orders"][1], store.docs["orders"][2]]
        got = await store.list_unpublished("orders", limit=2)
        self.assertEqual([_sv(d) for d in got], [("b", 1), ("gap", 51)])
        got_all = await store.list_unpublished("orders", limit=None)
        self.assertEqual([_sv(d) for d in got_all], [("b", 1), ("b", 2), ("gap", 51)])

    async def test_f3_dapr_state_list_unpublished_phantoms_gap_and_inflated_head(self) -> None:
        from dapr_ledger.dapr_state import DaprStateLedgerStorage

        def _sv(e: Any) -> tuple[str, int]:
            return (
                (e["stream_key"], e["version"])
                if isinstance(e, dict)
                else (e.stream_key, e.version)
            )

        class _FakeStateHttp:
            def __init__(self) -> None:
                self.data: dict[str, Any] = {}

            async def state_get(self, _store: str, key: str, **_kw: Any) -> tuple[Any, str]:
                return self.data.get(key), "e1"

            async def state_bulk_get(
                self, _store: str, keys: list[str], **_kw: Any
            ) -> dict[str, Any]:
                return {k: self.data[k] for k in keys if k in self.data}

            async def state_update_cas(
                self, _store: str, key: str, mutate: Any, **_kw: Any
            ) -> bool:
                updated = mutate(self.data.get(key))
                if updated is None:
                    return False
                self.data[key] = updated
                return True

        http = _FakeStateHttp()
        store = DaprStateLedgerStorage(store_name="statestore", http=http)  # type: ignore[arg-type]
        http.data["dapr-ledger:streams:orders"] = [
            "a_phantom",
            "b_phantom",
            "c_gap",
            "d_huge",
            "e_far_gap",
            "z",
        ]
        http.data[store.head_key("orders", "a_phantom")] = {"version": 10}
        http.data[store.head_key("orders", "b_phantom")] = {"version": 10}
        http.data[store.head_key("orders", "c_gap")] = {"version": 70}
        http.data[store.entry_key("orders", "c_gap", 51)] = {
            "stream_key": "c_gap",
            "version": 51,
            "entry_hash": "h51",
        }
        http.data[store.entry_key("orders", "c_gap", 70)] = {
            "stream_key": "c_gap",
            "version": 70,
            "entry_hash": "h70",
        }
        http.data[store.head_key("orders", "d_huge")] = {"version": 2_000_000_000}
        http.data[store.head_key("orders", "e_far_gap")] = {"version": 600}
        http.data[store.entry_key("orders", "e_far_gap", 600)] = {
            "stream_key": "e_far_gap",
            "version": 600,
            "entry_hash": "h600",
        }
        http.data[store.head_key("orders", "z")] = {"version": 1}
        http.data[store.entry_key("orders", "z", 1)] = {
            "stream_key": "z",
            "version": 1,
            "entry_hash": "hz1",
        }
        got = await store.list_unpublished("orders", limit=2)
        self.assertEqual([_sv(d) for d in got], [("c_gap", 51), ("z", 1)])
        got_many = await store.list_unpublished("orders", limit=10)
        self.assertEqual(
            [_sv(d) for d in got_many],
            [("c_gap", 51), ("z", 1), ("c_gap", 70), ("e_far_gap", 600)],
        )
        got_all = await store.list_unpublished("orders", limit=None)
        self.assertEqual(
            [_sv(d) for d in got_all],
            [("c_gap", 51), ("c_gap", 70), ("e_far_gap", 600), ("z", 1)],
        )

    @unittest.skipIf(importlib.util.find_spec("psycopg") is None, "psycopg not installed")
    async def test_f3_postgres_list_unpublished_phantom_heads_and_gap(self) -> None:
        from dapr_ledger.postgres import PostgresLedgerStorage
        from tests.test_postgres import _FakePool

        def _sv(e: Any) -> tuple[str, int]:
            return (
                (e["stream_key"], e["version"])
                if isinstance(e, dict)
                else (e.stream_key, e.version)
            )

        pool = _FakePool()
        store = PostgresLedgerStorage(pool=pool)  # type: ignore[arg-type]
        pool.heads[("orders", "a_phantom")] = (5, "hp1")
        pool.heads[("orders", "b_phantom")] = (5, "hp2")
        pool.heads[("orders", "c_gap")] = (51, "hg51")
        pool.heads[("orders", "z")] = (1, "hz1")
        pool.entries.append(
            {
                "app_id": "app1",
                "ledger_id": "orders",
                "ledger_module_version": "0.3.0",
                "stream_key": "c_gap",
                "version": 51,
                "schema_version": 1,
                "allow_chain_reset": False,
                "actor": "a",
                "notes": "n51",
                "timestamp": "2026-01-01T00:00:00Z",
                "prev_hash": None,
                "payload": {},
                "entry_hash": "hg51",
                "key_id": "k1",
                "algorithm": "ES256",
                "signature": "sig",
            }
        )
        pool.entries.append(
            {
                "app_id": "app1",
                "ledger_id": "orders",
                "ledger_module_version": "0.3.0",
                "stream_key": "z",
                "version": 1,
                "schema_version": 1,
                "allow_chain_reset": False,
                "actor": "a",
                "notes": "n1",
                "timestamp": "2026-01-01T00:00:00Z",
                "prev_hash": None,
                "payload": {},
                "entry_hash": "hz1",
                "key_id": "k1",
                "algorithm": "ES256",
                "signature": "sig",
            }
        )
        got = await store.list_unpublished("orders", limit=2)
        self.assertEqual([_sv(d) for d in got], [("c_gap", 51), ("z", 1)])
        got_all = await store.list_unpublished("orders", limit=None)
        self.assertEqual([_sv(d) for d in got_all], [("c_gap", 51), ("z", 1)])

    @unittest.skipIf(importlib.util.find_spec("pymongo") is None, "pymongo not installed")
    async def test_f3_mongo_list_unpublished_no_duplicates_and_inflated_head(self) -> None:
        from dapr_ledger.mongo import MongoLedgerStorage
        from tests._fake_mongo import FakeAsyncDatabase

        def _sv(e: Any) -> tuple[str, int]:
            return (
                (e["stream_key"], e["version"])
                if isinstance(e, dict)
                else (e.stream_key, e.version)
            )

        db = FakeAsyncDatabase()
        store = MongoLedgerStorage(db, orphan_grace_seconds=0.0)
        await store.ensure_indexes("orders")
        await db[store.heads_collection].insert_one(
            {"ledger_id": "orders", "stream_key": "a", "head_version": 2_000_000_000}
        )
        await db[store.heads_collection].insert_one(
            {"ledger_id": "orders", "stream_key": "b", "head_version": 2}
        )
        await db["orders"].insert_one(
            {"sk": "b", "v": 1, "app_id": "app1", "ledger_id": "orders", "eh": "hb1"}
        )
        await db["orders"].insert_one(
            {"sk": "b", "v": 2, "app_id": "app1", "ledger_id": "orders", "eh": "hb2"}
        )
        got = await store.list_unpublished("orders", limit=2)
        self.assertEqual([_sv(d) for d in got], [("b", 1), ("b", 2)])
        got_many = await store.list_unpublished("orders", limit=5)
        self.assertEqual([_sv(d) for d in got_many], [("b", 1), ("b", 2)])
        # Re-insert inflated head and verify limit=None does not OOM
        await db[store.heads_collection].update_one(
            {"ledger_id": "orders", "stream_key": "a"},
            {"$set": {"head_version": 2_000_000_000}},
        )
        got_all = await store.list_unpublished("orders", limit=None)
        self.assertEqual([_sv(d) for d in got_all], [("b", 1), ("b", 2)])
        await db[store.cursors_collection].update_one(
            {"ledger_id": "orders", "stream_key": "b"},
            {"$set": {"published_through": 0, "extra": [1]}},
            upsert=True,
        )
        got_skip = await store.list_unpublished("orders", limit=5)
        self.assertEqual([_sv(d) for d in got_skip], [("b", 2)])

    async def test_f4_receiver_seal_ignores_phantom_cursor_and_seals_real_worm(self) -> None:
        from dapr_ledger.receiver_policy import ReceiverChainResetSeal

        opt_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "app1": AppAllowlistEntry(
                        ledgers=["orders"],
                        chain_reset_ledgers=["orders"],
                        key_ids=[self.signer.key_id],
                    )
                }
            )
        )
        # 1. Phantom active cursor on a brand-new opted-in ledger must NOT prevent opt_in
        cp_store = InMemoryCheckpointStorage()
        await cp_store.put_cursor(
            StreamCursor(
                app_id="app1",
                ledger_id="other",
                stream_key="other_s",
                start_version=1,
                last_version=1,
                last_entry_hash="other_hash",
                last_checkpoint_hash="other_cp",
                status="active",
                updated_at="2026-01-01T00:00:00Z",
            ),
            None,
        )
        await cp_store.put_cursor(
            StreamCursor(
                app_id="app1",
                ledger_id="orders",
                stream_key="phantom",
                start_version=1,
                last_version=5,
                last_entry_hash="phantom_hash",
                last_checkpoint_hash="phantom_cp",
                status="active",
                updated_at="2026-01-01T00:00:00Z",
            ),
            None,
        )
        seal = ReceiverChainResetSeal(cp_store, opt_policy)
        prod = InMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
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
        await ledger.append({"seq": 1}, actor="a", notes="n1", stream_key="s1")
        await ledger.flush()
        self.assertTrue(
            await seal.allows_entry_chain_reset(pub.events[-1].entry, is_empty_stream=True)
        )
        self.assertIn("opt_in", await cp_store.get_ledger_policy("app1", "orders"))

        # 2. Real WORM checkpoint on another stream DOES seal an unset ledger
        class _GateCpStore(InMemoryCheckpointStorage):
            async def list_stream_cursors(self, _a: str, _l: str) -> list[StreamCursor]:
                return []

        cp_store2 = _GateCpStore()
        rx = CheckpointReceiver(storage=cp_store2, key_resolver=self.resolver, policy=self.policy)
        pub2 = InMemoryEventPublisher()
        ledger2 = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=pub2,
            key_resolver=self.resolver,
        )
        await ledger2.append({"seq": 1}, actor="a", notes="n1", stream_key="existing")
        await ledger2.flush()
        await rx.handle_event(pub2.events[-1].model_dump(mode="json"))
        # Reset policy markers to simulate unset ledger with pre-existing WORM checkpoint
        cp_store2.policies.clear()
        seal2 = ReceiverChainResetSeal(cp_store2, opt_policy)
        self.assertFalse(
            await seal2.allows_entry_chain_reset(pub2.events[-1].entry, is_empty_stream=True)
        )
        self.assertIn("sealed", await cp_store2.get_ledger_policy("app1", "orders"))

        # 3. Corroborated Halt Marker on the target ledger seals it (short-circuit path),
        #    while a Halt Marker on a different ledger does NOT affect an empty opted-in ledger.
        cp_store3 = InMemoryCheckpointStorage()
        await cp_store3.put_incident(
            SecurityIncident(
                incident_id="inc-other",
                detected_at="2026-01-01T00:00:00Z",
                reason="fork_detected:v1",
                app_id="app1",
                ledger_id="other",
                stream_key="s-other",
                version=1,
                halted=True,
                raw_event={},
            )
        )
        seal3 = ReceiverChainResetSeal(cp_store3, opt_policy)
        self.assertTrue(
            await seal3.allows_entry_chain_reset(pub.events[-1].entry, is_empty_stream=True)
        )
        self.assertIn("opt_in", await cp_store3.get_ledger_policy("app1", "orders"))

        cp_store3.policies.clear()
        await cp_store3.put_incident(
            SecurityIncident(
                incident_id="inc-orders",
                detected_at="2026-01-01T00:00:00Z",
                reason="fork_detected:v1",
                app_id="app1",
                ledger_id="orders",
                stream_key="s-halted",
                version=1,
                halted=True,
                raw_event={},
            )
        )
        seal4 = ReceiverChainResetSeal(cp_store3, opt_policy)
        self.assertFalse(
            await seal4.allows_entry_chain_reset(pub.events[-1].entry, is_empty_stream=True)
        )
        self.assertIn("sealed", await cp_store3.get_ledger_policy("app1", "orders"))

    async def test_f4_reconciler_uncorroborated_halt_and_pinned_start_probe(self) -> None:
        # 1. Uncorroborated mutable cursor.status=="halted" (halt is None) must NOT block restore
        prod = InMemoryLedgerStorage()
        pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod,
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        await ledger.append({"seq": 1}, actor="a", notes="n1", stream_key="s1")
        await ledger.flush()
        cp_store = InMemoryCheckpointStorage()
        rx = CheckpointReceiver(storage=cp_store, key_resolver=self.resolver, policy=self.policy)
        self.assertEqual(
            (await rx.handle_event(pub.events[0].model_dump(mode="json"))).action, "SUCCESS"
        )
        cur, etag = await cp_store.get_cursor("app1", "orders", "s1")
        assert cur is not None
        await cp_store.put_cursor(
            cur.model_copy(update={"status": "halted", "halted_reason": "spoofed"}), etag
        )
        prod.docs["orders"].clear()
        rec = Reconciler(
            app_id="app1",
            producer_storage=prod,
            worm_reader=cp_store,
            key_resolver=self.resolver,
            policy=self.policy,
        )
        inspected = await rec.inspect("orders", "s1")
        self.assertEqual(inspected.report.cursor_status, "active")
        self.assertEqual(inspected.report.recommended_action, "restore_from_worm")
        restored = await inspected.restore()
        self.assertEqual(restored.restored_versions, [1])

        # 2. Deleted mutable cursor on pinned expected_start_versions > 1 still recovers WORM v5
        pin_policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "app1": AppAllowlistEntry(
                        ledgers=["orders"],
                        key_ids=[self.signer.key_id],
                    )
                },
                expected_start_versions={"app1/orders/s_pin": 5},
            )
        )
        prod2 = InMemoryLedgerStorage()
        pub2 = InMemoryEventPublisher()
        ledger2 = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=prod2,
            signer=self.signer,
            publisher=pub2,
            key_resolver=self.resolver,
            on_tamper="continue",
        )
        for seq in range(1, 6):
            await ledger2.append({"seq": seq}, actor="a", notes=f"n{seq}", stream_key="s_pin")
        await ledger2.flush()

        class _GateCpStore(InMemoryCheckpointStorage):
            async def list_stream_cursors(self, _a: str, _l: str) -> list[StreamCursor]:
                return []

        cp_store2 = _GateCpStore()
        rx2 = CheckpointReceiver(storage=cp_store2, key_resolver=self.resolver, policy=pin_policy)
        self.assertEqual(
            (await rx2.handle_event(pub2.events[4].model_dump(mode="json"))).action, "SUCCESS"
        )
        # Delete mutable cursor and hide get_latest_checkpoint to simulate missing cursor + no list
        cp_store2.cursors.clear()
        orig_latest = cp_store2.get_latest_checkpoint

        async def _no_latest(*_a: Any, **_kw: Any) -> Any:
            return None

        cp_store2.get_latest_checkpoint = _no_latest  # type: ignore[method-assign]
        prod2.docs["orders"].clear()
        rec2 = Reconciler(
            app_id="app1",
            producer_storage=prod2,
            worm_reader=cp_store2,
            key_resolver=self.resolver,
            policy=pin_policy,
        )
        rep2 = await rec2.inspect("orders", "s_pin")
        self.assertEqual(rep2.report.worm_head_version, 5)
        gate2 = await rec2.verify(["orders"], stream_keys=["s_pin"])
        self.assertFalse(gate2.ok)
        self.assertEqual(gate2.ledgers[0].streams[0].status, "rollback_detected")
        cp_store2.get_latest_checkpoint = orig_latest  # type: ignore[method-assign]

    @unittest.skipIf(importlib.util.find_spec("fastapi") is None, "fastapi not installed")
    def test_f5_fastapi_non_ascii_dapr_api_token_returns_401(self) -> None:
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from dapr_ledger.fastapi import DaprPubSubRoute, mount_dapr_pubsub

        app = FastAPI()

        class _NoopHandler:
            async def handle_bytes(self, _raw: bytes) -> Any:
                return type("R", (), {"action": "SUCCESS"})()

        mount_dapr_pubsub(
            app,
            [DaprPubSubRoute(handler=_NoopHandler(), pubsub_name="ps", topic="t", route="/ev")],
            app_api_token="secret-token",
        )
        client = TestClient(app)
        resp = client.get("/dapr/subscribe", headers=[(b"dapr-api-token", b"t\xf6k\xe9n")])
        self.assertEqual(resp.status_code, 401)
        resp_ok = client.get("/dapr/subscribe", headers={"dapr-api-token": "secret-token"})
        self.assertEqual(resp_ok.status_code, 200)

    async def test_f5_verify_incoming_enforces_attestation_filters(self) -> None:
        from dapr_ledger.verification import (
            IgnoredEvent,
            RejectedEvent,
            VerifiedHeadAttestation,
            verify_incoming,
            verify_incoming_attestation,
        )

        pub = InMemoryEventPublisher()
        ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=InMemoryLedgerStorage(),
            signer=self.signer,
            publisher=pub,
            key_resolver=self.resolver,
        )
        await ledger.append({"seq": 1}, actor="a", notes="n1", stream_key="s1")
        await ledger.publish_head_attestation()
        raw = pub.attestations[-1].model_dump(mode="json")

        # Mutual exclusion with policy
        with self.assertRaises(ValueError):
            await verify_incoming_attestation(
                raw, key_resolver=self.resolver, policy=self.policy, expected_app_ids=["app1"]
            )

        # ledger_ids filter -> IgnoredEvent
        res_l = await verify_incoming(
            raw, key_resolver=self.resolver, accept_attestations=True, ledger_ids=["other"]
        )
        self.assertIsInstance(res_l, IgnoredEvent)
        self.assertEqual(res_l.detail, "ignored_ledger")

        # expected_app_ids filter -> RejectedEvent
        res_a = await verify_incoming(
            raw, key_resolver=self.resolver, accept_attestations=True, expected_app_ids=["other"]
        )
        self.assertIsInstance(res_a, RejectedEvent)
        self.assertIn("unauthorized_app_id", res_a.detail)

        # allowed_key_ids filter -> RejectedEvent
        res_k = await verify_incoming(
            raw, key_resolver=self.resolver, accept_attestations=True, allowed_key_ids=["other"]
        )
        self.assertIsInstance(res_k, RejectedEvent)
        self.assertIn("unauthorized_key_id", res_k.detail)

        # Matching all filters -> VerifiedHeadAttestation
        res_ok = await verify_incoming(
            raw,
            key_resolver=self.resolver,
            accept_attestations=True,
            ledger_ids=["orders"],
            expected_app_ids=["app1"],
            allowed_key_ids=[self.signer.key_id],
        )
        self.assertIsInstance(res_ok, VerifiedHeadAttestation)

    def test_f6_publish_cursor_malformed_extra_json(self) -> None:
        from dapr_ledger.storage import PublishCursor

        self.assertEqual(PublishCursor.from_fields(3, "not-json"), PublishCursor(3, frozenset()))
        self.assertEqual(
            PublishCursor.from_fields(2, "[" * 5000 + "]" * 5000), PublishCursor(2, frozenset())
        )

    async def test_f6_dapr_state_index_non_strings_and_get_history_tail_above_500(self) -> None:
        from dapr_ledger.dapr_state import DaprStateCheckpointStorage, DaprStateLedgerStorage

        class _FakeStateHttp:
            def __init__(self) -> None:
                self.data: dict[str, Any] = {}

            async def state_get(self, _store: str, key: str, **_kw: Any) -> tuple[Any, str | None]:
                return self.data.get(key), ("e1" if key in self.data else None)

            async def state_save(
                self, _store: str, items: list[dict[str, Any]], **_kw: Any
            ) -> None:
                for item in items:
                    self.data[item["key"]] = item["value"]

            async def state_transaction(
                self, _store: str, ops: list[dict[str, Any]], **_kw: Any
            ) -> None:
                for op in ops:
                    req = op["request"]
                    self.data[req["key"]] = req["value"]

            async def state_bulk_get(
                self, _store: str, keys: list[str], **_kw: Any
            ) -> dict[str, Any]:
                return {k: self.data[k] for k in keys if k in self.data}

            async def state_update_cas(
                self, _store: str, key: str, mutate: Any, **_kw: Any
            ) -> bool:
                updated = mutate(self.data.get(key))
                if updated is None:
                    return False
                self.data[key] = updated
                return True

        http = _FakeStateHttp()
        store = DaprStateLedgerStorage(store_name="statestore", http=http)  # type: ignore[arg-type]
        http.data["dapr-ledger:streams:orders"] = [123, None, {}, "existing"]
        ledger = Ledger(
            app_id="app1",
            ledger_id="orders",
            stream_key="stream_key",
            storage=store,
            signer=self.signer,
            publisher=InMemoryEventPublisher(),
            key_resolver=self.resolver,
        )
        await ledger.append({"seq": 1}, actor="a", notes="n1", stream_key="s1")
        self.assertIn("s1", http.data["dapr-ledger:streams:orders"])

        # get_history recovers tail docs above v500 when v1..v504 are missing
        http.data[store.head_key("orders", "tail")] = {"version": 507}
        for ver in (505, 506, 507):
            http.data[store.entry_key("orders", "tail", ver)] = {
                "stream_key": "tail",
                "version": ver,
                "entry_hash": f"h{ver}",
            }
        hist = await store.get_history("orders", "tail")
        self.assertEqual([d["version"] for d in hist], [505, 506, 507])
        # Missing tail above v500 breaks cleanly instead of scanning down to v1
        http.data[store.head_key("orders", "empty_tail")] = {"version": 1010}
        empty_hist = await store.get_history("orders", "empty_tail")
        self.assertEqual(empty_hist, [{"version": None, "missing_head_version": 1010}])

        # Non-string entries in cursor/halt/incident indexes do not crash writes
        cp = DaprStateCheckpointStorage(store_name="statestore", http=http)  # type: ignore[arg-type]
        http.data[cp._cursors_index_key()] = [123, None, {}]
        http.data[cp._halts_index_key()] = [456, {"bad": 1}]
        http.data[cp._incidents_index_key()] = [789, None]
        await cp.put_cursor(
            StreamCursor(
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                start_version=1,
                last_version=1,
                last_entry_hash="eh",
                last_checkpoint_hash="ch",
                status="active",
                updated_at="2026-01-01T00:00:00Z",
            ),
            None,
        )
        await cp.put_incident(
            SecurityIncident(
                incident_id="inc1",
                detected_at="2026-01-01T00:00:00Z",
                app_id="app1",
                ledger_id="orders",
                stream_key="s1",
                reason="stream_halted:fork",
                detail="d",
                version=1,
                halted=True,
                raw_event={},
            )
        )
        self.assertEqual(len(http.data[cp._cursors_index_key()]), 1)
        self.assertEqual(len(http.data[cp._halts_index_key()]), 1)
        self.assertEqual(len(http.data[cp._incidents_index_key()]), 1)

    @unittest.skipIf(importlib.util.find_spec("psycopg") is None, "psycopg not installed")
    async def test_f6_postgres_list_stream_keys_uses_immutable_entries(self) -> None:
        from dapr_ledger.postgres import PostgresLedgerStorage
        from tests.test_postgres import _FakePool

        pool = _FakePool()
        store = PostgresLedgerStorage(pool=pool)  # type: ignore[arg-type]
        pool.entries.append(
            {
                "app_id": "app1",
                "ledger_id": "orders",
                "ledger_module_version": "0.3.0",
                "stream_key": "hidden_from_heads",
                "version": 1,
                "schema_version": 1,
                "allow_chain_reset": False,
                "actor": "a",
                "notes": "n1",
                "timestamp": "2026-01-01T00:00:00Z",
                "prev_hash": None,
                "payload": {},
                "entry_hash": "h1",
                "key_id": "k1",
                "algorithm": "ES256",
                "signature": "sig",
            }
        )
        # Mutable stream_heads is completely empty
        self.assertEqual(await store.list_stream_keys("orders"), ["hidden_from_heads"])

    async def test_f7_explicit_incidents_jsonl_missing_raises(self) -> None:
        cp_file = self.root / "f7_cp.jsonl"
        cp_file.write_text("", encoding="utf-8")
        missing = self.root / "does_not_exist.jsonl"
        with self.assertRaises(FileNotFoundError):
            await FileWormReader(cp_file, incidents_path=missing).get_halt("app1", "orders", "s1")
        # Optional auto-discovery (incidents_path=None) still succeeds when sibling is absent
        self.assertIsNone(await FileWormReader(cp_file).get_halt("app1", "orders", "s1"))

    async def test_f8_outbox_lease_cache_pre_gather_and_bounded_pruning(self) -> None:
        from dapr_ledger.outbox import _MAX_LEASE_CACHE, Outbox

        now = [100.0]
        store = InMemoryLedgerStorage()
        orig_try = store.try_acquire_stream_lease

        async def _slow_try(lid: str, sk: str, owner: str, *, ttl_seconds: float = 15.0) -> bool:
            now[0] += 5.0
            return await orig_try(lid, sk, owner, ttl_seconds=ttl_seconds)

        store.try_acquire_stream_lease = _slow_try  # type: ignore[method-assign]
        outbox = Outbox(store, InMemoryEventPublisher(), app_id="app1", clock=lambda: now[0])
        for i in range(_MAX_LEASE_CACHE + 3):
            outbox._lease_cache[("orders", f"old{i}")] = (50.0 if i < 2 else 102.0, 15.0)
        start = now[0]
        await outbox._acquire_leases("orders", {"s1": []}, ttl_seconds=15.0)
        self.assertEqual(outbox._lease_cache[("orders", "s1")][0], start + 10.0)
        self.assertLessEqual(len(outbox._lease_cache), _MAX_LEASE_CACHE)
        # Pruning expired entries alone brings cache back within cap
        outbox._lease_cache[("orders", "expired1")] = (50.0, 15.0)
        await outbox._acquire_leases("orders", {"s2": []}, ttl_seconds=15.0)
        self.assertNotIn(("orders", "expired1"), outbox._lease_cache)

    @unittest.skipIf(importlib.util.find_spec("pymongo") is None, "pymongo not installed")
    async def test_f8_mongo_mark_published_missing_cursor_fields(self) -> None:
        from dapr_ledger.mongo import MongoLedgerStorage
        from tests._fake_mongo import FakeAsyncDatabase

        db = FakeAsyncDatabase()
        store = MongoLedgerStorage(db)
        await db[store.cursors_collection].insert_one(
            {"ledger_id": "orders", "stream_key": "s1", "lease_owner": "w1"}
        )
        await store.mark_published("orders", "s1", [1, 2])
        doc = await db[store.cursors_collection].find_one(
            {"ledger_id": "orders", "stream_key": "s1"}
        )
        assert doc is not None
        self.assertEqual(doc["published_through"], 2)

    async def test_f8_runtime_reset_retires_and_close_closes_on_flush_error(self) -> None:
        from unittest.mock import patch

        from dapr_ledger.registry import LedgerRuntime

        closed: list[str] = []

        class _OwnedPub:
            async def publish(self, _topic: str, _event: Any) -> None:
                pass

            async def close(self) -> None:
                closed.append("pub")

        rt = LedgerRuntime()
        with patch("dapr_ledger.registry.DaprEventPublisher", return_value=_OwnedPub()):
            rt.configure(
                storage=InMemoryLedgerStorage(),
                signer=self.signer,
                app_id="app1",
                background_worker=False,
            )
            rt.reset()
        if rt._closing_tasks:
            import asyncio

            await asyncio.gather(*list(rt._closing_tasks), return_exceptions=True)
        self.assertEqual(closed, ["pub"])

        closed.clear()
        with patch("dapr_ledger.registry.DaprEventPublisher", return_value=_OwnedPub()):
            rt.configure(
                storage=InMemoryLedgerStorage(),
                signer=self.signer,
                app_id="app1",
                background_worker=False,
            )

            async def _boom(**_kw: Any) -> bool:
                raise RuntimeError("flush boom")

            rt.flush = _boom  # type: ignore[method-assign]
            with self.assertRaisesRegex(RuntimeError, "flush boom"):
                await rt.close(drain=True)
        self.assertEqual(closed, ["pub"])

    async def test_f8_open_gate_resources_shuts_down_on_healthz_failure_and_json_log(self) -> None:
        import io
        from contextlib import redirect_stdout
        from unittest.mock import MagicMock, patch

        import httpx2

        from dapr_ledger.errors import StorageUnavailableError
        from dapr_ledger.reconcile import main as reconcile_main
        from dapr_ledger.reconcile_io import (
            GateTransports,
            ReconcileGateConfig,
            open_gate_resources,
        )

        shutdown_paths: list[str] = []

        async def _handler(req: httpx2.Request) -> httpx2.Response:
            if req.url.path == "/v1.0/healthz/outbound":
                return httpx2.Response(503)
            if req.url.path == "/v1.0/shutdown":
                shutdown_paths.append(req.url.path)
                return httpx2.Response(204)
            return httpx2.Response(404)

        cfg = ReconcileGateConfig.from_env_and_args(
            [
                "--ledger",
                "orders",
                "--shutdown-dapr-sidecar",
                "--dapr-wait-timeout",
                "0.01",
                "--key-resolver-backend",
                "none",
            ],
            environ={
                "APP_ID": "app1",
                "STORAGE_BACKEND": "dapr",
                "DAPR_HTTP_URL": "http://localhost:3500",
            },
        )
        with self.assertRaises(StorageUnavailableError):
            async with open_gate_resources(
                cfg, transports=GateTransports(dapr=httpx2.MockTransport(_handler))
            ):
                pass
        self.assertEqual(shutdown_paths, ["/v1.0/shutdown"])

        buf = io.StringIO()
        with (
            patch.dict("os.environ", {"LOG_FORMAT": "json"}),
            patch("dapr_ledger.reconcile.async_main", new=MagicMock(return_value=object())),
            patch("dapr_ledger.reconcile.asyncio.run", return_value=(0, {"ok": True})),
            redirect_stdout(buf),
        ):
            rc = reconcile_main([])
        self.assertEqual(rc, 0)
        self.assertIn('"ok": true', buf.getvalue())

    @unittest.skipIf(
        importlib.util.find_spec("fastapi") is None or importlib.util.find_spec("jwt") is None,
        "fastapi/pyjwt not installed",
    )
    def test_f8_reference_config_whitespace_local_public_key_path(self) -> None:
        from dapr_ledger.reference.config import ReferenceConfig

        cfg = ReferenceConfig.from_env(
            {"LOCAL_PUBLIC_KEY_PATH": "   ", "DAPR_LEDGER_INSECURE_DEV": "true"}
        )
        self.assertEqual(cfg.local_public_key_path, Path("/data/public-keys/local-es256.pub.pem"))

    def test_f9_release_ci_and_playground_hygiene(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]

        # 1. benchmark.py uses dapr_ledger.__version__ (no hardcoded 0.3.0 literals)
        bench_text = (repo_root / "playground/benchmark/benchmark.py").read_text(encoding="utf-8")
        self.assertNotIn('"0.3.0"', bench_text)
        self.assertIn("__version__", bench_text)

        # 2. bump_version.sh tracks bare_append.py and excludes docs/benchmark-results.md
        bump_text = (repo_root / "scripts/bump_version.sh").read_text(encoding="utf-8")
        self.assertIn("playground/benchmark/bare_append.py", bump_text)
        self.assertIn(":!docs/benchmark-results.md", bump_text)

        # 3. CI base-package matrix includes test_config, test_playground_failure_modes, and rev 8
        ci_text = (repo_root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        for test_name in (
            "tests/test_config.py",
            "tests/test_playground_failure_modes.py",
            "tests/test_security_review_8.py",
        ):
            self.assertIn(test_name, ci_text)

        # 4. playground/init_keys.py preserves chain_reset_ledgers on existing entries
        sys.path.insert(0, str(repo_root / "playground"))
        try:
            from init_keys import init_playground  # type: ignore[import-not-found]
        finally:
            sys.path.remove(str(repo_root / "playground"))

        allow_path = self.root / "allowlist.json"
        allow_path.write_text(
            AllowlistConfig(
                apps={
                    "app1": AppAllowlistEntry(
                        ledgers=["orders"],
                        chain_reset_ledgers=["orders"],
                        key_ids=["old-key"],
                    )
                }
            ).model_dump_json(),
            encoding="utf-8",
        )
        init_playground(
            key_path=self.root / "p.pem",
            public_key_path=self.root / "p.pub.pem",
            allowlist_path=allow_path,
            checkpoint_dir=self.root / "cp",
            app_id="app1",
            ledger_id="billing",
        )
        updated_cfg = AllowlistConfig.model_validate_json(allow_path.read_text(encoding="utf-8"))
        self.assertEqual(updated_cfg.apps["app1"].chain_reset_ledgers, ["orders"])
        self.assertIn("billing", updated_cfg.apps["app1"].ledgers)

        # 5. Both loadtest check_gaps.py scripts fail on worm_global/not worm.valid and list_halts
        for rel in (
            "playground/loadtest/check_gaps.py",
            "playground/loadtest_dapr_store_combined/check_gaps.py",
        ):
            txt = (repo_root / rel).read_text(encoding="utf-8")
            self.assertIn("WORM global issue:", txt)
            self.assertIn("elif not worm.valid:", txt)
            self.assertIn("self.blob_storage.list_halts()", txt)


if __name__ == "__main__":
    unittest.main()
