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
from dapr_ledger.worm import OfflineWormReader  # noqa: E402
from dapr_ledger.worm_state import heal_worm_stream  # noqa: E402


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
        st = await heal_worm_stream(cp_store, "app1", "orders", "s1", probe_versions=(1,))
        self.assertEqual(st.status, "halted")
        self.assertIsNotNone(st.halt_incident)
        assert st.cursor is not None
        self.assertEqual(st.cursor.status, "halted")

        # Uncorroborated halted cursor recovery hitting concurrent halt CAS
        cp_store2 = _ConcurrentHaltCpStorage(write_halt_marker=True, halt_version=1)
        rx2 = CheckpointReceiver(storage=cp_store2, key_resolver=self.resolver, policy=self.policy)
        self.assertEqual((await rx2.handle_event(events[0])).action, "SUCCESS")
        cur, etag = await cp_store2.get_cursor("app1", "orders", "s1")
        assert cur is not None
        await cp_store2.put_cursor(cur.model_copy(update={"status": "halted"}), etag)
        cp_store2.inject_halt_on_next_put_cursor = True
        st2 = await heal_worm_stream(cp_store2, "app1", "orders", "s1", probe_versions=(1,))
        self.assertEqual(st2.status, "halted")
        self.assertIsNotNone(st2.halt_incident)

        # Mismatched active cursor recovery hitting concurrent halt CAS
        cp_store3 = _ConcurrentHaltCpStorage(write_halt_marker=True, halt_version=1)
        rx3 = CheckpointReceiver(storage=cp_store3, key_resolver=self.resolver, policy=self.policy)
        self.assertEqual((await rx3.handle_event(events[0])).action, "SUCCESS")
        cur3, etag3 = await cp_store3.get_cursor("app1", "orders", "s1")
        assert cur3 is not None
        await cp_store3.put_cursor(cur3.model_copy(update={"last_entry_hash": "bad"}), etag3)
        cp_store3.inject_halt_on_next_put_cursor = True
        st3 = await heal_worm_stream(cp_store3, "app1", "orders", "s1", probe_versions=(1,))
        self.assertEqual(st3.status, "halted")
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
            worm_reader=OfflineWormReader.from_jsonl(cp_file),
            key_resolver=self.resolver,
            publisher=replay_pub,
            policy=opt_policy,
        ).run_gate(["orders"], mode="verify")
        self.assertFalse(rep_tamper.ok)
        self.assertEqual(rep_tamper.ledgers[0].streams[0].status, "tampered")
        self.assertEqual(replay_pub.events, [])

        # Delete v1 in producer storage
        prod.docs["orders"] = [dict(d) for d in saved_docs if d["version"] != 1]
        rep_del = await Reconciler(
            app_id="app1",
            producer_storage=prod,
            worm_reader=OfflineWormReader.from_jsonl(cp_file),
            key_resolver=self.resolver,
            publisher=replay_pub,
            policy=opt_policy,
        ).run_gate(["orders"], mode="verify")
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
            worm_reader=OfflineWormReader.from_jsonl(cp_file),
            key_resolver=self.resolver,
            publisher=replay_pub,
            policy=opt_policy,
        ).run_gate(["orders"], mode="verify")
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
            worm_reader=OfflineWormReader.from_jsonl(empty_file),
            key_resolver=self.resolver,
        ).run_gate(["orders"], mode="verify")
        self.assertFalse(rep_missing.ok)
        self.assertEqual(rep_missing.ledgers[0].streams[0].status, "tampered")
        self.assertEqual(rep_missing.ledgers[0].streams[0].reasons, ["missing_version:v1"])


if __name__ == "__main__":
    unittest.main()
