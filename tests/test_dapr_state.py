from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_dapr import FakeDaprSidecar  # noqa: E402

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    ConcurrentWriteError,
    DaprStateCheckpointStorage,
    DaprStateLedgerStorage,
    LedgerRuntime,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    UnsafeDaprStateLedgerStorage,
    UnsafeStorageError,
)
from dapr_ledger.errors import BlobAlreadyExistsError  # noqa: E402
from dapr_ledger.models import AllowlistConfig  # noqa: E402
from dapr_ledger.testing import InMemoryEventPublisher, InMemoryLedgerStorage  # noqa: E402


class TestDaprStateBackends(unittest.IsolatedAsyncioTestCase):
    def tearDown(self) -> None:
        dapr_ledger.reset()

    async def test_dapr_state_ledger_storage_safe_tx_reads_and_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = FakeDaprSidecar()
            async with store.client() as client:
                storage = DaprStateLedgerStorage("statestore", client=client)
                signer = LocalSigner(Path(tmp) / "k.pem")
                pub = InMemoryEventPublisher()

                dapr_ledger.configure(
                    app_id="orders-svc",
                    storage=storage,
                    signer=signer,
                    publisher=pub,
                )
                ledger = dapr_ledger.get_ledger("orders")

                v1 = await ledger.append("ord-1", {"total": 10.0}, actor="svc", notes="created")
                v2 = await ledger.append("ord-1", {"total": 25.5}, actor="svc", notes="updated")
                self.assertTrue(v1.published and v2.published)
                self.assertEqual(len(pub.events), 2)

                # Safe verified reads
                latest = await ledger.get_latest("ord-1")
                assert latest is not None
                self.assertEqual(latest.version, 2)
                self.assertEqual(latest.payload["total"], 25.5)
                self.assertEqual(len(await ledger.get_history("ord-1")), 2)
                self.assertEqual([s.stream_key for s in await ledger.list_streams()], ["ord-1"])

                # Concurrent same-stream head race -> ConcurrentWriteError
                head_key = storage._head_key("orders", "ord-1")
                saved_head = store.items[head_key]

                def _advance_same_stream_head(_body: object) -> None:
                    cur, ver = store.items[head_key]
                    store.items[head_key] = ({**cur, "version": 3, "entry_hash": "raced"}, ver + 1)

                store.on_before_transaction = _advance_same_stream_head
                with self.assertRaises(ConcurrentWriteError):
                    await ledger.append("ord-1", {"total": 30}, actor="svc", notes="conflict")
                store.items[head_key] = saved_head

                # Cross-stream index ETag contention retries cleanly without losing entries
                streams_key = storage._streams_key("orders")
                unpub_key = storage._unpublished_key("orders")

                def _race_other_stream_indexes(_body: object) -> None:
                    s_cur, s_ver = store.items[streams_key]
                    store.items[streams_key] = (sorted([*s_cur, "ord-other"]), s_ver + 1)
                    u_cur, u_ver = store.items[unpub_key]
                    store.items[unpub_key] = (
                        [*u_cur, {"stream_key": "ord-other", "version": 1}],
                        u_ver + 1,
                    )

                store.on_before_transaction = _race_other_stream_indexes
                v_new = await ledger.append("ord-2", {"total": 50}, actor="svc", notes="parallel")
                self.assertEqual(v_new.version, 1)
                self.assertEqual(
                    await storage.list_stream_keys("orders"),
                    ["ord-1", "ord-2", "ord-other"],
                )

                # ETag CAS retry on mark_published unpublished index update
                def _race_unpub_on_save(items: list[dict[str, object]]) -> None:
                    if items and items[0]["key"] == unpub_key:
                        u_cur, u_ver = store.items[unpub_key]
                        store.items[unpub_key] = (
                            [*u_cur, {"stream_key": "ord-extra", "version": 1}],
                            u_ver + 1,
                        )

                store.on_before_save = _race_unpub_on_save
                await storage.mark_published("orders", "ord-other", 1)
                final_unpub, _ = store.items[unpub_key]
                self.assertIn({"stream_key": "ord-extra", "version": 1}, final_unpub)

                # Out-of-band tampering: v1 caught by get_history(), v2 by warm get_latest()
                v1_key = storage._entry_key("orders", "ord-1", 1)
                raw_v1, ver1 = store.items[v1_key]
                raw_v1["notes"] = "TAMPERED"
                store.items[v1_key] = (raw_v1, ver1 + 1)

                with self.assertRaises(LedgerTamperedError):
                    await ledger.get_history("ord-1")

                v2_key = storage._entry_key("orders", "ord-1", 2)
                raw_v2, ver2 = store.items[v2_key]
                raw_v2["notes"] = "TAMPERED_V2"
                store.items[v2_key] = (raw_v2, ver2 + 1)
                with self.assertRaises(LedgerTamperedError):
                    await ledger.get_latest("ord-1")

                unverified = await ledger.get_latest_unverified("ord-1")
                assert unverified is not None
                self.assertEqual(unverified.version, 2)

    async def test_unsafe_dapr_state_ledger_storage_requires_unsafe_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = FakeDaprSidecar()
            async with store.client() as client:
                unsafe = UnsafeDaprStateLedgerStorage("statestore", client=client)
                signer = LocalSigner(Path(tmp) / "k.pem")
                pub = InMemoryEventPublisher()

                with self.assertRaises(UnsafeStorageError):
                    dapr_ledger.configure(
                        app_id="svc", storage=unsafe, signer=signer, publisher=pub
                    )

                dapr_ledger.configure_unsafe(
                    app_id="svc", storage=unsafe, signer=signer, publisher=pub
                )
                ledger = dapr_ledger.get_ledger("audit")

                with self.assertRaises(UnsafeStorageError):
                    await ledger.append("s1", {"k": 1}, actor="svc", notes="nope")

                e1 = await ledger.append_unsafe("s1", {"k": 1}, actor="svc", notes="ok")
                self.assertEqual(e1.version, 1)
                latest = await ledger.get_latest("s1")
                assert latest is not None
                self.assertEqual(latest.payload["k"], 1)

    async def test_dapr_state_checkpoint_storage_with_receiver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "k.pub.pem"
            signer = LocalSigner(Path(tmp) / "k.pem", public_key_export_path=pub_path)
            pub = InMemoryEventPublisher()
            runtime = LedgerRuntime.create(
                app_id="config-ledger",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )
            ledger = runtime.get_ledger("app_config_ledger")
            await ledger.append("s1", {"rps": 100}, actor="alice", notes="v1")
            await ledger.append("s1", {"rps": 200}, actor="alice", notes="v2")

            store = FakeDaprSidecar()
            async with store.client() as client:
                cp_storage = DaprStateCheckpointStorage("statestore", client=client)
                receiver = CheckpointReceiver(
                    storage=cp_storage,
                    key_resolver=LocalPemKeyResolver(key_path=pub_path),
                    policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
                )

                r1 = await receiver.handle_event({"data": pub.events[0].model_dump(mode="json")})
                r2 = await receiver.handle_event({"data": pub.events[1].model_dump(mode="json")})
                self.assertEqual(r1.action, "SUCCESS")
                self.assertEqual(r2.action, "SUCCESS")

                cp1 = await receiver.get_checkpoint("config-ledger", "app_config_ledger", "s1", 1)
                cp2 = await receiver.get_checkpoint("config-ledger", "app_config_ledger", "s1", 2)
                assert cp1 and cp2
                self.assertEqual(cp2.prev_checkpoint_hash, cp1.checkpoint_hash)

                # Direct overwrite attempt blocked
                with self.assertRaises(BlobAlreadyExistsError):
                    await cp_storage.put_checkpoint_if_absent(cp1)

                # Transient 503 -> RETRY
                store.fail_next_status = 503
                dup_or_retry = await receiver.handle_event(pub.events[1].model_dump(mode="json"))
                self.assertEqual(dup_or_retry.action, "RETRY")

                # Tampered event -> DROP and incident persisted, but the stream keeps running:
                # only validly signed conflicts may halt a stream.
                bad = pub.events[0].model_dump(mode="json")
                bad["entry"]["notes"] = "tampered"
                res_bad = await receiver.handle_event(bad)
                self.assertEqual(res_bad.action, "DROP")

                incidents = await receiver.list_incidents()
                self.assertEqual(len(incidents), 1)
                metrics = await receiver.get_metrics()
                self.assertEqual(metrics.halted_streams, 0)

                # Rolling incident index cap (L2) keeps newest N entries in index
                bounded = DaprStateCheckpointStorage(
                    "statestore", client=client, key_prefix="bounded-cp", max_indexed_incidents=3
                )
                from dapr_ledger.models import SecurityIncident

                for i in range(5):
                    await bounded.put_incident(
                        SecurityIncident(
                            incident_id=f"inc-{i}",
                            detected_at=f"2026-12-12T00:00:0{i}Z",
                            reason="test",
                            raw_event={},
                        )
                    )
                listed = await bounded.list_incidents(limit=10)
                self.assertEqual([inc.incident_id for inc in listed], ["inc-4", "inc-3", "inc-2"])


if __name__ == "__main__":
    unittest.main()
