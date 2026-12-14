from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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
)
from dapr_ledger.dapr_state import (  # noqa: E402
    _parse_head_version,
    _update_index_list,
)
from dapr_ledger.errors import (  # noqa: E402
    BlobAlreadyExistsError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.models import (  # noqa: E402
    AllowlistConfig,
    CheckpointRecord,
    LedgerEntryData,
    SecurityIncident,
    StoredLedgerEntry,
    StreamCursor,
    StreamSnapshot,
    StreamSnapshotData,
)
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
                    background_worker=False,
                )
                ledger = dapr_ledger.get_ledger("orders", stream_key="stream_key")

                v1 = await ledger.append(
                    {"total": 10.0}, actor="svc", notes="created", stream_key="ord-1"
                )
                v2 = await ledger.append(
                    {"total": 25.5}, actor="svc", notes="updated", stream_key="ord-1"
                )
                self.assertEqual((v1.version, v2.version), (1, 2))
                self.assertEqual(await storage.list_unpublished("orders"), [])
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
                    await ledger.append(
                        {"total": 30}, actor="svc", notes="conflict", stream_key="ord-1"
                    )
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
                v_new = await ledger.append(
                    {"total": 50}, actor="svc", notes="parallel", stream_key="ord-2"
                )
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
                background_worker=False,
            )
            ledger = runtime.get_ledger("app_config_ledger", stream_key="stream_key")
            await ledger.append({"rps": 100}, actor="alice", notes="v1", stream_key="s1")
            await ledger.append({"rps": 200}, actor="alice", notes="v2", stream_key="s1")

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


class TestDaprStateEdgeCases(unittest.IsolatedAsyncioTestCase):
    async def test_ledger_storage_conflicts_retries_and_missing_paths(self) -> None:
        self.assertIsNone(_parse_head_version("not-a-dict"))
        self.assertIsNone(_parse_head_version({"version": True}))

        sidecar = FakeDaprSidecar()
        async with sidecar.client() as client:
            storage = DaprStateLedgerStorage("statestore", client=client)
            await storage.ensure_indexes("orders")
            self.assertEqual(await storage.list_stream_keys("orders"), [])
            self.assertEqual(await storage.list_unpublished("orders"), [])
            with self.assertRaisesRegex(ValueError, "limit must be >= 1"):
                await storage.list_unpublished("orders", limit=0)
            with self.assertRaisesRegex(ValueError, "limit must be >= 1"):
                await storage.get_history("orders", "s1", limit=0)

            # _update_index_list exhausts 5 PreconditionFailedError retries and re-raises
            with patch.object(
                storage._http,
                "state_save",
                side_effect=PreconditionFailedError("always conflict"),
            ):
                with self.assertRaises(PreconditionFailedError):
                    await _update_index_list(storage._http, "statestore", "idx", lambda x: [*x, 1])

            rec1 = StoredLedgerEntry(
                app_id="app",
                ledger_id="orders",
                ledger_module_version="0.1.0",
                stream_key="s1",
                version=1,
                payload={"n": 1},
                notes="v1",
                actor="alice",
                timestamp="2026-12-12T12:00:00Z",
                prev_hash=None,
                entry_hash="a" * 64,
                key_id="k1",
                algorithm="ES256",
                signature="s" * 88,
            )

            # Corrupted head raises LedgerTamperedError on append_entry
            hkey = storage._head_key("orders", "s1")
            sidecar.items[hkey] = ({"version": "bad"}, 1)
            sidecar.partitions[hkey] = "orders"
            with self.assertRaisesRegex(LedgerTamperedError, "corrupted_head"):
                await storage.append_entry("orders", rec1)

            # Version mismatch raises ConcurrentWriteError
            sidecar.items[hkey] = ({"version": 1, "entry_hash": "a" * 64}, 2)
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", rec1)

            # Existing genesis v1 without head raises ConcurrentWriteError
            del sidecar.items[hkey]
            ekey1 = storage._entry_key("orders", "s1", 1)
            sidecar.items[ekey1] = (rec1.model_dump(mode="json"), 1)
            sidecar.partitions[ekey1] = "orders"
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", rec1)
            del sidecar.items[ekey1]

            # Genesis race when committed head != head_val -> ConcurrentWriteError
            orig_tx = storage._http.state_transaction

            async def _mutating_tx(store_name: str, ops: list[dict], **kwargs):
                await orig_tx(store_name, ops, **kwargs)
                sidecar.items[hkey] = (
                    {"version": 1, "entry_hash": "z" * 64},
                    99,
                )
                sidecar.partitions[hkey] = "orders"

            with patch.object(storage._http, "state_transaction", _mutating_tx):
                with self.assertRaises(ConcurrentWriteError):
                    await storage.append_entry("orders", rec1)
            sidecar.items.clear()
            sidecar.partitions.clear()

            # Normal append + missing_head_entry + get_history missing chunk + min>max
            await storage.append_entry("orders", rec1)
            self.assertEqual(
                await storage.get_history("orders", "s1", min_version=5, max_version=2), []
            )
            ukey = storage._unpublished_key("orders")
            sidecar.items[ukey] = (
                ["ignore-non-dict", {"stream_key": "s1", "version": 1}],
                10,
            )
            sidecar.partitions[ukey] = "orders"
            self.assertEqual(len(await storage.list_unpublished("orders", limit=1)), 1)

            # mark_published exhausting 5 PreconditionFailedError retries
            with patch.object(
                storage._http,
                "state_save",
                side_effect=PreconditionFailedError("etag conflict"),
            ):
                with self.assertRaises(PreconditionFailedError):
                    await storage.mark_published("orders", "s1", 1)

            # Delete entry while keeping head -> get_latest returns missing_head_entry
            del sidecar.items[ekey1]
            self.assertEqual(
                await storage.get_latest("orders", "s1"),
                {"version": 1, "missing_head_entry": True},
            )
            self.assertEqual(
                await storage.get_history("orders", "s1"),
                [{"version": None, "missing_head_version": 1}],
            )

            # Snapshot early return when existing >= new, 5-retry exhaustion, and corrupted snapshot
            snap1 = StreamSnapshot(
                snapshot=StreamSnapshotData(
                    app_id="app",
                    ledger_id="orders",
                    stream_key="s1",
                    version=2,
                    entry_hash="a" * 64,
                    created_at="2026-12-12T12:00:00Z",
                    ledger_module_version="0.1.0",
                ),
                snapshot_hash="b" * 64,
                key_id="k1",
                algorithm="ES256",
                signature="c" * 88,
            )
            await storage.put_snapshot("orders", snap1)
            # Lower version snapshot returns early without saving
            await storage.put_snapshot(
                "orders",
                snap1.model_copy(
                    update={"snapshot": snap1.snapshot.model_copy(update={"version": 1})}
                ),
            )
            with patch.object(
                storage._http,
                "state_save",
                side_effect=PreconditionFailedError("snap conflict"),
            ):
                with self.assertRaises(PreconditionFailedError):
                    await storage.put_snapshot(
                        "orders",
                        snap1.model_copy(
                            update={"snapshot": snap1.snapshot.model_copy(update={"version": 3})}
                        ),
                    )
            skey = storage._snapshot_key("orders", "s1")
            sidecar.items[skey] = ({"bad": True}, 1)
            sidecar.partitions[skey] = "orders"
            with self.assertRaisesRegex(LedgerTamperedError, "corrupted_snapshot"):
                await storage.get_latest_snapshot("orders", "s1")

    async def test_checkpoint_storage_edge_and_error_paths(self) -> None:
        with self.assertRaisesRegex(ValueError, "max_indexed_incidents"):
            DaprStateCheckpointStorage("statestore", max_indexed_incidents=0)

        sidecar = FakeDaprSidecar()
        async with sidecar.client() as client:
            cp_storage = DaprStateCheckpointStorage("statestore", client=client)
            await cp_storage.ensure_containers()
            self.assertIsNone(await cp_storage.get_latest_checkpoint("app", "orders", "s1"))
            self.assertEqual(await cp_storage.list_cursors(), [])
            self.assertIsNone(await cp_storage.get_halt("app", "orders", "s1"))

            cp1 = CheckpointRecord(
                entry=LedgerEntryData(
                    app_id="app",
                    ledger_id="orders",
                    ledger_module_version="0.1.0",
                    stream_key="s1",
                    version=1,
                    actor="alice",
                    notes="v1",
                    timestamp="2026-12-12T12:00:00Z",
                    prev_hash=None,
                    payload={"n": 1},
                ),
                entry_hash="a" * 64,
                checkpoint_hash="b" * 64,
                prev_checkpoint_hash=None,
                start_version=1,
                key_id="kid-1",
                algorithm="ES256",
                signature="c" * 88,
                accepted_at="2026-12-12T12:00:00Z",
            )

            # PreconditionFailedError during state_save -> BlobAlreadyExistsError
            with patch.object(
                cp_storage._http,
                "state_save",
                side_effect=PreconditionFailedError("race"),
            ):
                with self.assertRaises(BlobAlreadyExistsError):
                    await cp_storage.put_checkpoint_if_absent(cp1)

            # PreconditionFailedError on anchor update retries cleanly
            orig_save = cp_storage._http.state_save
            anchor_calls = 0

            async def _flaky_anchor_save(store_name: str, items: list[dict], **kwargs):
                nonlocal anchor_calls
                if items and ":cp-anchor:" in items[0]["key"]:
                    anchor_calls += 1
                    if anchor_calls == 1:
                        raise PreconditionFailedError("anchor race")
                await orig_save(store_name, items, **kwargs)

            with patch.object(cp_storage._http, "state_save", _flaky_anchor_save):
                await cp_storage.put_checkpoint_if_absent(cp1)
            self.assertEqual(anchor_calls, 2)

            # Cursor duplicate etag=None -> PreconditionFailedError
            cur = StreamCursor(
                app_id="app",
                ledger_id="orders",
                stream_key="s1",
                start_version=1,
                last_version=1,
                last_entry_hash="a" * 64,
                last_checkpoint_hash="b" * 64,
                updated_at="2026-12-12T12:00:00Z",
            )
            await cp_storage.put_cursor(cur, None)
            with self.assertRaisesRegex(PreconditionFailedError, "Cursor already exists"):
                await cp_storage.put_cursor(cur, None)

            # Halt PreconditionFailedError ignored when raced; corrupt halt -> StorageUnavailable
            halt_inc = SecurityIncident(
                incident_id="inc-h",
                detected_at="2026-12-12T12:05:00Z",
                reason="fork_detected:v1",
                halted=True,
                app_id="app",
                ledger_id="orders",
                stream_key="s1",
                raw_event={},
            )

            async def _race_halt_save(store_name: str, items: list[dict], **kwargs):
                if items and ":halt:" in items[0]["key"]:
                    raise PreconditionFailedError("halt race")
                await orig_save(store_name, items, **kwargs)

            with patch.object(cp_storage._http, "state_save", _race_halt_save):
                await cp_storage.put_incident(halt_inc)

            hkey = cp_storage._halt_key("app", "orders", "s1")
            sidecar.items[hkey] = ({"corrupt": True}, 1)
            with self.assertRaisesRegex(StorageUnavailableError, "Corrupted halt record"):
                await cp_storage.get_halt("app", "orders", "s1")

            # Non-dict incident payload in index is skipped cleanly by _parse_models
            sidecar.items["bad-inc-key"] = ("not-a-dict", 1)
            idx_key = cp_storage._incidents_index_key()
            existing_idx, idx_etag = sidecar.items.get(idx_key, ([], 0))
            sidecar.items[idx_key] = ([*existing_idx, "bad-inc-key"], idx_etag + 1)
            listed_inc = await cp_storage.list_incidents(limit=10)
            self.assertTrue(all(i.incident_id != "bad-inc-key" for i in listed_inc))


if __name__ == "__main__":
    unittest.main()
