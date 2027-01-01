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
    Ledger,
    LedgerRuntime,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.dapr_http import DaprHttpClient  # noqa: E402
from dapr_ledger.dapr_state import (  # noqa: E402
    _parse_head_version,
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
from dapr_ledger.storage import AppendTail  # noqa: E402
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
                req_before_v2 = len(store.requests)
                v2 = await ledger.append(
                    {"total": 25.5}, actor="svc", notes="updated", stream_key="ord-1"
                )
                v2_reqs = [(m, u) for m, u, _, _ in store.requests[req_before_v2:]]
                self.assertEqual(len(v2_reqs), 3)
                self.assertEqual([m for m, _ in v2_reqs], ["GET", "GET", "POST"])
                self.assertIn("%3Ahead%3A", v2_reqs[0][1])
                self.assertIn("%3Aentry%3A", v2_reqs[1][1])
                self.assertTrue(v2_reqs[2][1].endswith("/transaction"))
                self.assertEqual((v1.version, v2.version), (1, 2))
                self.assertTrue(await ledger.flush())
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
                head_key = storage.head_key("orders", "ord-1")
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
                cursor_key = storage.pub_cursor_key("orders", "ord-other")

                def _race_other_stream_indexes(_body: object) -> None:
                    s_cur, s_ver = store.items[streams_key]
                    store.items[streams_key] = (sorted([*s_cur, "ord-other"]), s_ver + 1)

                store.on_before_transaction = _race_other_stream_indexes
                v_new = await ledger.append(
                    {"total": 50}, actor="svc", notes="parallel", stream_key="ord-2"
                )
                self.assertEqual(v_new.version, 1)
                self.assertEqual(
                    await storage.list_stream_keys("orders"),
                    ["ord-1", "ord-2", "ord-other"],
                )

                # Entry docs are immutable and compact (no "published" key, defaults omitted)
                for k, (val, ver) in store.items.items():
                    if ":entry:" in k:
                        self.assertNotIn("published", val)
                        self.assertNotIn("sv", val)
                        self.assertNotIn("acr", val)
                        self.assertIn("sk", val)
                        self.assertIn("v", val)
                        self.assertIn("p", val)
                        self.assertIn("eh", val)
                        self.assertEqual(ver, 1)
                v1_raw, _ = store.items[storage.entry_key("orders", "ord-1", 1)]
                v2_raw, _ = store.items[storage.entry_key("orders", "ord-1", 2)]
                self.assertNotIn("ph", v1_raw)
                self.assertIn("ph", v2_raw)

                # ETag CAS retry on mark_published pub-cursor update
                store.items[cursor_key] = ({"published_through": 0}, 1)
                store.partitions[cursor_key] = "orders"
                raced_cursor = False

                def _race_cursor_on_save(items: list[dict[str, object]]) -> None:
                    nonlocal raced_cursor
                    if not raced_cursor and items and items[0]["key"] == cursor_key:
                        raced_cursor = True
                        store.items[cursor_key] = ({"published_through": 0, "extra": [3]}, 2)

                store.on_before_save = _race_cursor_on_save
                await storage.mark_published("orders", "ord-other", 1)
                final_cursor, _ = store.items[cursor_key]
                self.assertEqual(final_cursor, {"published_through": 1, "extra": [3]})
                # Out-of-order folding: marking v2 collapses [3] into published_through=3
                await storage.mark_published("orders", "ord-other", 2)
                self.assertEqual(store.items[cursor_key][0], {"published_through": 3})

                # Out-of-band tampering: v1 caught by get_history(), v2 by warm get_latest()
                v1_key = storage.entry_key("orders", "ord-1", 1)
                raw_v1, ver1 = store.items[v1_key]
                raw_v1["n"] = "TAMPERED"
                store.items[v1_key] = (raw_v1, ver1 + 1)

                with self.assertRaises(LedgerTamperedError):
                    await ledger.get_history("ord-1")

                v2_key = storage.entry_key("orders", "ord-1", 2)
                raw_v2, ver2 = store.items[v2_key]
                raw_v2["n"] = "TAMPERED_V2"
                store.items[v2_key] = (raw_v2, ver2 + 1)
                with self.assertRaises(LedgerTamperedError):
                    await ledger.get_latest("ord-1")

                unverified = await ledger.get_latest_unverified("ord-1")
                assert unverified is not None
                self.assertEqual(unverified.version, 2)

                # Multi-replica handoff uses 3 HTTP hops: GET head -> POST bulk -> POST transaction
                await ledger.append(
                    {"total": 1.0}, actor="svc", notes="r-v1", stream_key="ord-race"
                )
                peer = Ledger(
                    app_id="orders-svc",
                    ledger_id="orders",
                    stream_key="stream_key",
                    storage=storage,
                    signer=signer,
                    publisher=pub,
                )
                await peer.append({"total": 2.0}, actor="svc", notes="r-v2", stream_key="ord-race")
                await peer.append({"total": 3.0}, actor="svc", notes="r-v3", stream_key="ord-race")
                req_before_v4 = len(store.requests)
                v4 = await ledger.append(
                    {"total": 4.0}, actor="svc", notes="r-v4", stream_key="ord-race"
                )
                v4_reqs = [(m, u) for m, u, _, _ in store.requests[req_before_v4:]]
                self.assertEqual(v4.version, 4)
                self.assertEqual(len(v4_reqs), 3)
                self.assertEqual([m for m, _ in v4_reqs], ["GET", "POST", "POST"])
                self.assertIn("%3Ahead%3A", v4_reqs[0][1])
                self.assertIn("/bulk?", v4_reqs[1][1])
                self.assertTrue(v4_reqs[2][1].endswith("/transaction"))

                # Truncated tail drops stale token if another writer advances before catch-up
                await peer.append({"total": 5.0}, actor="svc", notes="r-v5", stream_key="ord-race")
                await peer.append({"total": 6.0}, actor="svc", notes="r-v6", stream_key="ord-race")
                orig_get_history = storage.get_history
                raced_once = False

                async def _advance_before_history(*args, **kwargs):
                    nonlocal raced_once
                    if not raced_once:
                        raced_once = True
                        await peer.append(
                            {"total": 7.0}, actor="svc", notes="r-v7", stream_key="ord-race"
                        )
                    return await orig_get_history(*args, **kwargs)

                with (
                    patch("dapr_ledger.stream_verifier._APPEND_TAIL_LIMIT", 2),
                    patch.object(storage, "get_history", side_effect=_advance_before_history),
                ):
                    v8 = await ledger.append(
                        {"total": 8.0}, actor="svc", notes="r-v8", stream_key="ord-race"
                    )
                self.assertEqual(v8.version, 8)

                # Sparse truncated tail with missing v2 (64 entries < _APPEND_TAIL_LIMIT=65)
                # must still continue to head and append v71 on the first call.
                sparse_a = Ledger(
                    app_id="orders-svc",
                    ledger_id="orders-sparse",
                    stream_key="stream_key",
                    storage=storage,
                    signer=signer,
                    publisher=pub,
                    on_tamper="continue",
                )
                sparse_b = Ledger(
                    app_id="orders-svc",
                    ledger_id="orders-sparse",
                    stream_key="stream_key",
                    storage=storage,
                    signer=signer,
                    publisher=pub,
                    on_tamper="continue",
                )
                await sparse_a.append({"total": 1.0}, actor="svc", notes="s-v1", stream_key="ord-s")
                await sparse_b.append({"total": 2.0}, actor="svc", notes="s-v2", stream_key="ord-s")
                del store.items[storage.entry_key("orders-sparse", "ord-s", 2)]
                for ver in range(3, 71):
                    last_sparse = await sparse_b.append(
                        {"total": float(ver)},
                        actor="svc",
                        notes=f"s-v{ver}",
                        stream_key="ord-s",
                    )
                self.assertEqual(last_sparse.version, 70)
                sparse_read = await storage.read_tail_for_append(
                    "orders-sparse", "ord-s", min_version=1, limit=65
                )
                self.assertEqual(len(sparse_read.entries), 64)
                self.assertIsNone(sparse_read.token)
                self.assertTrue(sparse_read.has_more)
                v71 = await sparse_a.append(
                    {"total": 71.0}, actor="svc", notes="s-v71", stream_key="ord-s"
                )
                self.assertEqual(v71.version, 71)
                self.assertEqual(v71.prev_hash, last_sparse.entry_hash)

                # Empty truncated tail (all entries in [1..65] missing) falls back cleanly to v66+
                empty_a = Ledger(
                    app_id="orders-svc",
                    ledger_id="orders-empty",
                    stream_key="stream_key",
                    storage=storage,
                    signer=signer,
                    publisher=pub,
                    on_tamper="continue",
                )
                empty_b = Ledger(
                    app_id="orders-svc",
                    ledger_id="orders-empty",
                    stream_key="stream_key",
                    storage=storage,
                    signer=signer,
                    publisher=pub,
                    on_tamper="continue",
                )
                await empty_a.append({"total": 1.0}, actor="svc", notes="e-v1", stream_key="ord-e")
                for ver in range(2, 66):
                    await empty_b.append(
                        {"total": float(ver)}, actor="svc", notes=f"e-v{ver}", stream_key="ord-e"
                    )
                for ver in range(1, 66):
                    del store.items[storage.entry_key("orders-empty", "ord-e", ver)]
                for ver in range(66, 71):
                    last_empty = await empty_b.append(
                        {"total": float(ver)}, actor="svc", notes=f"e-v{ver}", stream_key="ord-e"
                    )
                empty_read = await storage.read_tail_for_append(
                    "orders-empty", "ord-e", min_version=1, limit=65
                )
                self.assertEqual(empty_read, AppendTail([], has_more=True))
                ev71 = await empty_a.append(
                    {"total": 71.0}, actor="svc", notes="e-v71", stream_key="ord-e"
                )
                self.assertEqual(ev71.version, 71)
                self.assertEqual(ev71.prev_hash, last_empty.entry_hash)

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
            await ledger.flush()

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

                incidents = (await receiver.list_incidents()).items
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
            hkey = storage.head_key("orders", "s1")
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
            ekey1 = storage.entry_key("orders", "s1", 1)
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
            ckey = storage.pub_cursor_key("orders", "s1")
            sidecar.items[ckey] = ({"published_through": "bad", "extra": [True, 0, "x"]}, 10)
            sidecar.partitions[ckey] = "orders"
            self.assertEqual(len(await storage.list_unpublished("orders", limit=1)), 1)

            # mark_published exhausting 10 PreconditionFailedError retries
            with patch.object(
                storage._http,
                "state_save",
                side_effect=PreconditionFailedError("etag conflict"),
            ):
                with self.assertRaises(ConcurrentWriteError):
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
            # read_tail_for_append edge branches
            self.assertEqual(
                await storage.read_tail_for_append("orders", "missing", min_version=1),
                AppendTail([]),
            )
            self.assertEqual(
                await storage.read_tail_for_append("orders", "s1", min_version=1, limit=1),
                AppendTail([{"version": 1, "missing_head_entry": True}]),
            )
            self.assertEqual(
                await storage.read_tail_for_append("orders", "s1", min_version=5),
                AppendTail([]),
            )
            sidecar.items[hkey] = ({"version": 3, "entry_hash": "c" * 64}, 9)
            self.assertEqual(
                await storage.read_tail_for_append("orders", "s1", min_version=1, limit=5),
                AppendTail([{"version": None, "missing_head_version": 3}]),
            )
            self.assertEqual(
                await storage.read_tail_for_append("orders", "s1", min_version=1, limit=1),
                AppendTail([], has_more=True),
            )
            sidecar.items[storage.entry_key("orders", "s1", 1)] = (
                rec1.model_dump(mode="json"),
                1,
            )
            sidecar.partitions[storage.entry_key("orders", "s1", 1)] = "orders"
            sidecar.items[storage.entry_key("orders", "s1", 3)] = (
                rec1.model_copy(update={"version": 3, "entry_hash": "c" * 64}).model_dump(
                    mode="json"
                ),
                1,
            )
            sidecar.partitions[storage.entry_key("orders", "s1", 3)] = "orders"
            gapped = await storage.read_tail_for_append("orders", "s1", min_version=1, limit=5)
            self.assertEqual(len(gapped.entries), 2)
            self.assertIsNone(gapped.token)
            self.assertFalse(gapped.has_more)
            trunc = await storage.read_tail_for_append("orders", "s1", min_version=1, limit=2)
            self.assertEqual(len(trunc.entries), 1)
            self.assertIsNone(trunc.token)
            self.assertTrue(trunc.has_more)
            sidecar.items[hkey] = ({"version": "bad"}, 10)
            bad_latest, bad_latest_token = await storage.read_latest_for_append("orders", "s1")
            self.assertIsInstance(bad_latest, dict)
            self.assertIn("corrupted_head", bad_latest)  # type: ignore[arg-type]
            self.assertIsNone(bad_latest_token)
            bad_read = await storage.read_tail_for_append("orders", "s1", min_version=1)
            self.assertIn("corrupted_head", bad_read.entries[0])
            self.assertIsNone(bad_read.token)
            self.assertFalse(bad_read.has_more)
            with self.assertRaises(ValueError):
                await storage.read_tail_for_append("orders", "s1", min_version=0)
            with self.assertRaises(ValueError):
                await storage.read_tail_for_append("orders", "s1", min_version=1, limit=0)

            # Restore missing-v1 head state for subsequent get_history assertions
            sidecar.items.pop(ekey1, None)
            sidecar.items.pop(storage.entry_key("orders", "s1", 3), None)
            sidecar.items[hkey] = ({"version": 1, "entry_hash": rec1.entry_hash}, "h1")
            self.assertEqual(
                await storage.get_history("orders", "s1", limit=1),
                [{"version": None, "missing_head_version": 1}],
            )
            # When v1 exists and head points to missing v2, limit=1 returns v1 cleanly
            sidecar.items[ekey1] = (rec1.model_dump(mode="json"), "e1")
            sidecar.items[hkey] = ({"version": 2, "entry_hash": rec1.entry_hash}, "h2")
            self.assertEqual(
                len(await storage.get_history("orders", "s1", limit=1)),
                1,
            )
            self.assertEqual(
                await storage.get_history("orders", "s1", min_version=2, limit=1),
                [{"version": None, "missing_head_version": 2}],
            )
            del sidecar.items[ekey1]
            sidecar.items[hkey] = ({"version": 1, "entry_hash": rec1.entry_hash}, "h1")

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
            # Duplicate incident write hits idempotent index update path
            await cp_storage.put_incident(halt_inc)

            hkey = cp_storage._halt_key("app", "orders", "s1")
            sidecar.items[hkey] = ({"corrupt": True}, 1)
            with self.assertRaisesRegex(StorageUnavailableError, "Corrupted halt record"):
                await cp_storage.get_halt("app", "orders", "s1")

            akey = cp_storage._cp_anchor_key("app", "orders", "s1")
            orig_anchor = sidecar.items[akey]
            sidecar.items[akey] = ("bad-anchor", 99)
            with self.assertRaisesRegex(StorageUnavailableError, "Corrupted checkpoint anchor"):
                await cp_storage.get_latest_checkpoint("app", "orders", "s1")
            sidecar.items[akey] = orig_anchor

            # Non-dict incident payload in index is skipped cleanly by parse_incident_records
            sidecar.items["bad-inc-key"] = ("not-a-dict", 1)
            idx_key = cp_storage._incidents_index_key()
            existing_idx, idx_etag = sidecar.items.get(idx_key, ([], 0))
            sidecar.items[idx_key] = ([*existing_idx, "bad-inc-key"], idx_etag + 1)
            listed_inc = await cp_storage.list_incidents(limit=10)
            self.assertTrue(all(i.incident_id != "bad-inc-key" for i in listed_inc))

            # Cross-stream spoofed cursor key is rejected by list_cursors
            spoof_key = cp_storage._cursor_key("app", "orders", "spoofed-stream")
            sidecar.items[spoof_key] = (cur.model_dump(mode="json"), 1)
            cidx_key = cp_storage._cursors_index_key()
            cidx, cidx_etag = sidecar.items.get(cidx_key, ([], 0))
            sidecar.items[cidx_key] = ([*cidx, spoof_key], cidx_etag + 1)
            with self.assertLogs("dapr_ledger.dapr_state", level="WARNING") as logs:
                listed_cursors = await cp_storage.list_cursors()
            self.assertEqual([c.stream_key for c in listed_cursors], ["s1"])
            self.assertTrue(any("Ignoring mismatched cursor" in m for m in logs.output))

    async def test_pub_cursor_round_robin_batch_and_stream_leases(self) -> None:
        sidecar = FakeDaprSidecar()
        now = [1000.0]
        async with sidecar.client() as client:
            st_a = DaprStateLedgerStorage("statestore", client=client, clock=lambda: now[0])
            st_b = DaprStateLedgerStorage("statestore", client=client, clock=lambda: now[0])
            with tempfile.TemporaryDirectory() as tmp:
                signer = LocalSigner(Path(tmp) / "k.pem")
                led = Ledger(
                    app_id="app",
                    ledger_id="rr",
                    stream_key="stream_key",
                    storage=st_a,
                    signer=signer,
                    publisher=InMemoryEventPublisher(),
                )
                for sk in ("a", "b", "c"):
                    for n in (1, 2, 3):
                        await led.append({"n": n}, actor="alice", notes=f"{sk}-{n}", stream_key=sk)

                # Zero pub-cursor keys written during append_entry
                self.assertFalse(any(":pub-cursor:" in k for k in sidecar.items))

                # Round-robin limit picks v1 from each stream first
                first = await st_a.list_unpublished("rr", limit=3)
                self.assertEqual(
                    [(e.stream_key, e.version) for e in first],  # type: ignore[union-attr]
                    [("a", 1), ("b", 1), ("c", 1)],
                )

                # stream_keys + exclude_streams filters
                filtered = await st_a.list_unpublished(
                    "rr", stream_keys=["a", "b", "c"], exclude_streams={"b"}
                )
                self.assertEqual(
                    sorted({e.stream_key for e in filtered}),  # type: ignore[union-attr]
                    ["a", "c"],
                )

                # Empty / idempotent mark_published + out-of-order extra skipping
                await st_a.mark_published("rr", "a", [])
                await st_a.mark_published("rr", "a", [1, 3])
                self.assertEqual(
                    [
                        (e.stream_key, e.version)
                        for e in await st_a.list_unpublished("rr", stream_keys=["a"])
                    ],  # type: ignore[union-attr]
                    [("a", 2)],
                )
                self.assertEqual(
                    [
                        (e.stream_key, e.version)
                        for e in await st_a.list_unpublished("rr", stream_keys=["a"], limit=1)
                    ],  # type: ignore[union-attr]
                    [("a", 2)],
                )
                await st_a.mark_published("rr", "a", [2])
                await st_a.mark_published("rr", "a", [1, 2, 3])  # idempotent no-op
                self.assertEqual(await st_a.list_unpublished("rr", stream_keys=["a"]), [])

                # Missing entry doc + corrupted head skipped cleanly in list_unpublished
                del sidecar.items[st_a.entry_key("rr", "b", 2)]
                sidecar.items[st_a.head_key("rr", "ghost")] = ({"version": "bad"}, 1)
                sidecar.partitions[st_a.head_key("rr", "ghost")] = "rr"
                rem_ghost = await st_a.list_unpublished("rr", stream_keys=["ghost"])
                self.assertEqual(rem_ghost, [])
                rem_b = await st_a.list_unpublished("rr", stream_keys=["b"])
                self.assertEqual(
                    [(e.stream_key, e.version) for e in rem_b],  # type: ignore[union-attr]
                    [("b", 1), ("b", 3)],
                )
                # All versions already marked via extra while pt < head -> returns []
                b_ckey = st_a.pub_cursor_key("rr", "b")
                sidecar.items[b_ckey] = (
                    {"published_through": 0, "extra": [1, 2, 3]},
                    5,
                )
                sidecar.partitions[b_ckey] = "rr"
                self.assertEqual(await st_a.list_unpublished("rr", stream_keys=["b"]), [])
                self.assertEqual(await st_a.list_unpublished("rr", stream_keys=["b"], limit=2), [])

                # Stateless stream lease validation, renewal, conflict, expiry, PreconditionFailed
                with self.assertRaisesRegex(ValueError, "ttl_seconds"):
                    await st_a.try_acquire_stream_lease("rr", "c", "w1", ttl_seconds=0)
                with self.assertRaisesRegex(ValueError, "owner"):
                    await st_a.try_acquire_stream_lease("rr", "c", "   ", ttl_seconds=5.0)
                self.assertTrue(
                    await st_a.try_acquire_stream_lease("rr", "c", "w1", ttl_seconds=5.0)
                )
                # Re-entrant renewal by same owner succeeds
                self.assertTrue(
                    await st_a.try_acquire_stream_lease("rr", "c", "w1", ttl_seconds=5.0)
                )
                # Competing owner blocked while lease active
                self.assertFalse(
                    await st_b.try_acquire_stream_lease("rr", "c", "w2", ttl_seconds=5.0)
                )
                # Advance unified clock past TTL -> takeover succeeds
                now[0] = 1010.0
                self.assertTrue(
                    await st_b.try_acquire_stream_lease("rr", "c", "w2", ttl_seconds=5.0)
                )
                # PreconditionFailedError returns False
                with patch.object(
                    st_b._http, "state_save", side_effect=PreconditionFailedError("race")
                ):
                    self.assertFalse(
                        await st_b.try_acquire_stream_lease("rr", "c", "w2", ttl_seconds=5.0)
                    )

            # DaprStateCheckpointStorage supports shared http= injection and leaves it open
            shared_http = DaprHttpClient(
                dapr_http_url="http://dapr:3500", transport=sidecar.transport()
            )
            async with DaprStateCheckpointStorage("statestore", http=shared_http) as cp_shared:
                self.assertIs(cp_shared._http, shared_http)
                self.assertIsNone(await cp_shared.get_halt("app", "orders", "s1"))
                client = shared_http.get_client()
            self.assertFalse(client.is_closed)
            self.assertIs(shared_http.get_client(), client)
            await shared_http.state_get("statestore", "still-open")
            await shared_http.close()

    async def test_list_stream_heads_bulk_and_corruption_parity(self) -> None:
        sidecar = FakeDaprSidecar()
        async with sidecar.client() as client:
            storage = DaprStateLedgerStorage("statestore", client=client)
            self.assertEqual(await storage.list_stream_heads("empty"), {})
            with tempfile.TemporaryDirectory() as tmp:
                signer = LocalSigner(Path(tmp) / "k.pem")
                led = Ledger(
                    app_id="app",
                    ledger_id="bulk",
                    stream_key="stream_key",
                    storage=storage,
                    signer=signer,
                    publisher=InMemoryEventPublisher(),
                )
                for sk in ("s-c", "s-a", "s-b", "s-d"):
                    await led.append({"n": 1}, actor="alice", notes="v1", stream_key=sk)
                await led.append({"n": 2}, actor="alice", notes="v2", stream_key="s-b")

                # Healthy multi-stream ledger uses 3 HTTP calls: GET streams + 2x POST bulk
                req_start = len(sidecar.requests)
                heads = await storage.list_stream_heads("bulk")
                reqs = [(m, u) for m, u, _, _ in sidecar.requests[req_start:]]
                self.assertEqual(len(reqs), 3)
                self.assertEqual([m for m, _ in reqs], ["GET", "POST", "POST"])
                self.assertIn("/bulk?", reqs[1][1])
                self.assertIn("/bulk?", reqs[2][1])
                self.assertEqual(list(heads), ["s-a", "s-b", "s-c", "s-d"])
                self.assertEqual(heads["s-b"].version, 2)  # type: ignore[union-attr]

                # Missing head, corrupted head, and missing entry match get_latest() parity
                del sidecar.items[storage.head_key("bulk", "s-a")]
                sidecar.items[storage.head_key("bulk", "s-c")] = ({"version": "bad"}, 9)
                del sidecar.items[storage.entry_key("bulk", "s-d", 1)]
                heads_bad = await storage.list_stream_heads("bulk")
                self.assertEqual(list(heads_bad), ["s-b", "s-c", "s-d"])
                for sk in ("s-b", "s-c", "s-d"):
                    self.assertEqual(heads_bad[sk], await storage.get_latest("bulk", sk))
                self.assertIsNone(await storage.get_latest("bulk", "s-a"))

                # All heads missing skips entry bulk fetch cleanly
                for sk in ("s-a", "s-b", "s-c", "s-d"):
                    sidecar.items.pop(storage.head_key("bulk", sk), None)
                req_empty = len(sidecar.requests)
                self.assertEqual(await storage.list_stream_heads("bulk"), {})
                self.assertEqual(len(sidecar.requests) - req_empty, 2)

    async def test_incident_tombstone_recovers_after_ttl(self) -> None:
        from dapr_ledger._internal import INCIDENT_TOMBSTONE_TTL_SECONDS, validate_incident_query

        sidecar = FakeDaprSidecar()
        async with sidecar.client() as client:
            st1 = DaprStateCheckpointStorage("statestore", client=client)
            key = st1._incident_key("2026-12-05T00:00:00Z", "inc-ttl")
            idx_key = st1._incidents_index_key()
            sidecar.items[key] = ({"corrupt": True}, 1)
            sidecar.items[idx_key] = ([key], 1)

            now = [200.0]
            with patch("dapr_ledger._internal.time.monotonic", side_effect=lambda: now[0]):
                with self.assertLogs("dapr_ledger.dapr_state", level="WARNING"):
                    p_bad = await st1.query_incidents(validate_incident_query(limit=10))
                self.assertEqual(p_bad.items, [])

                repaired = SecurityIncident(
                    incident_id="inc-ttl",
                    detected_at="2026-12-05T00:00:00Z",
                    reason="repaired",
                    app_id="app-a",
                    ledger_id="orders",
                    stream_key="s1",
                    halted=False,
                    raw_event={},
                )
                sidecar.items[key] = (repaired.model_dump(mode="json"), 2)

                p_cached = await st1.query_incidents(validate_incident_query(limit=10))
                self.assertEqual(p_cached.items, [])

                now[0] += INCIDENT_TOMBSTONE_TTL_SECONDS + 1.0
                p_recovered = await st1.query_incidents(validate_incident_query(limit=10))
            self.assertEqual([i.incident_id for i in p_recovered.items], ["inc-ttl"])

    async def test_put_incident_first_write_wins_two_instances_and_race(self) -> None:
        from dapr_ledger._internal import validate_incident_query

        sidecar = FakeDaprSidecar()
        async with sidecar.client() as client:
            st1 = DaprStateCheckpointStorage("statestore", client=client)
            st2 = DaprStateCheckpointStorage("statestore", client=client)

            inc_a = SecurityIncident(
                incident_id="inc-worm-2",
                detected_at="2026-12-06T00:00:00Z",
                reason="first",
                app_id="app-a",
                ledger_id="orders",
                stream_key="s1",
                halted=False,
                raw_event={},
            )
            inc_b = inc_a.model_copy(update={"app_id": "app-b", "reason": "overwrite"})

            await st1.put_incident(inc_a)
            await st2.put_incident(inc_b)

            key = st1._incident_key(inc_a.detected_at, inc_a.incident_id)
            stored_val, _ = sidecar.items[key]
            self.assertEqual(stored_val["app_id"], "app-a")

            for st in (st1, st2):
                pa = await st.query_incidents(validate_incident_query(app_id="app-a"))
                pb = await st.query_incidents(validate_incident_query(app_id="app-b"))
                self.assertEqual([i.incident_id for i in pa.items], ["inc-worm-2"])
                self.assertEqual(pa.items[0].app_id, "app-a")
                self.assertEqual(pb.items, [])

            # Concurrent PreconditionFailedError race on incident save returns False cleanly
            inc_race = inc_a.model_copy(update={"incident_id": "inc-race"})
            rkey = st1._incident_key(inc_race.detected_at, inc_race.incident_id)
            orig_save = st1._http.state_save

            async def _race_incident_save(store_name: str, items: list[dict], **kwargs):
                if items and items[0]["key"] == rkey:
                    raise PreconditionFailedError("incident race")
                await orig_save(store_name, items, **kwargs)

            with patch.object(st1._http, "state_save", _race_incident_save):
                await st1.put_incident(inc_race)
            self.assertNotIn(rkey, st1._inc_meta_cache)

    async def test_cold_query_incidents_pagination_with_encoded_ids(self) -> None:
        from dapr_ledger._internal import validate_incident_query

        sidecar = FakeDaprSidecar()
        async with sidecar.client() as client:
            writer = DaprStateCheckpointStorage("statestore", client=client)
            ts = "2026-12-07T00:00:00Z"
            for inc_id in ("a:b", "a:c", "a:d"):
                await writer.put_incident(
                    SecurityIncident(
                        incident_id=inc_id,
                        detected_at=ts,
                        reason="encoded",
                        app_id="app-a",
                        ledger_id="orders",
                        stream_key="s1",
                        halted=False,
                        raw_event={},
                    )
                )

            expected = ["a:d", "a:c", "a:b"]
            cursor: str | None = None
            seen: list[str] = []
            seen_cursors: set[str] = set()
            for _ in range(len(expected) + 1):
                cold = DaprStateCheckpointStorage("statestore", client=client)
                page = await cold.query_incidents(validate_incident_query(limit=1, cursor=cursor))
                seen.extend(inc.incident_id for inc in page.items)
                if page.next_cursor is None:
                    break
                self.assertNotIn(page.next_cursor, seen_cursors)
                seen_cursors.add(page.next_cursor)
                cursor = page.next_cursor
            else:
                self.fail(f"Pagination did not terminate within {len(expected) + 1} pages")

            self.assertEqual(seen, expected)


if __name__ == "__main__":
    unittest.main()
