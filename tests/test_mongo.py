from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

try:
    from pymongo import ReadPreference
    from pymongo.errors import ClientBulkWriteException, DuplicateKeyError
except ImportError:  # pragma: no cover
    ClientBulkWriteException = None  # type: ignore[assignment,misc]
    DuplicateKeyError = None  # type: ignore[assignment,misc]
    ReadPreference = None  # type: ignore[assignment,misc]

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_mongo import (  # noqa: E402
    FakeAsyncClient as _FakeAsyncClient,
)
from _fake_mongo import (  # noqa: E402
    FakeAsyncCollection as _FakeAsyncCollection,
)
from _fake_mongo import (  # noqa: E402
    FakeAsyncCursor as _FakeAsyncCursor,
)
from _fake_mongo import (  # noqa: E402
    FakeAsyncDatabase as _FakeAsyncDatabase,
)
from _fake_mongo import (  # noqa: E402
    UpdateResult as _UpdateResult,
)

from dapr_ledger import (  # noqa: E402
    ConcurrentWriteError,
    Ledger,
    LedgerRuntime,
    LedgerTamperedError,
    LocalSigner,
    NullPublisher,
)
from dapr_ledger.models import StoredLedgerEntry  # noqa: E402
from dapr_ledger.mongo import MongoLedgerStorage  # noqa: E402
from dapr_ledger.testing import InMemoryEventPublisher  # noqa: E402


class _FailingPublisher(InMemoryEventPublisher):
    async def publish(self, topic: str, event: Any) -> None:
        raise RuntimeError("pubsub unavailable")


class _RestrictedCollection:
    """Enforces append-only audit collection permissions in unit tests."""

    def __init__(self, inner: _FakeAsyncCollection, *, allow_update: bool) -> None:
        self._inner = inner
        self._allow_update = allow_update

    def with_options(self, *, read_preference: Any = None) -> _RestrictedCollection:
        self._inner.with_options(read_preference=read_preference)
        return self

    async def create_index(self, *_args: Any, **_kwargs: Any) -> str:
        raise PermissionError("create_index denied for runtime role")

    async def delete_one(self, *_args: Any, **_kwargs: Any) -> None:
        raise PermissionError("delete_one denied for runtime role")

    async def delete_many(self, *_args: Any, **_kwargs: Any) -> None:
        raise PermissionError("delete_many denied for runtime role")

    async def update_one(self, *args: Any, **kwargs: Any) -> _UpdateResult:
        if not self._allow_update:
            raise PermissionError("update_one denied for immutable ledger collection")
        return await self._inner.update_one(*args, **kwargs)

    async def find_one(self, *args: Any, **kwargs: Any) -> dict[str, Any] | None:
        return await self._inner.find_one(*args, **kwargs)

    def find(self, *args: Any, **kwargs: Any) -> _FakeAsyncCursor:
        return self._inner.find(*args, **kwargs)

    async def insert_one(self, doc: dict[str, Any]) -> None:
        await self._inner.insert_one(doc)

    async def distinct(self, field: str) -> list[Any]:
        return await self._inner.distinct(field)

    def aggregate(self, pipeline: list[dict[str, Any]]) -> _FakeAsyncCursor:
        return self._inner.aggregate(pipeline)


class _RestrictedDatabase:
    def __init__(
        self,
        inner: _FakeAsyncDatabase,
        *,
        heads_collection: str,
        cursors_collection: str,
    ) -> None:
        self._inner = inner
        self.name = inner.name
        self._mutable = {heads_collection, cursors_collection}
        self.client = _FakeAsyncClient(self)

    def __getitem__(self, name: str) -> _RestrictedCollection:
        return _RestrictedCollection(self._inner[name], allow_update=(name in self._mutable))


@unittest.skipIf(DuplicateKeyError is None, "pymongo extra is not installed")
class TestMongoLedgerStorage(unittest.IsolatedAsyncioTestCase):
    async def test_standalone_append_lazy_indexes_reads_and_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = _FakeAsyncDatabase()
            storage = MongoLedgerStorage(db)
            signer = LocalSigner(Path(tmp) / "k.pem")

            runtime = LedgerRuntime.create(
                app_id="orders-svc",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                background_worker=False,
            )
            ledger = runtime.get_ledger("orders", stream_key="stream_key")

            v1 = await ledger.append(
                {"total": 10}, actor="alice", notes="created", stream_key="ord-1"
            )
            v2 = await ledger.append(
                {"total": 25}, actor="bob", notes="updated", stream_key="ord-1"
            )
            self.assertEqual((v1.version, v2.version), (1, 2))
            self.assertEqual(len(await storage.list_unpublished("orders")), 2)
            self.assertTrue(await ledger.flush())
            self.assertEqual(await storage.list_unpublished("orders"), [])

            col = db["orders"]
            heads = db["dapr_ledger_stream_heads"]
            cursors = db["dapr_ledger_pub_cursors"]
            self.assertEqual(col.create_index_calls, 1)
            self.assertEqual(col.indexes, [([("sk", 1), ("v", 1)], True)])
            self.assertEqual(heads.create_index_calls, 1)
            self.assertEqual(cursors.create_index_calls, 1)
            self.assertIn(([("ledger_id", 1), ("stream_key", 1)], True), heads.indexes)
            self.assertIn(([("ledger_id", 1), ("stream_key", 1)], True), cursors.indexes)
            self.assertTrue(all("published" not in d for d in col.docs))
            self.assertTrue(all("sv" not in d and "acr" not in d for d in col.docs))
            self.assertNotIn("ph", col.docs[0])
            self.assertIn("ph", col.docs[1])
            self.assertTrue(col.read_preferences_used)
            self.assertTrue(all(rp == ReadPreference.PRIMARY for rp in col.read_preferences_used))

            heads.find_filters.clear()
            cursors.find_filters.clear()
            latest = await ledger.get_latest("ord-1")
            assert latest is not None
            self.assertEqual(latest.version, 2)
            self.assertIn({"sk": "ord-1", "v": {"$gte": 2}}, col.find_filters)
            self.assertEqual(len(await ledger.get_history("ord-1")), 2)
            self.assertEqual([s.stream_key for s in await ledger.list_streams()], ["ord-1"])
            self.assertEqual(heads.find_filters, [])
            self.assertEqual(len(col.aggregate_pipelines), 1)
            self.assertEqual(cursors.find_filters, [])

            heads.find_filters.clear()
            raw_latest = await storage.get_latest("orders", "ord-1")
            self.assertIsInstance(raw_latest, StoredLedgerEntry)
            self.assertEqual(heads.find_filters, [])
            self.assertEqual(cursors.find_filters, [])

            # Warm append executes exactly 2 RTTs: 1 bounded tail find + 1 client.bulk_write
            from dapr_ledger.stream_verifier import _APPEND_TAIL_LIMIT

            col.find_one_calls = 0
            col.find_filters.clear()
            col.limits_seen.clear()
            db.client.bulk_write_calls = 0
            v3 = await ledger.append(
                {"total": 30}, actor="bob", notes="two-rtt", stream_key="ord-1"
            )
            self.assertEqual(v3.version, 3)
            self.assertEqual(
                (col.find_one_calls, len(col.find_filters), db.client.bulk_write_calls),
                (0, 1, 1),
            )
            self.assertEqual(col.find_filters, [{"sk": "ord-1", "v": {"$gte": 2}}])
            self.assertEqual(col.limits_seen, [_APPEND_TAIL_LIMIT])

            # DuplicateKeyError on heads upsert (idx 0) retries bulk_write cleanly once
            heads.inject_duplicate_on_next_update = True
            v4 = await ledger.append(
                {"total": 35}, actor="bob", notes="head-race", stream_key="ord-1"
            )
            self.assertEqual(v4.version, 4)

            # DuplicateKeyError on col insert (idx 1) -> ConcurrentWriteError
            col.inject_duplicate_on_next_insert = True
            with self.assertRaises(ConcurrentWriteError):
                await ledger.append({"total": 40}, actor="bob", notes="race", stream_key="ord-1")
            # The failed idx=1 leaves a phantom v5 head in MongoDB 8; reset before error tests
            await heads.update_one(
                {"ledger_id": "orders", "stream_key": "ord-1"},
                {"$set": {"head_version": 4, "head_hash": col.docs[3]["eh"]}},
            )

            # Non-11000 ClientBulkWriteException and repeated idx=0 E11000 propagate unmodified
            for err_doc in (
                {"idx": 1, "code": 13, "errmsg": "Unauthorized"},
                {"idx": 0, "code": 11000, "errmsg": "persistent heads duplicate"},
            ):
                if err_doc["idx"] == 0:
                    heads.inject_duplicate_on_next_update = True
                db.client.inject_bulk_error_next = ClientBulkWriteException(
                    {"error": None, "writeErrors": [err_doc], "writeConcernErrors": []},
                    False,
                )
                with self.assertRaises(ClientBulkWriteException):
                    await ledger.append({"total": 45}, actor="bob", notes="err", stream_key="ord-1")

            # Stale version passed directly -> ConcurrentWriteError via unique (sk, v) index
            assert isinstance(raw_latest, StoredLedgerEntry)
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", raw_latest)

            # Corrupt v1 caught in full get_history(); corrupt head v4 caught in warm get_latest()
            col.docs[0]["p"] = "corrupted-non-dict"
            with self.assertRaises(LedgerTamperedError) as ctx:
                await ledger.get_history("ord-1")
            self.assertIn("v1:schema_violation", ctx.exception.reasons)

            col.docs[3]["p"] = "corrupted-non-dict"
            with self.assertRaises(LedgerTamperedError) as ctx2:
                await ledger.get_latest("ord-1")
            self.assertIn("v4:schema_violation", ctx2.exception.reasons)

            col.docs[3]["eh"] = ""
            with self.assertRaises(LedgerTamperedError):
                await ledger.append({"total": 50}, actor="bob", notes="bad", stream_key="ord-1")

    async def test_multi_replica_handoff_uses_two_rtts(self) -> None:
        from dapr_ledger.stream_verifier import _APPEND_TAIL_LIMIT

        with tempfile.TemporaryDirectory() as tmp:
            db = _FakeAsyncDatabase()
            storage = MongoLedgerStorage(db)
            signer = LocalSigner(Path(tmp) / "k.pem")
            rt = LedgerRuntime.create(
                app_id="orders-svc",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                background_worker=False,
            )
            writer_a = rt.get_ledger("orders", stream_key="stream_key")
            await writer_a.append({"total": 10}, actor="a", notes="v1", stream_key="ord-h")

            # Cold peer append uses 2 RTTs: 1 find_one (read_latest_for_append) + 1 bulk_write
            col = db["orders"]
            writer_b = LedgerRuntime.create(
                app_id="orders-svc",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                background_worker=False,
            ).get_ledger("orders", stream_key="stream_key")
            col.find_one_calls = 0
            col.find_filters.clear()
            db.client.bulk_write_calls = 0
            v2 = await writer_b.append({"total": 20}, actor="b", notes="v2", stream_key="ord-h")
            self.assertEqual(v2.version, 2)
            self.assertEqual(
                (col.find_one_calls, len(col.find_filters), db.client.bulk_write_calls),
                (1, 0, 1),
            )
            v3 = await writer_b.append({"total": 30}, actor="b", notes="v3", stream_key="ord-h")
            self.assertEqual(v3.version, 3)

            # Warm handoff on writer_a uses 2 RTTs: 1 bounded tail find + 1 bulk_write
            col.find_one_calls = 0
            col.find_filters.clear()
            col.limits_seen.clear()
            db.client.bulk_write_calls = 0
            v4 = await writer_a.append({"total": 40}, actor="a", notes="v4", stream_key="ord-h")
            self.assertEqual(v4.version, 4)
            self.assertEqual(
                (col.find_one_calls, len(col.find_filters), db.client.bulk_write_calls),
                (0, 1, 1),
            )
            self.assertEqual(col.find_filters, [{"sk": "ord-h"}])
            self.assertEqual(col.limits_seen, [_APPEND_TAIL_LIMIT])

    async def test_duplicate_alias_blocks_later_versions_during_flush(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = _FakeAsyncDatabase()
            publisher = InMemoryEventPublisher()
            runtime = LedgerRuntime.create(
                app_id="orders-svc",
                storage=MongoLedgerStorage(db),
                signer=LocalSigner(Path(tmp) / "k.pem"),
                publisher=publisher,
                background_worker=False,
            )
            ledger = runtime.get_ledger("orders", stream_key="stream_key")
            for stream_key in ("ord-1", "ord-1", "ord-2"):
                await ledger.append(
                    {"total": 10}, actor="alice", notes="order", stream_key=stream_key
                )

            db["orders"].docs[0]["stream_key"] = "ord-2"

            self.assertFalse(await ledger.flush(batch_size=1))
            self.assertEqual(
                [(event.entry.stream_key, event.entry.version) for event in publisher.events],
                [("ord-2", 1)],
            )

    async def test_phantom_head_healing_round_robin_and_leases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            now = [1000.0]
            db = _FakeAsyncDatabase()
            storage = MongoLedgerStorage(db, orphan_grace_seconds=60.0, clock=lambda: now[0])
            signer = LocalSigner(Path(tmp) / "k.pem")

            rt = LedgerRuntime.create(
                app_id="orders-svc",
                storage=storage,
                signer=signer,
                publisher=_FailingPublisher(),
                background_worker=False,
            )
            ledger = rt.get_ledger("orders", stream_key="stream_key")
            await ledger.append({"total": 10}, actor="alice", notes="v1", stream_key="ord-1")
            await ledger.append({"total": 20}, actor="alice", notes="v2", stream_key="ord-1")
            await ledger.append({"total": 30}, actor="bob", notes="b1", stream_key="ord-2")

            # Round-robin limit picks v1 from each stream
            rr = await storage.list_unpublished("orders", limit=2)
            self.assertEqual(
                [(e.stream_key, e.version) for e in rr],  # type: ignore[union-attr]
                [("ord-1", 1), ("ord-2", 1)],
            )
            # Filters
            self.assertEqual(
                await storage.list_unpublished(
                    "orders", stream_keys=["ord-1"], exclude_streams={"ord-1"}
                ),
                [],
            )
            excl = await storage.list_unpublished("orders", exclude_streams={"ord-1"})
            self.assertEqual([e.stream_key for e in excl], ["ord-2"])  # type: ignore[union-attr]

            # Seed a phantom head at v5 (simulates crash between heads $max and col insert)
            heads = db["dapr_ledger_stream_heads"]
            await heads.update_one(
                {"ledger_id": "orders", "stream_key": "ord-1"},
                {"$set": {"head_version": 5, "updated_at": 1000.0}},
            )
            # Within grace window -> head stays 5
            unpub = await storage.list_unpublished("orders", stream_keys=["ord-1"])
            self.assertEqual([e.version for e in unpub], [1, 2])
            hdoc = await heads.find_one({"ledger_id": "orders", "stream_key": "ord-1"})
            assert hdoc is not None
            self.assertEqual(hdoc["head_version"], 5)

            # Advance past grace window -> phantom head heals back to 2
            now[0] = 1070.0
            unpub_healed = await storage.list_unpublished("orders", stream_keys=["ord-1"])
            self.assertEqual([e.version for e in unpub_healed], [1, 2])
            hdoc2 = await heads.find_one({"ledger_id": "orders", "stream_key": "ord-1"})
            assert hdoc2 is not None
            self.assertEqual(hdoc2["head_version"], 2)

            # Cursor batching + out-of-order extra + idempotency
            await storage.mark_published("orders", "ord-1", [])
            await storage.mark_published("orders", "ord-1", [2])
            await storage.mark_published("orders", "ord-1", [1])
            await storage.mark_published("orders", "ord-1", [1, 2])
            await storage.mark_published("orders", "ord-2", 1)
            self.assertEqual(await storage.list_unpublished("orders"), [])

            # Cursor extra covering head_ver returns empty pairs cleanly
            await heads.insert_one(
                {
                    "ledger_id": "orders",
                    "stream_key": "ord-extra",
                    "head_version": 1,
                    "updated_at": 1000.0,
                }
            )
            await db["dapr_ledger_pub_cursors"].insert_one(
                {
                    "ledger_id": "orders",
                    "stream_key": "ord-extra",
                    "published_through": 0,
                    "extra": [1],
                    "lease_owner": None,
                    "lease_expires_at": None,
                }
            )
            self.assertEqual(
                await storage.list_unpublished("orders", stream_keys=["ord-extra"]), []
            )

            # Non-int doc version skipped and gap at v1 with v2 present leaves head_version=2
            await db["orders"].insert_one({"sk": "ord-gap", "v": 2})
            await heads.insert_one(
                {
                    "ledger_id": "orders",
                    "stream_key": "ord-gap",
                    "head_version": 2,
                    "updated_at": 900.0,
                }
            )
            orig_find = db["orders"].find

            def _find_with_bad(filt: dict[str, Any], sort: Any = None) -> _FakeAsyncCursor:
                if filt.get("sk") == "ord-gap":
                    return _FakeAsyncCursor(
                        [
                            {"sk": "ord-gap", "v": 2},
                            {"sk": "ord-gap", "v": "bad"},
                        ]
                    )
                return orig_find(filt, sort=sort)

            with patch.object(db["orders"], "find", _find_with_bad):
                res_gap = await storage.list_unpublished("orders", stream_keys=["ord-gap"])
                self.assertEqual(len(res_gap), 1)
                self.assertEqual(res_gap[0]["version"], 2)  # type: ignore[index]
            hgap = await heads.find_one({"ledger_id": "orders", "stream_key": "ord-gap"})
            assert hgap is not None
            self.assertEqual(hgap["head_version"], 2)

            # Leases: validation, insert, renewal, conflict, expiry takeover, dup race
            with self.assertRaises(ValueError):
                await storage.try_acquire_stream_lease("orders", "ord-1", "w1", ttl_seconds=0)
            with self.assertRaises(ValueError):
                await storage.try_acquire_stream_lease("orders", "ord-1", " ", ttl_seconds=10)
            self.assertTrue(
                await storage.try_acquire_stream_lease("orders", "ord-3", "w1", ttl_seconds=15.0)
            )
            self.assertTrue(
                await storage.try_acquire_stream_lease("orders", "ord-3", "w1", ttl_seconds=15.0)
            )
            self.assertFalse(
                await storage.try_acquire_stream_lease("orders", "ord-3", "w2", ttl_seconds=15.0)
            )
            now[0] = 1200.0
            self.assertTrue(
                await storage.try_acquire_stream_lease("orders", "ord-3", "w2", ttl_seconds=15.0)
            )
            cursors = db["dapr_ledger_pub_cursors"]
            cursors.inject_duplicate_on_next_insert = True
            self.assertFalse(
                await storage.try_acquire_stream_lease("orders", "ord-4", "w1", ttl_seconds=15.0)
            )

    async def test_drain_pages_heads_and_shares_the_entry_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = _FakeAsyncDatabase()
            storage = MongoLedgerStorage(db)
            publisher = InMemoryEventPublisher()
            runtime = LedgerRuntime.create(
                app_id="orders-svc",
                storage=storage,
                signer=LocalSigner(Path(tmp) / "k.pem"),
                publisher=publisher,
                background_worker=False,
            )
            ledger = runtime.get_ledger("orders", stream_key="sk")
            stream_count = 260
            for i in range(stream_count):
                await ledger.append({"sk": f"s{i:03}"}, actor="alice", notes="event")
            for _ in range(3):
                await ledger.append({"sk": "s000"}, actor="alice", notes="later")

            entries = db["orders"]
            heads = db[storage.heads_collection]
            entries.find_filters.clear()
            entries.limits_seen.clear()
            page = await storage.list_unpublished("orders", limit=7)
            self.assertEqual([e.stream_key for e in page], [f"s{i:03}" for i in range(7)])
            self.assertEqual(len(entries.find_filters), 7)
            self.assertEqual(sum(entries.limits_seen), 7)
            self.assertEqual(len(heads.find_filters), 1)

            entries.find_filters.clear()
            heads.find_filters.clear()
            self.assertTrue(await ledger.flush(batch_size=7))
            delivered = [(e.entry.stream_key, e.entry.version) for e in publisher.events]
            self.assertEqual(
                delivered,
                [(f"s{i:03}", 1) for i in range(stream_count)] + [("s000", v) for v in range(2, 5)],
            )
            self.assertEqual(len(entries.find_filters), stream_count + 1)
            self.assertEqual(len(heads.find_filters), 3)
            self.assertIn("$gt", heads.find_filters[1]["stream_key"])
            self.assertEqual(await storage.list_unpublished("orders", limit=1), [])

    async def test_paged_drain_continues_past_unleased_stream(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = _FakeAsyncDatabase()
            storage = MongoLedgerStorage(db)
            publisher = InMemoryEventPublisher()
            runtime = LedgerRuntime.create(
                app_id="orders-svc",
                storage=storage,
                signer=LocalSigner(Path(tmp) / "k.pem"),
                publisher=publisher,
                background_worker=False,
            )
            ledger = runtime.get_ledger("orders", stream_key="sk")
            for sk in ("a", "a", "b", "c"):
                await ledger.append({"sk": sk}, actor="alice", notes="event")
            self.assertTrue(await storage.try_acquire_stream_lease("orders", "a", "other-worker"))
            self.assertTrue(
                await ledger.flush(use_lease=True, batch_size=1, stream_keys=["a", "c"])
            )
            self.assertEqual([e.entry.stream_key for e in publisher.events], ["c"])
            # A database wrapper can expose collections without PyMongo's with_options().
            with patch.object(_FakeAsyncCollection, "with_options", None):
                pending = await storage.list_unpublished("orders")
            self.assertEqual(
                [(e.stream_key, e.version) for e in pending], [("a", 1), ("a", 2), ("b", 1)]
            )

    async def test_append_only_rbac_and_role_script_generation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backing = _FakeAsyncDatabase()
            admin_storage = MongoLedgerStorage(backing)
            await admin_storage.ensure_indexes("orders")

            restricted_db = _RestrictedDatabase(
                backing,
                heads_collection="dapr_ledger_stream_heads",
                cursors_collection="dapr_ledger_pub_cursors",
            )
            runtime_storage = MongoLedgerStorage(restricted_db, auto_create_indexes=False)
            signer = LocalSigner(Path(tmp) / "k.pem")

            fail_rt = LedgerRuntime.create(
                app_id="orders-svc",
                storage=runtime_storage,
                signer=signer,
                publisher=_FailingPublisher(),
                background_worker=False,
            )
            fail_ledger = fail_rt.get_ledger("orders", stream_key="stream_key")
            await fail_ledger.append({"step": 1}, actor="alice", notes="one", stream_key="s1")
            self.assertEqual(len(await runtime_storage.list_unpublished("orders")), 1)

            ok_rt = LedgerRuntime.create(
                app_id="orders-svc",
                storage=runtime_storage,
                signer=signer,
                publisher=NullPublisher(),
                background_worker=False,
            )
            ok_ledger = ok_rt.get_ledger("orders", stream_key="stream_key")
            self.assertEqual(await ok_ledger.flush(), 1)
            await ok_ledger.append({"step": 2}, actor="alice", notes="two", stream_key="s1")
            self.assertEqual(await ok_ledger.flush(), 1)
            self.assertEqual(await runtime_storage.list_unpublished("orders"), [])
            snap = await ok_ledger.create_snapshot("s1")
            self.assertIsNotNone(snap)

            latest = await ok_ledger.get_latest("s1")
            assert latest is not None
            self.assertEqual(latest.version, 2)

            js = MongoLedgerStorage.grant_append_only_role_js(
                "ledger_app", database="app_db", ledger_ids=["orders", "audit"]
            )
            self.assertIn('db.getSiblingDB("app_db").createRole(', js)
            payload_str = js.split(".createRole(", 1)[1].rsplit(");", 1)[0]
            role_obj = json.loads(payload_str)
            self.assertEqual(role_obj["role"], "ledger_app")
            by_col = {p["resource"]["collection"]: p["actions"] for p in role_obj["privileges"]}
            self.assertEqual(by_col["orders"], ["find", "insert"])
            self.assertEqual(by_col["orders__snapshots"], ["find", "insert"])
            self.assertEqual(by_col["audit"], ["find", "insert"])
            self.assertEqual(by_col["audit__snapshots"], ["find", "insert"])
            self.assertEqual(by_col["dapr_ledger_stream_heads"], ["find", "insert", "update"])
            self.assertEqual(by_col["dapr_ledger_pub_cursors"], ["find", "insert", "update"])

            with self.assertRaises(ValueError):
                MongoLedgerStorage.grant_append_only_role_js(
                    "ledger_app", database="app_db", ledger_ids=[]
                )
            with self.assertRaises(ValueError):
                MongoLedgerStorage.grant_append_only_role_js(
                    "ledger_app",
                    database="app_db",
                    ledger_ids=["orders"],
                    heads_collection="same",
                    cursors_collection="same",
                )
            with self.assertRaises(ValueError):
                MongoLedgerStorage(backing, heads_collection="same", cursors_collection="same")
            with self.assertRaises(ValueError):
                MongoLedgerStorage(backing, heads_collection="system.heads")

    async def test_mongo_validation_snapshot_and_cas_retry_edges(self) -> None:
        with patch.dict(sys.modules, {"pymongo": None, "pymongo.errors": None}):
            with self.assertRaisesRegex(ImportError, r"dapr-ledger\[mongo\]"):
                from dapr_ledger.mongo import _require_duplicate_key_error

                _require_duplicate_key_error()

        db = _FakeAsyncDatabase()
        with self.assertRaisesRegex(ValueError, "orphan_grace_seconds"):
            MongoLedgerStorage(db, orphan_grace_seconds=-1.0)
        with self.assertRaisesRegex(ValueError, "role_name"):
            MongoLedgerStorage.grant_append_only_role_js(
                "bad\nrole", database="app_db", ledger_ids=["orders"]
            )

        storage = MongoLedgerStorage(db, auto_create_indexes=False)
        with self.assertRaisesRegex(ValueError, "limit must be >= 1"):
            await storage.list_unpublished("orders", limit=0)
        with self.assertRaisesRegex(ValueError, "limit must be >= 1"):
            await storage.get_history("orders", "s1", limit=0)

        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            rt = LedgerRuntime.create(
                app_id="app",
                storage=storage,
                signer=signer,
                publisher=_FailingPublisher(),
                background_worker=False,
            )
            led = rt.get_ledger("orders", stream_key="stream_key")
            await led.append({"step": 1}, actor="alice", notes="v1", stream_key="s1")
            await led.append({"step": 2}, actor="alice", notes="v2", stream_key="s1")
            self.assertEqual(
                [e.version for e in await storage.get_history("orders", "s1", max_version=1)],
                [1],
            )

            # CAS race on mark_published insert retries cleanly
            cursors = db["dapr_ledger_pub_cursors"]
            cursors.inject_duplicate_on_next_insert = True
            await storage.mark_published("orders", "s1", [1])
            # Exhausted CAS retries on update_one -> ConcurrentWriteError
            with (
                patch.object(cursors, "update_one", return_value=_UpdateResult(0)),
                self.assertRaises(ConcurrentWriteError),
            ):
                await storage.mark_published("orders", "s1", [2])

            snap = await led.create_snapshot("s1")
            assert snap is not None
            with self.assertRaisesRegex(ValueError, "Snapshot ledger_id"):
                await storage.put_snapshot("other-ledger", snap)

            auto_idx_storage = MongoLedgerStorage(db, auto_create_indexes=True)
            await auto_idx_storage.put_snapshot("orders", snap)
            snap_col = db["orders__snapshots"]
            snap_col.inject_duplicate_on_next_insert = True
            await auto_idx_storage.put_snapshot("orders", snap)

            snap_col.docs.append(
                {
                    "snapshot": {**snap.snapshot.model_dump(mode="json"), "version": 99},
                    "bad": True,
                }
            )
            with self.assertRaisesRegex(LedgerTamperedError, "corrupted_snapshot"):
                await auto_idx_storage.get_latest_snapshot("orders", "s1")
            snap_col.docs.pop()
            snap_col.docs[-1]["snapshot"]["ledger_id"] = "wrong"
            with self.assertRaisesRegex(LedgerTamperedError, "corrupted_snapshot"):
                await auto_idx_storage.get_latest_snapshot("orders", "s1")

    async def test_verify_live_backends_mongo_tamper_detection(self) -> None:
        script_path = Path(__file__).resolve().parents[1] / "scripts" / "verify_live_backends.py"
        spec = importlib.util.spec_from_file_location("verify_live_backends", script_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        class _FakeMongoClient:
            def __init__(self, _url: str) -> None:
                self._dbs: dict[str, _FakeAsyncDatabase] = {}

            def __getitem__(self, name: str) -> _FakeAsyncDatabase:
                return self._dbs.setdefault(name, _FakeAsyncDatabase())

            async def drop_database(self, name: str) -> None:
                self._dbs.pop(name, None)

            async def close(self) -> None:
                return None

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            pub_path = p / "it.pub.pem"
            signer = LocalSigner(p / "it.pem", public_key_export_path=pub_path)
            with (
                patch.object(mod, "AsyncMongoClient", _FakeMongoClient),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                await mod._verify_mongo_ledger(
                    mongo_url="mongodb://fake",
                    signer=signer,
                    pub_path=pub_path,
                )


class TestCompactEntryStorageCodec(unittest.IsolatedAsyncioTestCase):
    async def test_compact_entry_codec_defaults_roundtrip_and_collision(self) -> None:
        from dapr_ledger import LocalPemKeyResolver
        from dapr_ledger.storage import deserialize_stored_entry, serialize_stored_entry
        from dapr_ledger.verification import verify_chain

        # Genesis entry with default schema_version=0, allow_chain_reset=False, prev_hash=None
        v1 = StoredLedgerEntry(
            app_id="orders-svc",
            ledger_id="orders",
            ledger_module_version="0.3.0",
            stream_key="ord-1",
            version=1,
            schema_version=0,
            allow_chain_reset=False,
            actor="alice@example.com",
            notes="created",
            timestamp="2026-12-21T00:00:00Z",
            prev_hash=None,
            payload={"total": 10},
            entry_hash="a" * 64,
            key_id="local-es256-test",
            algorithm="ES256",
            signature="sig-v1",
        )
        verbose_v1 = v1.model_dump(mode="json")
        compact_v1 = serialize_stored_entry(v1)
        self.assertNotIn("sv", compact_v1)
        self.assertNotIn("acr", compact_v1)
        self.assertNotIn("ph", compact_v1)
        saved_v1 = len(json.dumps(verbose_v1, separators=(",", ":"))) - len(
            json.dumps(compact_v1, separators=(",", ":"))
        )
        self.assertGreater(saved_v1, 120)
        self.assertEqual(deserialize_stored_entry(compact_v1), v1)
        self.assertEqual(deserialize_stored_entry(verbose_v1), v1)

        # Non-default fields are preserved explicitly
        v2 = v1.model_copy(
            update={
                "version": 2,
                "schema_version": 5,
                "allow_chain_reset": True,
                "prev_hash": "a" * 64,
            }
        )
        compact_v2 = serialize_stored_entry(v2)
        self.assertEqual(compact_v2["sv"], 5)
        self.assertIs(compact_v2["acr"], True)
        self.assertEqual(compact_v2["ph"], "a" * 64)
        self.assertEqual(deserialize_stored_entry({**compact_v2, "_id": "oid-1"}), v2)

        # Colliding compact + verbose alias preserves identity and is rejected by verify_chain
        collided = {**compact_v2, "schema_version": 99}
        decoded_bad = deserialize_stored_entry(collided)
        self.assertIsInstance(decoded_bad, dict)
        self.assertTrue(decoded_bad["corrupted_duplicate_alias"])  # type: ignore[index]
        self.assertEqual(decoded_bad["stream_key"], "ord-1")  # type: ignore[index]
        self.assertEqual(decoded_bad["version"], 2)  # type: ignore[index]
        # Identity keys appearing after the colliding alias are also preserved
        collided_late = {"sv": 1, "schema_version": 2, "sk": "late-sk", "v": 7}
        decoded_late = deserialize_stored_entry(collided_late)
        self.assertEqual(
            decoded_late,
            {"stream_key": "late-sk", "version": 7, "corrupted_duplicate_alias": True},
        )
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            checked = await verify_chain([decoded_bad], key_resolver=resolver)
            self.assertEqual(checked[0].status, "tampered")

    async def test_append_continuity_chain_reset_and_head_healing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = _FakeAsyncDatabase()
            storage = MongoLedgerStorage(db)
            signer = LocalSigner(Path(tmp) / "k.pem")
            ledger = Ledger(
                app_id="orders-svc",
                ledger_id="orders",
                stream_key="stream_key",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                on_tamper="continue",
            )
            e1 = await ledger.append({"seq": 1}, actor="a", notes="v1", stream_key="s1")
            rec_base = await storage.get_latest("orders", "s1")
            assert isinstance(rec_base, StoredLedgerEntry)

            # Non-genesis v2 on empty stream and genesis v1 with non-None prev_hash rejected
            v2_empty = rec_base.model_copy(
                update={"stream_key": "empty", "version": 2, "prev_hash": e1.entry_hash}
            )
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", v2_empty)
            bad_gen = rec_base.model_copy(
                update={"stream_key": "empty", "version": 1, "prev_hash": "x" * 64}
            )
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", bad_gen)

            # Permitted forward chain reset at v3 after v1
            reset_v3 = rec_base.model_copy(
                update={
                    "version": 3,
                    "prev_hash": None,
                    "allow_chain_reset": True,
                    "entry_hash": "3" * 64,
                }
            )
            await storage.append_entry("orders", reset_v3)

            # Delayed v2 prepared against v1 is rejected (direct and commit_append_entry)
            delayed_v2 = rec_base.model_copy(
                update={"version": 2, "prev_hash": e1.entry_hash, "entry_hash": "2" * 64}
            )
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", delayed_v2)
            with self.assertRaises(ConcurrentWriteError):
                await storage.commit_append_entry("orders", delayed_v2, token=True)
            self.assertEqual(
                [d["v"] for d in db["orders"].docs if d["sk"] == "s1"],
                [1, 3],
            )

            # Stale chain reset at v2 when head is v3 is rejected
            stale_reset = reset_v3.model_copy(update={"version": 2, "entry_hash": "9" * 64})
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", stale_reset)

            # Legacy head missing head_hash heals cleanly on idx=0 conflict without deadlock
            heads = db["dapr_ledger_stream_heads"]
            await heads.update_one(
                {"ledger_id": "orders", "stream_key": "s1"},
                {"$set": {"head_version": 3, "head_hash": None}},
            )
            v4 = rec_base.model_copy(
                update={"version": 4, "prev_hash": reset_v3.entry_hash, "entry_hash": "4" * 64}
            )
            await storage.commit_append_entry("orders", v4, token=True)
            hdoc = await heads.find_one({"ledger_id": "orders", "stream_key": "s1"})
            assert hdoc is not None
            self.assertEqual((hdoc["head_version"], hdoc["head_hash"]), (4, "4" * 64))

            # Phantom head at v9 on empty stream heals back to v0 on genesis retry
            await heads.update_one(
                {"ledger_id": "orders", "stream_key": "ghost"},
                {"$set": {"head_version": 9, "head_hash": "g" * 64, "updated_at": 1.0}},
                upsert=True,
            )
            ghost_v1 = rec_base.model_copy(
                update={"stream_key": "ghost", "version": 1, "prev_hash": None}
            )
            await storage.append_entry("orders", ghost_v1)
            ghost_h = await heads.find_one({"ledger_id": "orders", "stream_key": "ghost"})
            assert ghost_h is not None
            self.assertEqual(
                (ghost_h["head_version"], ghost_h["head_hash"]), (1, ghost_v1.entry_hash)
            )

    async def test_list_stream_heads_bulk_pagination_and_orphan_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = _FakeAsyncDatabase()
            storage = MongoLedgerStorage(db)
            signer = LocalSigner(Path(tmp) / "k.pem")
            ledger = Ledger(
                app_id="orders-svc",
                ledger_id="orders",
                stream_key="sk",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
            )
            stream_count = 135
            for i in range(stream_count):
                await ledger.append({"sk": f"s{i:03}"}, actor="alice", notes="v1")
            await ledger.append({"sk": "s000"}, actor="alice", notes="v2")

            col = db["orders"]
            heads_col = db[storage.heads_collection]
            col.find_one_calls = 0
            col.find_filters.clear()
            col.aggregate_pipelines.clear()
            heads_col.find_filters.clear()

            heads = await storage.list_stream_heads("orders")
            self.assertEqual(col.find_one_calls, 0)
            self.assertEqual(len(heads_col.find_filters), 0)
            self.assertEqual(len(col.aggregate_pipelines), 1)
            self.assertEqual(list(heads), [f"s{i:03}" for i in range(stream_count)])
            self.assertEqual(heads["s000"].version, 2)  # type: ignore[union-attr]
            self.assertEqual(heads["s134"].version, 1)  # type: ignore[union-attr]

            # Corrupt/stale/missing/ahead/orphan heads never hide or downgrade stored entries
            await heads_col.update_one(
                {"ledger_id": "orders", "stream_key": "s000"},
                {"$set": {"head_version": 5, "head_hash": "f" * 64}},
            )
            await heads_col.update_one(
                {"ledger_id": "orders", "stream_key": "s000"},
                {"$set": {"head_version": 1}},
            )
            await heads_col.delete_one({"ledger_id": "orders", "stream_key": "s001"})
            await heads_col.update_one(
                {"ledger_id": "orders", "stream_key": "s002"},
                {"$set": {"head_version": "bad"}},
            )
            await heads_col.insert_one(
                {
                    "ledger_id": "orders",
                    "stream_key": "s999",
                    "head_version": 1,
                    "head_hash": "g" * 64,
                }
            )
            col.find_one_calls = 0
            col.aggregate_pipelines.clear()
            heads_fb = await storage.list_stream_heads("orders")
            self.assertEqual(col.find_one_calls, 0)
            self.assertEqual(len(col.aggregate_pipelines), 1)
            self.assertEqual(len(heads_fb), stream_count)
            self.assertEqual(heads_fb["s000"].version, 2)  # type: ignore[union-attr]
            self.assertEqual(heads_fb["s001"].version, 1)  # type: ignore[union-attr]
            self.assertEqual(heads_fb["s002"].version, 1)  # type: ignore[union-attr]
            self.assertNotIn("s999", heads_fb)

            # Awaitable aggregate cursor (PyMongo async) and non-dict/non-str rows are handled
            class _AwaitableAggCursor:
                async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
                    return [{"_id": 123, "doc": {}}, {"_id": "bad", "doc": None}]

            async def _async_agg(_pipeline: list[dict[str, Any]]) -> _AwaitableAggCursor:
                return _AwaitableAggCursor()

            with patch.object(col, "aggregate", side_effect=_async_agg):
                self.assertEqual(await storage.list_stream_heads("orders"), {})


class TestMongoAzureOidc(unittest.IsolatedAsyncioTestCase):
    async def test_auth_config_callback_and_open_async_mongo_client(self) -> None:
        from types import ModuleType, SimpleNamespace

        from dapr_ledger.mongo import (
            MongoAuthConfig,
            _close_credential,
            _normalize_oidc_scope,
            build_azure_mongo_oidc_callback,
            open_async_mongo_client,
        )

        # Validation.
        with self.assertRaises(ValueError):
            MongoAuthConfig(mode="bad")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            MongoAuthConfig(mode="azure-oidc")
        with self.assertRaises(ValueError):
            MongoAuthConfig(mode="azure-imds", token_resource="   ")
        with self.assertRaises(ValueError):
            MongoAuthConfig(max_pool_size=0)
        with self.assertRaises(ValueError):
            _normalize_oidc_scope("   ")
        self.assertEqual(
            _normalize_oidc_scope("https://ossrdbms-aad.database.windows.net/"),
            "https://ossrdbms-aad.database.windows.net/.default",
        )
        self.assertEqual(_normalize_oidc_scope("https://x/.default"), "https://x/.default")

        with self.assertRaises(ValueError):
            open_async_mongo_client("   ")

        # URI mode with max_pool_size.
        captured: list[tuple[str, dict[str, Any]]] = []

        class _FakeClient:
            def __init__(self, uri: str, **kw: Any) -> None:
                captured.append((uri, kw))
                self.closed = False

            async def close(self) -> None:
                self.closed = True

        cli, closer = open_async_mongo_client(
            "mongodb://host/db",
            auth=MongoAuthConfig(mode="uri", max_pool_size=25),
            client_factory=_FakeClient,
        )
        self.assertEqual(captured[-1], ("mongodb://host/db", {"maxPoolSize": 25}))
        await closer()
        self.assertTrue(cli.closed)

        # azure-oidc with injected credential (not closed by closer).
        seen_scopes: list[str] = []

        class _Cred:
            def __init__(self) -> None:
                self.closed = False

            def get_token(self, scope: str) -> Any:
                seen_scopes.append(scope)
                return SimpleNamespace(token="jwt-token")

            def close(self) -> None:
                self.closed = True

        injected = _Cred()
        cb, owned = build_azure_mongo_oidc_callback(
            token_resource="https://cosmos.azure.com", credential=injected
        )
        self.assertIsNone(owned)
        res = cb.fetch(None)
        self.assertEqual(res.access_token, "jwt-token")
        self.assertEqual(seen_scopes, ["https://cosmos.azure.com/.default"])

        _, oidc_closer = open_async_mongo_client(
            "mongodb+srv://cluster",
            auth=MongoAuthConfig(mode="azure-oidc", token_resource="https://cosmos.azure.com"),
            client_factory=_FakeClient,
            credential=injected,
        )
        self.assertEqual(captured[-1][1]["authMechanism"], "MONGODB-OIDC")
        self.assertIn("OIDC_CALLBACK", captured[-1][1]["authMechanismProperties"])
        await oidc_closer()
        self.assertFalse(injected.closed)

        # azure-oidc with owned DefaultAzureCredential (sync close + init error cleanup).
        created_creds: list[Any] = []

        class _FakeDefaultCred:
            def __init__(self, **kw: Any) -> None:
                self.kw = kw
                self.closed = False
                created_creds.append(self)

            def get_token(self, scope: str) -> Any:
                return SimpleNamespace(token=f"tok:{scope}")

            def close(self) -> None:
                self.closed = True

        fake_az_id = ModuleType("azure.identity")
        fake_az_id.DefaultAzureCredential = _FakeDefaultCred  # type: ignore[attr-defined]
        with patch.dict(sys.modules, {"azure.identity": fake_az_id}):
            _, owned_closer = open_async_mongo_client(
                "mongodb+srv://cluster",
                auth=MongoAuthConfig(
                    mode="azure-oidc",
                    token_resource="https://cosmos.azure.com",
                    managed_identity_client_id="mi-123",
                ),
                client_factory=_FakeClient,
            )
            self.assertEqual(created_creds[-1].kw, {"managed_identity_client_id": "mi-123"})
            await owned_closer()
            self.assertTrue(created_creds[-1].closed)

            def _boom_factory(_uri: str, **_kw: Any) -> Any:
                raise RuntimeError("init fail")

            with self.assertRaisesRegex(RuntimeError, "init fail"):
                open_async_mongo_client(
                    "mongodb+srv://cluster",
                    auth=MongoAuthConfig(
                        mode="azure-oidc", token_resource="https://cosmos.azure.com"
                    ),
                    client_factory=_boom_factory,
                )
            self.assertTrue(created_creds[-1].closed)

            # Error during credential close inside init cleanup is ignored cleanly.
            class _BadCloseCred(_FakeDefaultCred):
                def close(self) -> None:
                    raise OSError("close err")

            fake_az_id.DefaultAzureCredential = _BadCloseCred  # type: ignore[attr-defined]
            with self.assertRaisesRegex(RuntimeError, "init fail"):
                open_async_mongo_client(
                    "mongodb+srv://cluster",
                    auth=MongoAuthConfig(
                        mode="azure-oidc", token_resource="https://cosmos.azure.com"
                    ),
                    client_factory=_boom_factory,
                )

            # Close errors from client and credential propagate first error.
            class _ErrClient:
                async def close(self) -> None:
                    raise RuntimeError("client close boom")

            class _ErrCred(_FakeDefaultCred):
                def close(self) -> None:
                    raise RuntimeError("cred close boom")

            fake_az_id.DefaultAzureCredential = _ErrCred  # type: ignore[attr-defined]
            _, err_closer = open_async_mongo_client(
                "mongodb+srv://cluster",
                auth=MongoAuthConfig(mode="azure-oidc", token_resource="https://cosmos.azure.com"),
                client_factory=lambda *_a, **_k: _ErrClient(),
            )
            with self.assertRaisesRegex(RuntimeError, "client close boom"):
                await err_closer()

            _, ok_err_cred_closer = open_async_mongo_client(
                "mongodb+srv://cluster",
                auth=MongoAuthConfig(mode="azure-oidc", token_resource="https://cosmos.azure.com"),
                client_factory=_FakeClient,
            )
            with self.assertRaisesRegex(RuntimeError, "cred close boom"):
                await ok_err_cred_closer()

        # _close_credential handles no close, async close, and sync returning awaitable.
        await _close_credential(object())
        async_closed = False

        class _AsyncCred:
            async def close(self) -> None:
                nonlocal async_closed
                async_closed = True

        await _close_credential(_AsyncCred())
        self.assertTrue(async_closed)

        fut_closed = False

        class _SyncRetAwaitable:
            def close(self) -> Any:
                async def _fin() -> None:
                    nonlocal fut_closed
                    fut_closed = True

                return _fin()

        await _close_credential(_SyncRetAwaitable())
        self.assertTrue(fut_closed)

        # Init failure when owned credential has no close() still propagates original error.
        class _NoCloseCred:
            def get_token(self, scope: str) -> Any:
                return SimpleNamespace(token=f"tok:{scope}")

        fake_az_id.DefaultAzureCredential = _NoCloseCred  # type: ignore[attr-defined]
        with patch.dict(sys.modules, {"azure.identity": fake_az_id}):
            with self.assertRaisesRegex(RuntimeError, "init fail"):
                open_async_mongo_client(
                    "mongodb+srv://cluster",
                    auth=MongoAuthConfig(
                        mode="azure-oidc", token_resource="https://cosmos.azure.com"
                    ),
                    client_factory=lambda *_a, **_k: (_ for _ in ()).throw(
                        RuntimeError("init fail")
                    ),
                )

        # azure-imds mode with env client_id and without any client_id.
        with patch.dict("os.environ", {"AZURE_CLIENT_ID": "env-mi"}, clear=False):
            _, imds_closer = open_async_mongo_client(
                "mongodb+srv://cluster",
                auth=MongoAuthConfig(mode="azure-imds", token_resource="https://cosmos.azure.com"),
                client_factory=_FakeClient,
            )
            self.assertEqual(captured[-1][1]["username"], "env-mi")
            self.assertEqual(
                captured[-1][1]["authMechanismProperties"],
                {"ENVIRONMENT": "azure", "TOKEN_RESOURCE": "https://cosmos.azure.com"},
            )
            await imds_closer()
        with patch.dict("os.environ", {"AZURE_CLIENT_ID": ""}, clear=False):
            _, imds_no_id_closer = open_async_mongo_client(
                "mongodb+srv://cluster",
                auth=MongoAuthConfig(mode="azure-imds", token_resource="https://cosmos.azure.com"),
                client_factory=_FakeClient,
            )
            self.assertNotIn("username", captured[-1][1])
            await imds_no_id_closer()

        # Default factory uses pymongo.AsyncMongoClient.
        fake_pymongo = ModuleType("pymongo")
        fake_pymongo.AsyncMongoClient = _FakeClient  # type: ignore[attr-defined]
        with patch.dict(sys.modules, {"pymongo": fake_pymongo}):
            _, def_closer = open_async_mongo_client("mongodb://default")
            await def_closer()

        # ImportError guards for optional deps.
        real_import = __import__

        def _hide(target: str) -> Any:
            def _imp(name: str, *a: Any, **kw: Any) -> Any:
                if name == target:
                    raise ImportError("missing")
                return real_import(name, *a, **kw)

            return _imp

        with patch("builtins.__import__", side_effect=_hide("pymongo.auth_oidc")):
            with self.assertRaises(ImportError):
                build_azure_mongo_oidc_callback(token_resource="https://x")
        with patch("builtins.__import__", side_effect=_hide("azure.identity")):
            with self.assertRaises(ImportError):
                build_azure_mongo_oidc_callback(token_resource="https://x")
        with patch("builtins.__import__", side_effect=_hide("pymongo")):
            with self.assertRaises(ImportError):
                open_async_mongo_client("mongodb://x")


if __name__ == "__main__":
    unittest.main()
