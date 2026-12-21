from __future__ import annotations

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

try:
    from pymongo import ReadPreference
    from pymongo.errors import DuplicateKeyError
except ImportError:  # pragma: no cover
    DuplicateKeyError = None  # type: ignore[assignment,misc]
    ReadPreference = None  # type: ignore[assignment,misc]

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger import (  # noqa: E402
    ConcurrentWriteError,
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


class _UpdateResult:
    def __init__(self, matched_count: int) -> None:
        self.matched_count = matched_count


class _FakeAsyncCursor:
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self._docs = docs
        self._skip = 0
        self._limit: int | None = None

    def skip(self, n: int) -> _FakeAsyncCursor:
        self._skip = n
        return self

    def limit(self, n: int) -> _FakeAsyncCursor:
        self._limit = n
        return self

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        sliced = self._docs[self._skip :] if self._skip > 0 else self._docs
        effective = self._limit if length is None else length
        if effective is None:
            return [copy.deepcopy(d) for d in sliced]
        return [copy.deepcopy(d) for d in sliced[:effective]]


class _FakeAsyncCollection:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []
        self.indexes: list[tuple[list[tuple[str, int]], bool]] = []
        self.create_index_calls = 0
        self.inject_duplicate_on_next_insert = False
        self.inject_duplicate_on_next_update = False
        self.read_preferences_used: list[Any] = []
        self.find_filters: list[dict[str, Any]] = []

    def with_options(self, *, read_preference: Any = None) -> _FakeAsyncCollection:
        self.read_preferences_used.append(read_preference)
        return self

    async def create_index(self, keys: list[tuple[str, int]], unique: bool = False) -> str:
        self.create_index_calls += 1
        self.indexes.append((list(keys), unique))
        return "idx"

    @staticmethod
    def _matches_field(doc_val: Any, cond: Any) -> bool:
        if isinstance(cond, dict) and ("$gte" in cond or "$lte" in cond):
            if not isinstance(doc_val, (int, float)) or isinstance(doc_val, bool):
                return False
            if "$gte" in cond and doc_val < cond["$gte"]:
                return False
            if "$lte" in cond and doc_val > cond["$lte"]:
                return False
            return True
        return doc_val == cond

    @staticmethod
    def _get_field(doc: dict[str, Any], key: str) -> Any:
        cur: Any = doc
        for part in key.split("."):
            if not isinstance(cur, dict):
                return None
            cur = cur.get(part)
        return cur

    def _matches(self, doc: dict[str, Any], filt: dict[str, Any]) -> bool:
        for k, v in filt.items():
            if k == "$or":
                if not any(self._matches(doc, sub) for sub in v):
                    return False
                continue
            if not self._matches_field(self._get_field(doc, k), v):
                return False
        return True

    async def find_one(
        self,
        filt: dict[str, Any],
        *,
        projection: dict[str, int] | None = None,
        sort: list[tuple[str, int]] | None = None,
    ) -> dict[str, Any] | None:
        matches = [d for d in self.docs if self._matches(d, filt)]
        if not matches:
            return None
        if sort:
            for field, direction in reversed(sort):
                matches.sort(key=lambda d: self._get_field(d, field), reverse=(direction < 0))
        chosen = copy.deepcopy(matches[0])
        if projection:
            chosen = {k: v for k, v in chosen.items() if projection.get(k)}
        return chosen

    def find(
        self,
        filt: dict[str, Any],
        *,
        sort: list[tuple[str, int]] | None = None,
    ) -> _FakeAsyncCursor:
        self.find_filters.append(copy.deepcopy(filt))
        matches = [d for d in self.docs if self._matches(d, filt)]
        if sort:
            for field, direction in reversed(sort):
                matches.sort(key=lambda d: d.get(field), reverse=(direction < 0))
        return _FakeAsyncCursor(matches)

    @staticmethod
    def _unique_key(doc: dict[str, Any]) -> tuple[Any, ...]:
        if "snapshot" in doc and isinstance(doc["snapshot"], dict):
            s = doc["snapshot"]
            return ("snap", s.get("stream_key"), s.get("version"))
        if "ledger_id" in doc and "p" not in doc and "payload" not in doc:
            return ("meta", doc.get("ledger_id"), doc.get("stream_key"))
        return ("entry", doc.get("sk", doc.get("stream_key")), doc.get("v", doc.get("version")))

    async def insert_one(self, doc: dict[str, Any]) -> None:
        if self.inject_duplicate_on_next_insert:
            self.inject_duplicate_on_next_insert = False
            assert DuplicateKeyError is not None
            raise DuplicateKeyError("E11000 duplicate key error")
        doc_key = self._unique_key(doc)
        for existing in self.docs:
            if self._unique_key(existing) == doc_key:
                assert DuplicateKeyError is not None
                raise DuplicateKeyError("E11000 duplicate key error")
        stored = copy.deepcopy(doc)
        stored["_id"] = f"oid-{len(self.docs) + 1}"
        self.docs.append(stored)

    async def update_one(
        self,
        filt: dict[str, Any],
        update: dict[str, Any],
        *,
        upsert: bool = False,
    ) -> _UpdateResult:
        if self.inject_duplicate_on_next_update:
            self.inject_duplicate_on_next_update = False
            assert DuplicateKeyError is not None
            raise DuplicateKeyError("E11000 duplicate key error")
        for doc in self.docs:
            if self._matches(doc, filt):
                for k, v in (update.get("$set") or {}).items():
                    doc[k] = copy.deepcopy(v)
                for k, v in (update.get("$max") or {}).items():
                    if k not in doc or v > doc[k]:
                        doc[k] = copy.deepcopy(v)
                return _UpdateResult(1)
        if not upsert:
            return _UpdateResult(0)
        new_doc = {k: copy.deepcopy(v) for k, v in filt.items() if k != "$or"}
        for k, v in (update.get("$set") or {}).items():
            new_doc[k] = copy.deepcopy(v)
        for k, v in (update.get("$max") or {}).items():
            new_doc[k] = copy.deepcopy(v)
        new_doc["_id"] = f"oid-{len(self.docs) + 1}"
        self.docs.append(new_doc)
        return _UpdateResult(0)

    async def distinct(self, field: str) -> list[Any]:
        return list({d[field] for d in self.docs if field in d})


class _FakeAsyncDatabase:
    def __init__(self) -> None:
        self.collections: dict[str, _FakeAsyncCollection] = {}

    def __getitem__(self, name: str) -> _FakeAsyncCollection:
        return self.collections.setdefault(name, _FakeAsyncCollection())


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


class _RestrictedDatabase:
    def __init__(
        self,
        inner: _FakeAsyncDatabase,
        *,
        heads_collection: str,
        cursors_collection: str,
    ) -> None:
        self._inner = inner
        self._mutable = {heads_collection, cursors_collection}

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

            raw_latest = await storage.get_latest("orders", "ord-1")
            self.assertIsInstance(raw_latest, StoredLedgerEntry)
            self.assertEqual(heads.find_filters, [])
            self.assertEqual(cursors.find_filters, [])

            # DuplicateKeyError on heads upsert retries cleanly once
            heads.inject_duplicate_on_next_update = True
            v3 = await ledger.append(
                {"total": 30}, actor="bob", notes="head-race", stream_key="ord-1"
            )
            self.assertEqual(v3.version, 3)

            # DuplicateKeyError on col.insert_one -> ConcurrentWriteError
            col.inject_duplicate_on_next_insert = True
            with self.assertRaises(ConcurrentWriteError):
                await ledger.append({"total": 40}, actor="bob", notes="race", stream_key="ord-1")

            # Stale version passed directly -> ConcurrentWriteError
            assert isinstance(raw_latest, StoredLedgerEntry)
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", raw_latest)

            # Corrupt v1 caught in full get_history(); corrupt head v3 caught in warm get_latest()
            col.docs[0]["p"] = "corrupted-non-dict"
            with self.assertRaises(LedgerTamperedError) as ctx:
                await ledger.get_history("ord-1")
            self.assertIn("v1:schema_violation", ctx.exception.reasons)

            col.docs[2]["p"] = "corrupted-non-dict"
            with self.assertRaises(LedgerTamperedError) as ctx2:
                await ledger.get_latest("ord-1")
            self.assertIn("v3:schema_violation", ctx2.exception.reasons)

            col.docs[2]["eh"] = ""
            with self.assertRaises(LedgerTamperedError):
                await storage.append_entry("orders", raw_latest)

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

        # Colliding compact + verbose alias fails closed and is rejected by verify_chain
        collided = {**compact_v2, "schema_version": 99}
        decoded_bad = deserialize_stored_entry(collided)
        self.assertIsInstance(decoded_bad, dict)
        self.assertTrue(decoded_bad["corrupted_duplicate_alias"])  # type: ignore[index]
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            checked = await verify_chain([decoded_bad], key_resolver=resolver)
            self.assertEqual(checked[0].status, "tampered")


if __name__ == "__main__":
    unittest.main()
