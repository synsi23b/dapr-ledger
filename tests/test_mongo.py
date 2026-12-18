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
            if not isinstance(doc_val, int) or isinstance(doc_val, bool):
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
        return all(self._matches_field(self._get_field(doc, k), v) for k, v in filt.items())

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
        if "ledger_id" in doc and "payload" not in doc:
            return (
                "outbox",
                doc.get("ledger_id"),
                doc.get("stream_key"),
                doc.get("version"),
                doc.get("entry_hash"),
            )
        return ("entry", doc.get("stream_key"), doc.get("version"))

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

    async def delete_one(self, filt: dict[str, Any]) -> None:
        for idx, doc in enumerate(self.docs):
            if self._matches(doc, filt):
                self.docs.pop(idx)
                return

    async def delete_many(self, filt: dict[str, Any]) -> None:
        self.docs = [doc for doc in self.docs if not self._matches(doc, filt)]

    async def distinct(self, field: str) -> list[Any]:
        return list({d[field] for d in self.docs if field in d})


class _FakeAsyncDatabase:
    def __init__(self) -> None:
        self.collections: dict[str, _FakeAsyncCollection] = {}

    def __getitem__(self, name: str) -> _FakeAsyncCollection:
        return self.collections.setdefault(name, _FakeAsyncCollection())


class _RestrictedCollection:
    """Enforces append-only MongoDB RBAC permissions in unit tests."""

    def __init__(self, inner: _FakeAsyncCollection, *, allow_remove: bool) -> None:
        self._inner = inner
        self._allow_remove = allow_remove

    def with_options(self, *, read_preference: Any = None) -> _RestrictedCollection:
        self._inner.with_options(read_preference=read_preference)
        return self

    async def create_index(self, *_args: Any, **_kwargs: Any) -> str:
        raise PermissionError("create_index denied for append-only runtime role")

    async def update_one(self, *_args: Any, **_kwargs: Any) -> None:
        raise PermissionError("update_one denied for append-only runtime role")

    async def update_many(self, *_args: Any, **_kwargs: Any) -> None:
        raise PermissionError("update_many denied for append-only runtime role")

    async def find_one(self, *args: Any, **kwargs: Any) -> dict[str, Any] | None:
        return await self._inner.find_one(*args, **kwargs)

    def find(self, *args: Any, **kwargs: Any) -> _FakeAsyncCursor:
        return self._inner.find(*args, **kwargs)

    async def insert_one(self, doc: dict[str, Any]) -> None:
        await self._inner.insert_one(doc)

    async def delete_one(self, filt: dict[str, Any]) -> None:
        if not self._allow_remove:
            raise PermissionError("delete_one denied for append-only ledger collection")
        await self._inner.delete_one(filt)

    async def delete_many(self, filt: dict[str, Any]) -> None:
        if not self._allow_remove:
            raise PermissionError("delete_many denied for append-only ledger collection")
        await self._inner.delete_many(filt)

    async def distinct(self, field: str) -> list[Any]:
        return await self._inner.distinct(field)


class _RestrictedDatabase:
    def __init__(self, inner: _FakeAsyncDatabase, *, outbox_collection: str) -> None:
        self._inner = inner
        self._outbox_collection = outbox_collection

    def __getitem__(self, name: str) -> _RestrictedCollection:
        return _RestrictedCollection(
            self._inner[name], allow_remove=(name == self._outbox_collection)
        )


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
            )
            ledger = runtime.get_ledger("orders", stream_key="stream_key")

            v1 = await ledger.append(
                {"total": 10}, actor="alice", notes="created", stream_key="ord-1"
            )
            v2 = await ledger.append(
                {"total": 25}, actor="bob", notes="updated", stream_key="ord-1"
            )
            self.assertEqual((v1.version, v2.version), (1, 2))

            # Indexes lazily created once per ledger_id + outbox (no session/transaction required)
            col = db["orders"]
            outbox = db["dapr_ledger_outbox"]
            self.assertEqual(col.create_index_calls, 1)
            self.assertEqual(col.indexes, [([("stream_key", 1), ("version", 1)], True)])
            self.assertEqual(outbox.create_index_calls, 2)
            self.assertIn(
                ([("ledger_id", 1), ("stream_key", 1), ("version", 1), ("entry_hash", 1)], True),
                outbox.indexes,
            )
            self.assertEqual(outbox.docs, [])
            self.assertTrue(all("published" not in d for d in col.docs))
            self.assertTrue(col.read_preferences_used)
            self.assertTrue(all(rp == ReadPreference.PRIMARY for rp in col.read_preferences_used))

            outbox.find_filters.clear()
            latest = await ledger.get_latest("ord-1")
            assert latest is not None
            self.assertEqual(latest.version, 2)
            # Incremental get_latest() queried only from verified anchor v2, not from v1
            self.assertIn({"stream_key": "ord-1", "version": {"$gte": 2}}, col.find_filters)
            self.assertEqual(len(await ledger.get_history("ord-1")), 2)
            self.assertEqual([s.stream_key for s in await ledger.list_streams()], ["ord-1"])

            # Verify _id is stripped and StoredLedgerEntry returned with zero outbox reads
            raw_latest = await storage.get_latest("orders", "ord-1")
            self.assertIsInstance(raw_latest, StoredLedgerEntry)
            self.assertEqual(outbox.find_filters, [])

            # DuplicateKeyError on insert_one -> ConcurrentWriteError and cleans up own outbox doc
            col.inject_duplicate_on_next_insert = True
            with self.assertRaises(ConcurrentWriteError):
                await ledger.append({"total": 30}, actor="bob", notes="race", stream_key="ord-1")
            self.assertEqual(outbox.docs, [])

            # Stale version passed directly -> ConcurrentWriteError
            assert isinstance(raw_latest, StoredLedgerEntry)
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", raw_latest)
            self.assertEqual(outbox.docs, [])

            # Corrupt v1 caught in full get_history(); corrupt head v2 caught in warm get_latest()
            col.docs[0]["payload"] = "corrupted-non-dict"
            with self.assertRaises(LedgerTamperedError) as ctx:
                await ledger.get_history("ord-1")
            self.assertIn("v1:schema_violation", ctx.exception.reasons)

            col.docs[1]["payload"] = "corrupted-non-dict"
            with self.assertRaises(LedgerTamperedError) as ctx2:
                await ledger.get_latest("ord-1")
            self.assertIn("v2:schema_violation", ctx2.exception.reasons)

            # Corrupted stored head raises LedgerTamperedError, not KeyError/ValueError
            col.docs[1]["entry_hash"] = ""
            with self.assertRaises(LedgerTamperedError):
                await storage.append_entry("orders", raw_latest)

    async def test_concurrent_race_preserves_winner_outbox_and_reaps_orphans(self) -> None:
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
            )
            ledger = rt.get_ledger("orders", stream_key="stream_key")
            winner = await ledger.append(
                {"total": 10}, actor="alice", notes="v1", stream_key="ord-1"
            )
            self.assertEqual(len(await storage.list_unpublished("orders")), 1)

            # Simulate a losing writer racing on v1 (has a different entry_hash)
            loser_record = StoredLedgerEntry(
                app_id="orders-svc",
                ledger_id="orders",
                ledger_module_version=winner.ledger_module_version,
                stream_key="ord-1",
                version=1,
                payload={"total": 99},
                notes="loser",
                actor="bob",
                timestamp=winner.timestamp.isoformat().replace("+00:00", "Z"),
                prev_hash=None,
                entry_hash="0" * 64,
                key_id=winner.key_id,
                algorithm=winner.algorithm,
                signature=winner.signature,
            )
            outbox = db["dapr_ledger_outbox"]
            # Also seed an outbox-only crash orphan at v99 (no doc in orders collection)
            await outbox.insert_one(
                {
                    "ledger_id": "orders",
                    "stream_key": "ord-1",
                    "version": 99,
                    "entry_hash": "1" * 64,
                    "created_at": 1000.0,
                }
            )
            # And a stale loser pointer whose (stream_key, version) has winner's hash in orders
            await outbox.insert_one(
                {
                    "ledger_id": "orders",
                    "stream_key": "ord-1",
                    "version": 1,
                    "entry_hash": "2" * 64,
                    "created_at": 1000.0,
                }
            )

            # A racing append_entry failure must delete ONLY loser's outbox entry, keeping winner's
            db["orders"].inject_duplicate_on_next_insert = True
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry(
                    "orders",
                    loser_record.model_copy(update={"version": 2, "prev_hash": winner.entry_hash}),
                )
            hashes = {d["entry_hash"] for d in outbox.docs}
            self.assertIn(winner.entry_hash, hashes)

            # list_unpublished skips fresh orphan v99, reaps mismatched v1 loser, returns winner v1
            unpub = await storage.list_unpublished("orders")
            self.assertEqual([e.version for e in unpub], [1])
            # Mismatched loser pointer was deleted immediately; fresh v99 kept within grace window
            self.assertEqual({d["version"] for d in outbox.docs}, {1, 99})

            # Advance clock past orphan_grace_seconds -> v99 crash orphan is reaped
            now[0] = 1070.0
            unpub_after = await storage.list_unpublished("orders")
            self.assertEqual([e.version for e in unpub_after], [1])
            self.assertEqual({d["version"] for d in outbox.docs}, {1})

            # mark_published deletes winner's outbox entry; normal reads perform zero outbox queries
            await storage.mark_published("orders", "ord-1", 1)
            self.assertEqual(outbox.docs, [])
            outbox.find_filters.clear()
            latest = await storage.get_latest("orders", "ord-1")
            assert latest is not None
            self.assertEqual(latest.version, 1)
            hist = await storage.get_history("orders", "ord-1")
            self.assertEqual([h.version for h in hist], [1])
            self.assertEqual(outbox.find_filters, [])

    async def test_append_only_rbac_and_role_script_generation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backing = _FakeAsyncDatabase()
            admin_storage = MongoLedgerStorage(backing)
            await admin_storage.ensure_indexes("orders")

            restricted_db = _RestrictedDatabase(backing, outbox_collection="dapr_ledger_outbox")
            runtime_storage = MongoLedgerStorage(restricted_db, auto_create_indexes=False)
            signer = LocalSigner(Path(tmp) / "k.pem")

            fail_rt = LedgerRuntime.create(
                app_id="orders-svc",
                storage=runtime_storage,
                signer=signer,
                publisher=_FailingPublisher(),
            )
            fail_ledger = fail_rt.get_ledger("orders", stream_key="stream_key")
            await fail_ledger.append({"step": 1}, actor="alice", notes="one", stream_key="s1")
            self.assertEqual(len(await runtime_storage.list_unpublished("orders")), 1)

            ok_rt = LedgerRuntime.create(
                app_id="orders-svc",
                storage=runtime_storage,
                signer=signer,
                publisher=NullPublisher(),
            )
            ok_ledger = ok_rt.get_ledger("orders", stream_key="stream_key")
            self.assertEqual(await ok_ledger.retry_unpublished(), 1)
            await ok_ledger.append({"step": 2}, actor="alice", notes="two", stream_key="s1")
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
            self.assertEqual(by_col["dapr_ledger_outbox"], ["find", "insert", "remove"])

            with self.assertRaises(ValueError):
                MongoLedgerStorage.grant_append_only_role_js(
                    "ledger_app", database="app_db", ledger_ids=[]
                )
            with self.assertRaises(ValueError):
                MongoLedgerStorage(backing, outbox_collection="system.outbox")

    async def test_mongo_validation_snapshot_and_outbox_error_edge_cases(self) -> None:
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
            )
            led = rt.get_ledger("orders", stream_key="stream_key")
            await led.append({"step": 1}, actor="alice", notes="v1", stream_key="s1")
            await led.append({"step": 2}, actor="alice", notes="v2", stream_key="s1")
            self.assertEqual(
                [e.version for e in await storage.get_history("orders", "s1", max_version=1)],
                [1],
            )

            # Duplicate outbox pointer insert is ignored cleanly
            rec1, rec2 = await storage.get_history("orders", "s1")
            assert isinstance(rec1, StoredLedgerEntry) and isinstance(rec2, StoredLedgerEntry)

            # Losing outbox delete error is logged as warning and ConcurrentWriteError still raised
            outbox_col = db["dapr_ledger_outbox"]
            orig_delete_one = outbox_col.delete_one

            async def _fail_delete(*_args: Any, **_kwargs: Any) -> None:
                raise RuntimeError("delete denied")

            loser_rec = rec2.model_copy(
                update={"version": 3, "prev_hash": rec2.entry_hash, "entry_hash": "e" * 64}
            )
            db["orders"].inject_duplicate_on_next_insert = True
            with (
                patch.object(outbox_col, "delete_one", _fail_delete),
                self.assertLogs("dapr_ledger.mongo", level="WARNING"),
                self.assertRaises(ConcurrentWriteError),
            ):
                await storage.append_entry("orders", loser_rec)
            outbox_col.delete_one = orig_delete_one  # type: ignore[method-assign]

            # DuplicateKeyError on outbox insert_one is ignored
            orig_outbox_insert = outbox_col.insert_one

            async def _dup_outbox_insert(doc: dict[str, Any]) -> None:
                assert DuplicateKeyError is not None
                raise DuplicateKeyError("dup outbox")

            with patch.object(outbox_col, "insert_one", _dup_outbox_insert):
                v3 = await led.append({"step": 3}, actor="alice", notes="v3", stream_key="s1")
                self.assertEqual(v3.version, 3)
            outbox_col.insert_one = orig_outbox_insert  # type: ignore[method-assign]

            # Snapshot checks: ledger mismatch, auto ensure_indexes, DuplicateKeyError, corrupt doc
            snap = await led.create_snapshot("s1")
            assert snap is not None
            with self.assertRaisesRegex(ValueError, "Snapshot ledger_id"):
                await storage.put_snapshot("other-ledger", snap)

            auto_idx_storage = MongoLedgerStorage(db, auto_create_indexes=True)
            await auto_idx_storage.put_snapshot("orders", snap)
            # DuplicateKeyError on snapshot insert is ignored
            snap_col = db["orders__snapshots"]
            snap_col.inject_duplicate_on_next_insert = True
            await auto_idx_storage.put_snapshot("orders", snap)

            # Corrupted snapshot doc & mismatched stream_key -> LedgerTamperedError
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

            # Duplicate outbox pointer for same (stream_key, version) is deduplicated
            outbox_col.docs.append(
                {
                    "ledger_id": "orders",
                    "stream_key": rec1.stream_key,
                    "version": rec1.version,
                    "entry_hash": rec1.entry_hash,
                }
            )
            unpub = await storage.list_unpublished("orders")
            self.assertEqual(
                sum(1 for e in unpub if e.stream_key == "s1" and e.version == 1),
                1,
            )


if __name__ == "__main__":
    unittest.main()
