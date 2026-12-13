from __future__ import annotations

import copy
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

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


class _FakeAsyncCursor:
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self._docs = docs

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        if length is None:
            return [copy.deepcopy(d) for d in self._docs]
        return [copy.deepcopy(d) for d in self._docs[:length]]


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
        if isinstance(cond, dict) and "$gte" in cond:
            return (
                isinstance(doc_val, int)
                and not isinstance(doc_val, bool)
                and doc_val >= cond["$gte"]
            )
        return doc_val == cond

    def _matches(self, doc: dict[str, Any], filt: dict[str, Any]) -> bool:
        return all(self._matches_field(doc.get(k), v) for k, v in filt.items())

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
                matches.sort(key=lambda d: d.get(field), reverse=(direction < 0))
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

    async def insert_one(self, doc: dict[str, Any]) -> None:
        if self.inject_duplicate_on_next_insert:
            self.inject_duplicate_on_next_insert = False
            assert DuplicateKeyError is not None
            raise DuplicateKeyError("E11000 duplicate key error")
        for existing in self.docs:
            if existing.get("stream_key") == doc.get("stream_key") and existing.get(
                "version"
            ) == doc.get("version"):
                assert DuplicateKeyError is not None
                raise DuplicateKeyError("E11000 duplicate key error")
        stored = copy.deepcopy(doc)
        stored["_id"] = f"oid-{len(self.docs) + 1}"
        self.docs.append(stored)

    async def update_one(self, filt: dict[str, Any], update: dict[str, Any]) -> None:
        for doc in self.docs:
            if self._matches(doc, filt):
                for k, v in update.get("$set", {}).items():
                    doc[k] = v
                return

    async def distinct(self, field: str) -> list[Any]:
        return list({d[field] for d in self.docs if field in d})


class _FakeAsyncDatabase:
    def __init__(self) -> None:
        self.collections: dict[str, _FakeAsyncCollection] = {}

    def __getitem__(self, name: str) -> _FakeAsyncCollection:
        return self.collections.setdefault(name, _FakeAsyncCollection())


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
            ledger = runtime.get_ledger("orders")

            v1 = await ledger.append("ord-1", {"total": 10}, actor="alice", notes="created")
            v2 = await ledger.append("ord-1", {"total": 25}, actor="bob", notes="updated")
            self.assertTrue(v1.published and v2.published)

            # Indexes lazily created once per ledger_id (no session/transaction required)
            col = db["orders"]
            self.assertEqual(col.create_index_calls, 2)
            self.assertIn(([("stream_key", 1), ("version", 1)], True), col.indexes)
            self.assertIn(([("published", 1)], False), col.indexes)
            self.assertTrue(col.read_preferences_used)
            self.assertTrue(all(rp == ReadPreference.PRIMARY for rp in col.read_preferences_used))

            latest = await ledger.get_latest("ord-1")
            assert latest is not None
            self.assertEqual(latest.version, 2)
            # Incremental get_latest() queried only from verified anchor v2, not from v1
            self.assertIn({"stream_key": "ord-1", "version": {"$gte": 2}}, col.find_filters)
            self.assertEqual(len(await ledger.get_history("ord-1")), 2)
            self.assertEqual([s.stream_key for s in await ledger.list_streams()], ["ord-1"])

            # Verify _id is stripped and StoredLedgerEntry returned across seam
            raw_latest = await storage.get_latest("orders", "ord-1")
            self.assertIsInstance(raw_latest, StoredLedgerEntry)

            # mark_published & list_unpublished
            col.docs[1]["published"] = False
            unpub = await storage.list_unpublished("orders")
            self.assertEqual(len(unpub), 1)
            await storage.mark_published("orders", "ord-1", 2)
            self.assertEqual(await storage.list_unpublished("orders"), [])

            # DuplicateKeyError on insert_one -> ConcurrentWriteError
            col.inject_duplicate_on_next_insert = True
            with self.assertRaises(ConcurrentWriteError):
                await ledger.append("ord-1", {"total": 30}, actor="bob", notes="race")

            # Stale version passed directly -> ConcurrentWriteError
            assert isinstance(raw_latest, StoredLedgerEntry)
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", raw_latest)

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


if __name__ == "__main__":
    unittest.main()
