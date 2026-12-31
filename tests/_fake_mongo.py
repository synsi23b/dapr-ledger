from __future__ import annotations

import copy
import math
from typing import Any

try:
    from pymongo.errors import ClientBulkWriteException, DuplicateKeyError
except ImportError:  # pragma: no cover

    class DuplicateKeyError(Exception):  # type: ignore[no-redef]
        """Fallback DuplicateKeyError when pymongo extra is not installed."""

    class ClientBulkWriteException(Exception):  # type: ignore[no-redef]
        """Fallback ClientBulkWriteException when pymongo extra is not installed."""

        def __init__(self, results: dict[str, Any], verbose: bool = False) -> None:
            super().__init__("batch op errors occurred")
            self.details = results
            self.verbose = verbose

        @property
        def error(self) -> Any:
            return self.details.get("error")

        @property
        def write_concern_errors(self) -> list[Any]:
            return self.details.get("writeConcernErrors", [])

        @property
        def write_errors(self) -> list[dict[str, Any]]:
            return self.details.get("writeErrors", [])


class UpdateResult:
    """Minimal Mongo update result exposing matched_count and modified_count."""

    def __init__(self, matched_count: int, *, modified_count: int | None = None) -> None:
        self.matched_count = matched_count
        self.modified_count = matched_count if modified_count is None else modified_count


class FakeAsyncCursor:
    """In-memory async Mongo cursor supporting skip(), limit(), and to_list()."""

    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self._docs = docs
        self._skip = 0
        self._limit: int | None = None

    def skip(self, n: int) -> FakeAsyncCursor:
        self._skip = n
        return self

    def limit(self, n: int) -> FakeAsyncCursor:
        self._limit = n
        return self

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        sliced = self._docs[self._skip :] if self._skip > 0 else self._docs
        effective = self._limit if length is None else length
        if effective is None:
            return [copy.deepcopy(d) for d in sliced]
        return [copy.deepcopy(d) for d in sliced[:effective]]


class FakeAsyncCollection:
    """Shared in-memory async Mongo collection fake for unit and benchmark tests."""

    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []
        self.indexes: list[tuple[list[tuple[str, int]], bool]] = []
        self.create_index_calls = 0
        self.inject_duplicate_on_next_insert = False
        self.inject_duplicate_on_next_update = False
        self.read_preferences_used: list[Any] = []
        self.find_filters: list[dict[str, Any]] = []
        self.aggregate_pipelines: list[list[dict[str, Any]]] = []
        self.find_one_calls = 0
        self.limits_seen: list[int] = []

    def with_options(self, *, read_preference: Any = None) -> FakeAsyncCollection:
        self.read_preferences_used.append(read_preference)
        return self

    async def create_index(self, keys: list[tuple[str, int]], unique: bool = False) -> str:
        self.create_index_calls += 1
        self.indexes.append((list(keys), unique))
        return "idx"

    @staticmethod
    def _matches_field(doc_val: Any, cond: Any) -> bool:
        if isinstance(cond, dict) and "$exists" in cond:
            return (doc_val is not None) if cond["$exists"] else (doc_val is None)
        if isinstance(cond, dict):
            for op, value in cond.items():
                if op == "$in" and doc_val not in value:
                    return False
                if op == "$nin" and doc_val in value:
                    return False
                if op in ("$gt", "$gte", "$lt", "$lte"):
                    if not isinstance(doc_val, type(value)) or isinstance(doc_val, bool):
                        return False
                    if op == "$gt" and doc_val <= value:
                        return False
                    if op == "$gte" and doc_val < value:
                        return False
                    if op == "$lt" and doc_val >= value:
                        return False
                    if op == "$lte" and doc_val > value:
                        return False
            return True
        if isinstance(doc_val, float) and math.isnan(doc_val):
            return isinstance(cond, float) and math.isnan(cond)
        return doc_val == cond

    @staticmethod
    def _get_field(doc: dict[str, Any], key: str) -> Any:
        cur: Any = doc
        for part in key.split("."):
            if not isinstance(cur, dict):
                return None
            cur = cur.get(part)
        return cur

    @staticmethod
    def _set_field(doc: dict[str, Any], key: str, value: Any) -> None:
        parts = key.split(".")
        cur: dict[str, Any] = doc
        for part in parts[:-1]:
            nxt = cur.get(part)
            if not isinstance(nxt, dict):
                nxt = {}
                cur[part] = nxt
            cur = nxt
        cur[parts[-1]] = copy.deepcopy(value)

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
        self.find_one_calls += 1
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
    ) -> FakeAsyncCursor:
        self.find_filters.append(copy.deepcopy(filt))
        matches = [d for d in self.docs if self._matches(d, filt)]
        if sort:
            for field, direction in reversed(sort):
                matches.sort(key=lambda d: self._get_field(d, field), reverse=(direction < 0))
        cur = FakeAsyncCursor(matches)
        orig_limit = cur.limit

        def _tracked_limit(n: int) -> FakeAsyncCursor:
            self.limits_seen.append(n)
            return orig_limit(n)

        cur.limit = _tracked_limit  # type: ignore[method-assign]
        return cur

    @staticmethod
    def _unique_key(doc: dict[str, Any]) -> tuple[Any, ...]:
        if "snapshot" in doc and isinstance(doc["snapshot"], dict):
            s = doc["snapshot"]
            return ("snap", s.get("stream_key"), s.get("version"))
        if "ledger_id" in doc and "p" not in doc and "payload" not in doc:
            return ("meta", doc.get("ledger_id"), doc.get("stream_key"))
        return ("entry", doc.get("sk", doc.get("stream_key")), doc.get("v", doc.get("version")))

    async def insert_one(self, doc: dict[str, Any]) -> Any:
        if self.inject_duplicate_on_next_insert:
            self.inject_duplicate_on_next_insert = False
            raise DuplicateKeyError("E11000 duplicate key error")
        for keys, unique in self.indexes:
            if not unique:
                continue
            key_tuple = tuple(self._get_field(doc, k) for k, _ in keys)
            if any(
                tuple(self._get_field(existing, k) for k, _ in keys) == key_tuple
                for existing in self.docs
            ):
                raise DuplicateKeyError("E11000 duplicate key error")
        if not self.indexes:
            doc_key = self._unique_key(doc)
            if any(self._unique_key(existing) == doc_key for existing in self.docs):
                raise DuplicateKeyError("E11000 duplicate key error")
        stored = copy.deepcopy(doc)
        stored.setdefault("_id", f"oid-{len(self.docs) + 1}")
        doc["_id"] = stored["_id"]
        self.docs.append(stored)
        return stored["_id"]

    async def update_one(
        self,
        filt: dict[str, Any],
        update: dict[str, Any],
        *,
        upsert: bool = False,
    ) -> UpdateResult:
        if self.inject_duplicate_on_next_update:
            self.inject_duplicate_on_next_update = False
            raise DuplicateKeyError("E11000 duplicate key error")
        for doc in self.docs:
            if self._matches(doc, filt):
                for k, v in (update.get("$set") or {}).items():
                    self._set_field(doc, k, v)
                for k, v in (update.get("$max") or {}).items():
                    if k not in doc or v > doc[k]:
                        doc[k] = copy.deepcopy(v)
                return UpdateResult(1)
        if not upsert:
            return UpdateResult(0)
        new_doc = {
            k: copy.deepcopy(v)
            for k, v in filt.items()
            if k != "$or" and not (isinstance(v, dict) and any(sk.startswith("$") for sk in v))
        }
        for k, v in (update.get("$set") or {}).items():
            self._set_field(new_doc, k, v)
        for k, v in (update.get("$max") or {}).items():
            new_doc[k] = copy.deepcopy(v)
        for keys, unique in self.indexes:
            if not unique:
                continue
            key_tuple = tuple(self._get_field(new_doc, k) for k, _ in keys)
            if any(
                tuple(self._get_field(existing, k) for k, _ in keys) == key_tuple
                for existing in self.docs
            ):
                raise DuplicateKeyError("E11000 duplicate key error")
        if not self.indexes:
            doc_key = self._unique_key(new_doc)
            if any(self._unique_key(existing) == doc_key for existing in self.docs):
                raise DuplicateKeyError("E11000 duplicate key error")
        new_doc["_id"] = f"oid-{len(self.docs) + 1}"
        self.docs.append(new_doc)
        return UpdateResult(0)

    async def delete_one(self, filt: dict[str, Any]) -> None:
        for idx, doc in enumerate(self.docs):
            if self._matches(doc, filt):
                self.docs.pop(idx)
                return

    async def delete_many(self, filt: dict[str, Any]) -> None:
        self.docs = [d for d in self.docs if not self._matches(d, filt)]

    async def distinct(self, field: str) -> list[Any]:
        return list({d[field] for d in self.docs if field in d})

    def aggregate(self, pipeline: list[dict[str, Any]]) -> FakeAsyncCursor:
        self.aggregate_pipelines.append(copy.deepcopy(pipeline))
        docs = [copy.deepcopy(d) for d in self.docs]
        for stage in pipeline:
            if "$sort" in stage:
                for field, direction in reversed(list(stage["$sort"].items())):
                    docs.sort(
                        key=lambda d: (
                            self._get_field(d, field) is not None,
                            self._get_field(d, field),
                        ),
                        reverse=(direction < 0),
                    )
            elif "$group" in stage:
                spec = stage["$group"]
                id_expr = spec["_id"]
                id_field = (
                    id_expr[1:] if isinstance(id_expr, str) and id_expr.startswith("$") else None
                )
                grouped: dict[Any, list[dict[str, Any]]] = {}
                for d in docs:
                    gid = self._get_field(d, id_field) if id_field is not None else id_expr
                    grouped.setdefault(gid, []).append(d)
                out: list[dict[str, Any]] = []
                for gid, items in grouped.items():
                    row: dict[str, Any] = {"_id": gid}
                    for out_key, acc in spec.items():
                        if out_key == "_id" or not isinstance(acc, dict):
                            continue
                        if "$first" in acc and acc["$first"] == "$$ROOT":
                            row[out_key] = items[0]
                        elif "$last" in acc and acc["$last"] == "$$ROOT":
                            row[out_key] = items[-1]
                    out.append(row)
                docs = out
        return FakeAsyncCursor(docs)


class FakeAsyncClient:
    """In-memory async Mongo client supporting MongoDB 8.0 ordered cross-collection bulk_write."""

    def __init__(self, db: Any) -> None:
        self._db = db
        self.bulk_write_calls = 0
        self.inject_bulk_error_next: Exception | None = None

    async def bulk_write(self, models: list[Any], *, ordered: bool = True) -> dict[str, Any]:
        self.bulk_write_calls += 1
        if self.inject_bulk_error_next is not None:
            exc = self.inject_bulk_error_next
            self.inject_bulk_error_next = None
            raise exc
        for idx, op in enumerate(models):
            ns = str(getattr(op, "_namespace", ""))
            db_name, _, col_name = ns.partition(".")
            if db_name != self._db.name or not col_name:
                raise ValueError(f"Invalid bulk_write namespace: {ns!r}")
            col = self._db[col_name]
            try:
                if hasattr(op, "_filter"):
                    await col.update_one(op._filter, op._doc, upsert=bool(op._upsert))
                else:
                    await col.insert_one(op._doc)
            except DuplicateKeyError as exc:
                details = {
                    "error": None,
                    "writeErrors": [{"idx": idx, "code": 11000, "errmsg": str(exc)}],
                    "writeConcernErrors": [],
                }
                raise ClientBulkWriteException(details, False) from exc
        return {"ok": 1, "ordered": ordered}


class FakeAsyncDatabase:
    """In-memory mapping of collection name to FakeAsyncCollection."""

    def __init__(self, name: str = "test_db") -> None:
        self.name = name
        self.collections: dict[str, FakeAsyncCollection] = {}
        self.client = FakeAsyncClient(self)

    def __getitem__(self, name: str) -> FakeAsyncCollection:
        return self.collections.setdefault(name, FakeAsyncCollection())

    async def drop_collection(self, name: str) -> None:
        self.collections.pop(name, None)
