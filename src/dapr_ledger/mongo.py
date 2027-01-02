from __future__ import annotations

import asyncio
import inspect
import json
import logging
import math
import os
import time
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable, Collection, Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from dapr_ledger._internal import close_resource, validate_pos_int
from dapr_ledger.errors import ConcurrentWriteError
from dapr_ledger.models import StoredLedgerEntry, StreamSnapshot, validate_identifier
from dapr_ledger.storage import (
    AppendTail,
    LedgerStorage,
    PublishCursor,
    StoredEntry,
    deserialize_stored_entry,
    deserialize_stream_snapshot,
    interleave_round_robin,
    normalize_published_versions,
    resolve_unpublished_filter,
    serialize_stored_entry,
    validate_append_continuity,
    validate_lease_request,
)

logger = logging.getLogger(__name__)
_HEAD_PAGE_SIZE = 128


def _integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


async def _stream_heads(
    heads: Any,
    ledger_id: str,
    stream_keys: Sequence[str] | None,
) -> AsyncIterator[dict[str, Any]]:
    # The existing (ledger_id, stream_key) indexes cover both metadata lookups.
    # Chunk explicit keys too, so the query document is independent of filter size.
    after = None
    offset = 0
    while True:
        keys = None if stream_keys is None else stream_keys[offset : offset + _HEAD_PAGE_SIZE]
        if keys is not None and not keys:
            return
        query: dict[str, Any] = {"ledger_id": ledger_id}
        if keys is not None:
            query["stream_key"] = {"$in": list(keys)}
        elif after is not None:
            query["stream_key"] = {"$gt": after}
        page = await heads.find(query, sort=[("stream_key", 1)]).limit(_HEAD_PAGE_SIZE).to_list()
        for head in page:
            if (
                isinstance(head.get("stream_key"), str)
                and _integer(head.get("head_version"))
                and head["head_version"] > 0
            ):
                yield head
        if keys is not None:
            offset += _HEAD_PAGE_SIZE
        elif len(page) < _HEAD_PAGE_SIZE:
            return
        else:
            after = page[-1]["stream_key"]


async def _read_stream(
    entries: Any,
    heads: Any,
    head: dict[str, Any],
    cursor: PublishCursor,
    after: int,
    cap: int | None,
    is_stale: Callable[[Any], bool],
) -> tuple[list[StoredEntry], int | None]:
    sk, head_ver = head["stream_key"], head["head_version"]
    start = max(after, cursor.published_through) + 1
    if start > head_ver:
        return [], None
    versions: dict[str, Any] = {"$gte": start, "$lte": head_ver}
    if cursor.extra:
        versions["$nin"] = sorted(v for v in cursor.extra if start <= v <= head_ver)
    query = entries.find({"sk": sk, "v": versions}, sort=[("v", 1)])
    docs = await (query.limit(cap) if cap is not None else query).to_list(length=cap)
    items = [deserialize_stored_entry(doc) for doc in docs if _integer(doc.get("v"))]
    if cap is not None and len(docs) == cap:
        last = docs[-1].get("v")
        return items, last if _integer(last) and last < head_ver else None
    if not any(doc.get("v") == head_ver for doc in docs) and is_stale(head.get("updated_at")):
        # The read skipped already published versions; use the actual tail for repair.
        latest = await entries.find_one({"sk": sk}, projection={"v": 1, "eh": 1}, sort=[("v", -1)])
        actual = latest.get("v") if latest else 0
        actual_hash = latest.get("eh") if latest else None
        if _integer(actual) and actual < head_ver:
            await heads.update_one(
                {
                    "ledger_id": head["ledger_id"],
                    "stream_key": sk,
                    "head_version": head_ver,
                    "updated_at": head.get("updated_at"),
                },
                {"$set": {"head_version": actual, "head_hash": actual_hash}},
            )
    return items, None


async def _unpublished_batches(
    heads: Any,
    cursors: Any,
    entries: Any,
    ledger_id: str,
    *,
    limit: int | None,
    stream_keys: Sequence[str] | None,
    excluded: Collection[str],
    is_stale: Callable[[Any], bool],
) -> AsyncIterator[list[StoredEntry]]:
    keys = sorted(set(stream_keys)) if stream_keys is not None else None
    source = _stream_heads(heads, ledger_id, keys)
    revisit: deque[tuple[dict[str, Any], int]] = deque()
    exhausted = False
    while True:
        result: list[StoredEntry] = []
        remaining = limit or 1
        while remaining:
            selected: list[tuple[dict[str, Any], int]] = []
            capacity = _HEAD_PAGE_SIZE if limit is None else min(remaining, _HEAD_PAGE_SIZE)
            while len(selected) < capacity:
                head = None if exhausted else await anext(source, None)
                exhausted = head is None
                if head is not None:
                    after = 0
                elif revisit:
                    head, after = revisit.popleft()
                else:
                    break
                if head["stream_key"] not in excluded:
                    selected.append((head, after))

            if not selected:
                break
            keys_in_batch = [h["stream_key"] for h, _ in selected]
            docs = await cursors.find(
                {"ledger_id": ledger_id, "stream_key": {"$in": keys_in_batch}}
            ).to_list()
            cursor_map = {d["stream_key"]: PublishCursor.from_raw(d) for d in docs}
            rows = []
            for i, (head, after) in enumerate(selected):
                cursor = cursor_map.get(head["stream_key"], PublishCursor())
                # Reserve capacity for each selected stream before requesting its entries.
                # Spend at most one global batch across all range queries.
                count = len(selected) - i
                cap = (remaining + count - 1) // count if limit is not None else None
                items, resume = await _read_stream(
                    entries, heads, head, cursor, after, cap, is_stale
                )
                if resume is not None:
                    revisit.append((head, resume))
                rows.append(items)
                if limit is not None:
                    remaining -= len(items)
            if limit is None:
                result = interleave_round_robin(rows, limit=None)
                if not result:
                    continue
                break
            result.extend(interleave_round_robin(rows, limit=limit - len(result)))
        if not result:
            return
        yield result


def _require_duplicate_key_error() -> type[Exception]:
    try:
        from pymongo.errors import DuplicateKeyError
    except ImportError as exc:
        raise ImportError(
            'MongoLedgerStorage requires the "mongo" extra: pip install "dapr-ledger[mongo]"'
        ) from exc
    return DuplicateKeyError


def _require_bulk_ops() -> tuple[type[Exception], Any, Any]:
    _require_duplicate_key_error()
    from pymongo.errors import ClientBulkWriteException
    from pymongo.operations import InsertOne, UpdateOne

    return ClientBulkWriteException, InsertOne, UpdateOne


class MongoLedgerStorage(LedgerStorage):
    """Append-only MongoDB 8.0+ LedgerStorage with two-head stream cursors and leases.

    Persists immutable entries in `{ledger_id}` and snapshots in `{ledger_id}__snapshots` using
    `insert_one` / ordered client `bulk_write` only (`find`, `insert`). Tracks per-stream write
    heads in `heads_collection` (write-ahead `$max`) and publisher watermarks/leases in
    `cursors_collection` (`find`, `insert`, `update`; no `remove`). Requires MongoDB 8.0+ and no
    multi-document transactions.
    """

    def __init__(
        self,
        database: Any,
        *,
        heads_collection: str = "dapr_ledger_stream_heads",
        cursors_collection: str = "dapr_ledger_pub_cursors",
        auto_create_indexes: bool = True,
        orphan_grace_seconds: float = 60.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._db = database
        self.heads_collection = validate_identifier(
            heads_collection, field_name="heads_collection", is_ledger_id=True
        )
        self.cursors_collection = validate_identifier(
            cursors_collection, field_name="cursors_collection", is_ledger_id=True
        )
        if self.heads_collection == self.cursors_collection:
            raise ValueError("heads_collection and cursors_collection must differ")
        if not math.isfinite(orphan_grace_seconds) or orphan_grace_seconds < 0:
            raise ValueError("orphan_grace_seconds must be finite and >= 0")
        self._auto_create_indexes = auto_create_indexes
        self._orphan_grace_seconds = orphan_grace_seconds
        self._clock = clock
        self._indexed_ledgers: set[str] = set()
        self._meta_indexed = False

    @property
    def database(self) -> Any:
        """Return the underlying MongoDB database handle."""
        return self._db

    @staticmethod
    def grant_append_only_role_js(
        role_name: str,
        *,
        database: str,
        ledger_ids: Iterable[str],
        heads_collection: str = "dapr_ledger_stream_heads",
        cursors_collection: str = "dapr_ledger_pub_cursors",
    ) -> str:
        """Return a mongosh script with find/insert on ledgers and find/insert/update on heads."""
        if (
            not isinstance(role_name, str)
            or not role_name.strip()
            or any(ord(c) < 0x20 for c in role_name)
        ):
            raise ValueError("role_name must be a non-empty string without control characters")
        db_name = validate_identifier(database, field_name="database")
        heads_name = validate_identifier(
            heads_collection, field_name="heads_collection", is_ledger_id=True
        )
        cursors_name = validate_identifier(
            cursors_collection, field_name="cursors_collection", is_ledger_id=True
        )
        if heads_name == cursors_name:
            raise ValueError("heads_collection and cursors_collection must differ")
        clean_ledgers = [
            validate_identifier(lid, field_name="ledger_id", is_ledger_id=True)
            for lid in ledger_ids
        ]
        if not clean_ledgers:
            raise ValueError("ledger_ids must contain at least one ledger_id")
        privileges: list[dict[str, Any]] = []
        for lid in clean_ledgers:
            for col_name in (lid, f"{lid}__snapshots"):
                privileges.append(
                    {
                        "resource": {"db": db_name, "collection": col_name},
                        "actions": ["find", "insert"],
                    }
                )
        for col_name in (heads_name, cursors_name):
            privileges.append(
                {
                    "resource": {"db": db_name, "collection": col_name},
                    "actions": ["find", "insert", "update"],
                }
            )
        role_doc = {"role": role_name.strip(), "privileges": privileges, "roles": []}
        return (
            f"db.getSiblingDB({json.dumps(db_name)}).createRole({json.dumps(role_doc, indent=2)});"
        )

    def _collection(self, name: str) -> Any:
        col = self._db[name]
        if callable(getattr(col, "with_options", None)):
            try:
                from pymongo import ReadPreference

                return col.with_options(read_preference=ReadPreference.PRIMARY)
            except ImportError:
                pass
        return col

    async def ensure_indexes(self, ledger_id: str) -> None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        col = self._collection(ledger_id)
        await col.create_index([("sk", 1), ("v", 1)], unique=True)
        snap_col = self._collection(f"{ledger_id}__snapshots")
        await snap_col.create_index(
            [("snapshot.stream_key", 1), ("snapshot.version", 1)], unique=True
        )
        if not self._meta_indexed:
            for name in (self.heads_collection, self.cursors_collection):
                await self._collection(name).create_index(
                    [("ledger_id", 1), ("stream_key", 1)], unique=True
                )
            self._meta_indexed = True
        self._indexed_ledgers.add(ledger_id)

    async def read_latest_for_append(
        self, ledger_id: str, stream_key: str
    ) -> tuple[StoredEntry | None, bool]:
        latest = await self.get_latest(ledger_id, stream_key)
        return latest, (latest is not None)

    async def read_tail_for_append(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        min_version: int,
        limit: int | None = None,
    ) -> AppendTail:
        docs = await self.get_history(ledger_id, stream_key, min_version=min_version, limit=limit)
        return AppendTail(
            docs,
            token=bool(docs),
            has_more=limit is not None and len(docs) >= limit,
        )

    async def commit_append_entry(
        self, ledger_id: str, record: StoredLedgerEntry, token: Any = None
    ) -> StoredLedgerEntry:
        return await self._append_entry(ledger_id, record, head_known_present=bool(token))

    async def append_entry(self, ledger_id: str, record: StoredLedgerEntry) -> StoredLedgerEntry:
        return await self._append_entry(ledger_id, record, head_known_present=False)

    async def _recover_head_conflict(
        self, ledger_id: str, stream_key: str, record: StoredLedgerEntry, *, retried: bool
    ) -> bool:
        col = self._collection(ledger_id)
        latest = await col.find_one(
            {"sk": stream_key}, projection={"v": 1, "eh": 1}, sort=[("v", -1)]
        )
        current_head = None if latest is None else (latest.get("v"), latest.get("eh"))
        validate_append_continuity(stream_key, record, current_head)
        if retried:
            return False
        actual_ver, actual_hash = (0, None) if current_head is None else current_head
        heads = self._collection(self.heads_collection)
        hdoc = await heads.find_one({"ledger_id": ledger_id, "stream_key": stream_key})
        if hdoc is not None and (hdoc.get("head_version"), hdoc.get("head_hash")) != (
            actual_ver,
            actual_hash,
        ):
            await heads.update_one(
                {
                    "ledger_id": ledger_id,
                    "stream_key": stream_key,
                    "head_version": hdoc.get("head_version"),
                    "updated_at": hdoc.get("updated_at"),
                },
                {"$set": {"head_version": actual_ver, "head_hash": actual_hash}},
            )
        return True

    async def _append_entry(
        self,
        ledger_id: str,
        record: StoredLedgerEntry,
        *,
        head_known_present: bool,
    ) -> StoredLedgerEntry:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(record.stream_key, field_name="stream_key")
        bulk_err_cls, insert_one, update_one = _require_bulk_ops()

        if self._auto_create_indexes and ledger_id not in self._indexed_ledgers:
            await self.ensure_indexes(ledger_id)

        is_reset = record.allow_chain_reset and record.prev_hash is None and record.version > 1
        is_genesis = not is_reset and record.version == 1 and record.prev_hash is None
        if not is_reset and not is_genesis and (record.version < 2 or not record.prev_hash):
            raise ConcurrentWriteError(
                f"Concurrent update detected for stream {stream_key!r}; retry."
            )
        if not is_reset and not is_genesis and not head_known_present:
            latest = await self._collection(ledger_id).find_one(
                {"sk": stream_key}, projection={"v": 1, "eh": 1}, sort=[("v", -1)]
            )
            current_head = None if latest is None else (latest.get("v"), latest.get("eh"))
            validate_append_continuity(stream_key, record, current_head)

        db_name = self._db.name
        head_filter: dict[str, Any] = {"ledger_id": ledger_id, "stream_key": stream_key}
        if is_genesis:
            head_filter["head_version"] = 0
        elif is_reset:
            head_filter["head_version"] = {"$lt": record.version}
        else:
            head_filter["head_version"] = record.version - 1
            head_filter["head_hash"] = record.prev_hash
        head_update = {
            "$set": {
                "head_version": record.version,
                "head_hash": record.entry_hash,
                "updated_at": self._clock(),
            }
        }
        ops = [
            update_one(
                head_filter,
                head_update,
                upsert=True,
                namespace=f"{db_name}.{self.heads_collection}",
            ),
            insert_one(
                serialize_stored_entry(record),
                namespace=f"{db_name}.{ledger_id}",
            ),
        ]
        retried = False
        while True:
            try:
                await self._db.client.bulk_write(ops, ordered=True)
                return record
            except bulk_err_cls as exc:
                bulk_exc: Any = exc
                errs = bulk_exc.write_errors or ()
                first = (
                    None if bulk_exc.error or bulk_exc.write_concern_errors or not errs else errs[0]
                )
                if first and first.get("code") == 11000:
                    if first.get("idx") == 0 and await self._recover_head_conflict(
                        ledger_id, stream_key, record, retried=retried
                    ):
                        retried = True
                        continue
                    if first.get("idx") == 1:
                        raise ConcurrentWriteError(
                            f"Concurrent update detected for stream {stream_key!r}; retry."
                        ) from exc
                raise

    async def mark_published(
        self, ledger_id: str, stream_key: str, versions: int | Sequence[int]
    ) -> None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(stream_key, field_name="stream_key")
        done_vers = normalize_published_versions(versions)
        if not done_vers:
            return
        duplicate_key_error = _require_duplicate_key_error()
        cursors = self._collection(self.cursors_collection)
        key_filter = {"ledger_id": ledger_id, "stream_key": stream_key}
        for _ in range(10):
            cur = await cursors.find_one(key_filter)
            updated = PublishCursor.from_raw(cur).advance(done_vers)
            if updated is None:
                return
            if cur is None:
                try:
                    await cursors.insert_one(
                        {
                            **key_filter,
                            **updated.to_dict(),
                            "lease_owner": None,
                            "lease_expires_at": None,
                        }
                    )
                    return
                except duplicate_key_error:
                    continue
            cas_filter = {
                **key_filter,
                "published_through": (
                    cur["published_through"] if "published_through" in cur else {"$exists": False}
                ),
                "extra": cur["extra"] if "extra" in cur else {"$exists": False},
            }
            res = await cursors.update_one(cas_filter, {"$set": updated.to_dict()})
            if res.matched_count == 1:
                return
        raise ConcurrentWriteError(
            f"Concurrent pub-cursor update for stream {stream_key!r}; retry."
        )

    async def try_acquire_stream_lease(
        self,
        ledger_id: str,
        stream_key: str,
        owner: str,
        *,
        ttl_seconds: float = 15.0,
    ) -> bool:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(stream_key, field_name="stream_key")
        validate_lease_request(owner, ttl_seconds)
        now = self._clock()
        duplicate_key_error = _require_duplicate_key_error()
        cursors = self._collection(self.cursors_collection)
        key_filter = {"ledger_id": ledger_id, "stream_key": stream_key}
        res = await cursors.update_one(
            {
                **key_filter,
                "$or": [
                    {"lease_owner": None},
                    {"lease_owner": owner},
                    {"lease_expires_at": None},
                    {"lease_expires_at": {"$lte": now}},
                ],
            },
            {"$set": {"lease_owner": owner, "lease_expires_at": now + ttl_seconds}},
        )
        if res.matched_count == 1:
            return True
        try:
            await cursors.insert_one(
                {
                    **key_filter,
                    "published_through": 0,
                    "extra": [],
                    "lease_owner": owner,
                    "lease_expires_at": now + ttl_seconds,
                }
            )
            return True
        except duplicate_key_error:
            return False

    def _is_stale_head(self, updated_at: Any, now: float) -> bool:
        valid_ts = (
            isinstance(updated_at, (int, float))
            and not isinstance(updated_at, bool)
            and math.isfinite(updated_at)
        )
        return (
            not valid_ts
            or updated_at > now + self._orphan_grace_seconds
            or (now - updated_at) >= self._orphan_grace_seconds
        )

    async def list_unpublished(
        self,
        ledger_id: str,
        *,
        limit: int | None = None,
        stream_keys: Sequence[str] | None = None,
        exclude_streams: Collection[str] | None = None,
    ) -> list[StoredEntry]:
        included, excluded = resolve_unpublished_filter(
            limit=limit, stream_keys=stream_keys, exclude_streams=exclude_streams
        )
        batches = self.iter_unpublished_batches(
            ledger_id, limit=limit, stream_keys=included, exclude_streams=excluded
        )
        if limit is not None:
            return await anext(batches, [])
        return [entry async for batch in batches for entry in batch]

    def iter_unpublished_batches(
        self,
        ledger_id: str,
        *,
        limit: int | None,
        stream_keys: Sequence[str] | None = None,
        exclude_streams: Collection[str] = (),
    ) -> AsyncIterator[list[StoredEntry]]:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        validate_pos_int("limit", limit, allow_none=True)
        return _unpublished_batches(
            self._collection(self.heads_collection),
            self._collection(self.cursors_collection),
            self._collection(ledger_id),
            ledger_id,
            limit=limit,
            stream_keys=stream_keys,
            excluded=exclude_streams,
            is_stale=lambda ts: self._is_stale_head(ts, self._clock()),
        )

    async def get_latest(self, ledger_id: str, stream_key: str) -> StoredEntry | None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(stream_key, field_name="stream_key")
        doc = await self._collection(ledger_id).find_one({"sk": stream_key}, sort=[("v", -1)])
        return deserialize_stored_entry(doc) if doc is not None else None

    async def get_history(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        min_version: int = 1,
        max_version: int | None = None,
        limit: int | None = None,
    ) -> list[StoredEntry]:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(stream_key, field_name="stream_key")
        validate_pos_int("limit", limit, allow_none=True)
        query: dict[str, Any] = {"sk": stream_key}
        ver_filter: dict[str, int] = {}
        if min_version > 1:
            ver_filter["$gte"] = min_version
        if max_version is not None:
            ver_filter["$lte"] = max_version
        if ver_filter:
            query["v"] = ver_filter
        cursor = self._collection(ledger_id).find(query, sort=[("v", 1)])
        if limit is not None:
            cursor = cursor.limit(limit)
        docs = await cursor.to_list(length=limit)
        return [deserialize_stored_entry(d) for d in docs]

    async def put_snapshot(self, ledger_id: str, snapshot: StreamSnapshot) -> None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        validate_identifier(snapshot.snapshot.stream_key, field_name="stream_key")
        if snapshot.snapshot.ledger_id != ledger_id:
            raise ValueError(f"Snapshot ledger_id {snapshot.snapshot.ledger_id!r} != {ledger_id!r}")
        if self._auto_create_indexes and ledger_id not in self._indexed_ledgers:
            await self.ensure_indexes(ledger_id)
        duplicate_key_error = _require_duplicate_key_error()
        try:
            await self._collection(f"{ledger_id}__snapshots").insert_one(
                snapshot.model_dump(mode="json")
            )
        except duplicate_key_error:
            pass

    async def get_latest_snapshot(self, ledger_id: str, stream_key: str) -> StreamSnapshot | None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(stream_key, field_name="stream_key")
        doc = await self._collection(f"{ledger_id}__snapshots").find_one(
            {"snapshot.stream_key": stream_key}, sort=[("snapshot.version", -1)]
        )
        if doc is None:
            return None
        return deserialize_stream_snapshot(doc, ledger_id=ledger_id, stream_key=stream_key)

    async def list_stream_keys(self, ledger_id: str) -> list[str]:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        keys = await self._collection(ledger_id).distinct("sk")
        return sorted({str(k) for k in keys})

    async def list_stream_heads(self, ledger_id: str) -> dict[str, StoredEntry]:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        pipeline = [
            {"$sort": {"sk": -1, "v": -1}},
            {"$group": {"_id": "$sk", "doc": {"$first": "$$ROOT"}}},
        ]
        cursor = self._collection(ledger_id).aggregate(pipeline)
        if inspect.isawaitable(cursor):
            cursor = await cursor
        rows = await cursor.to_list(length=None)
        heads: dict[str, StoredEntry] = {}
        for row in rows:
            sk = row.get("_id")
            doc = row.get("doc")
            if isinstance(sk, str) and isinstance(doc, dict):
                heads[sk] = deserialize_stored_entry(doc)
        return {sk: heads[sk] for sk in sorted(heads)}


@dataclass(frozen=True, slots=True)
class MongoAuthConfig:
    """Authentication configuration for async MongoDB clients (URI, Azure OIDC, or IMDS)."""

    mode: Literal["uri", "azure-oidc", "azure-imds"] = "uri"
    token_resource: str | None = None
    managed_identity_client_id: str | None = None
    max_pool_size: int | None = None

    def __post_init__(self) -> None:
        if self.mode not in ("uri", "azure-oidc", "azure-imds"):
            raise ValueError(
                f"Unsupported MongoDB auth mode {self.mode!r}; "
                "expected 'uri', 'azure-oidc', or 'azure-imds'"
            )
        if self.mode in ("azure-oidc", "azure-imds") and (
            not isinstance(self.token_resource, str) or not self.token_resource.strip()
        ):
            raise ValueError(f"token_resource is required for MongoDB auth mode {self.mode!r}")
        validate_pos_int("max_pool_size", self.max_pool_size, allow_none=True)


def _normalize_oidc_scope(token_resource: str) -> str:
    clean = token_resource.strip().rstrip("/")
    if not clean:
        raise ValueError("token_resource must be non-empty")
    return clean if clean.endswith("/.default") else f"{clean}/.default"


def build_azure_mongo_oidc_callback(
    *,
    token_resource: str,
    managed_identity_client_id: str | None = None,
    credential: Any = None,
) -> tuple[Any, Any]:
    """Build a pymongo OIDCCallback backed by Azure Identity DefaultAzureCredential."""
    try:
        from pymongo.auth_oidc import OIDCCallback, OIDCCallbackContext, OIDCCallbackResult
    except ImportError as exc:
        raise ImportError(
            'MongoDB Azure OIDC requires the "mongo" extra: pip install "dapr-ledger[mongo]"'
        ) from exc
    scope = _normalize_oidc_scope(token_resource)
    owned_credential: Any = None
    cred = credential
    if cred is None:
        try:
            from azure.identity import DefaultAzureCredential
        except ImportError as exc:
            raise ImportError(
                'MongoDB Azure OIDC requires the "azure" extra: pip install "dapr-ledger[azure]"'
            ) from exc
        cred_kwargs: dict[str, Any] = {}
        cid = (managed_identity_client_id or "").strip()
        if cid:
            cred_kwargs["managed_identity_client_id"] = cid
        cred = DefaultAzureCredential(**cred_kwargs)
        owned_credential = cred

    class _AzureOidcCallback(OIDCCallback):
        def fetch(self, context: OIDCCallbackContext) -> OIDCCallbackResult:
            del context
            tok = cred.get_token(scope)
            return OIDCCallbackResult(access_token=tok.token)

    return _AzureOidcCallback(), owned_credential


async def _close_credential(cred: Any) -> None:
    close_fn = getattr(cred, "close", None)
    if not callable(close_fn):
        return
    if inspect.iscoroutinefunction(close_fn):
        await close_fn()
        return
    res = await asyncio.to_thread(close_fn)
    if inspect.isawaitable(res):
        await res


def _build_mongo_client_kwargs(cfg: MongoAuthConfig, credential: Any) -> tuple[dict[str, Any], Any]:
    kwargs: dict[str, Any] = {}
    if cfg.max_pool_size is not None:
        kwargs["maxPoolSize"] = cfg.max_pool_size
    if cfg.mode == "azure-oidc":
        callback, owned_credential = build_azure_mongo_oidc_callback(
            token_resource=cfg.token_resource or "",
            managed_identity_client_id=cfg.managed_identity_client_id,
            credential=credential,
        )
        kwargs["authMechanism"] = "MONGODB-OIDC"
        kwargs["authMechanismProperties"] = {"OIDC_CALLBACK": callback}
        return kwargs, owned_credential
    if cfg.mode == "azure-imds":
        kwargs["authMechanism"] = "MONGODB-OIDC"
        kwargs["authMechanismProperties"] = {
            "ENVIRONMENT": "azure",
            "TOKEN_RESOURCE": (cfg.token_resource or "").strip(),
        }
        cid = (cfg.managed_identity_client_id or os.environ.get("AZURE_CLIENT_ID") or "").strip()
        if cid:
            kwargs["username"] = cid
    return kwargs, None


def open_async_mongo_client(
    uri: str,
    *,
    auth: MongoAuthConfig | None = None,
    client_factory: Callable[..., Any] | None = None,
    credential: Any = None,
) -> tuple[Any, Callable[[], Awaitable[None]]]:
    """Open an AsyncMongoClient using URI, Azure OIDC callback, or Azure IMDS federation."""
    if not isinstance(uri, str) or not uri.strip():
        raise ValueError("uri must be a non-empty string")
    cfg = MongoAuthConfig() if auth is None else auth
    factory = client_factory
    if factory is None:
        try:
            from pymongo import AsyncMongoClient
        except ImportError as exc:
            raise ImportError(
                'MongoDB support requires the "mongo" extra: pip install "dapr-ledger[mongo]"'
            ) from exc
        factory = AsyncMongoClient
    kwargs, owned_credential = _build_mongo_client_kwargs(cfg, credential)
    try:
        client = factory(uri.strip(), **kwargs)
    except BaseException:
        close_fn = getattr(owned_credential, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception as exc:
                logger.debug("Ignoring credential close error after Mongo client init: %s", exc)
        raise

    async def _close() -> None:
        first_exc: BaseException | None = None
        try:
            await close_resource(client)
        except BaseException as exc:
            first_exc = exc
        if owned_credential is not None:
            try:
                await _close_credential(owned_credential)
            except BaseException as exc:
                if first_exc is None:
                    first_exc = exc
        if first_exc is not None:
            raise first_exc

    return client, _close
