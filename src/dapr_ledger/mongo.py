from __future__ import annotations

import json
import logging
import math
import time
from collections import defaultdict
from collections.abc import Callable, Collection, Iterable, Sequence
from typing import Any

from dapr_ledger.errors import ConcurrentWriteError
from dapr_ledger.models import StoredLedgerEntry, StreamSnapshot, validate_identifier
from dapr_ledger.storage import (
    StoredEntry,
    advance_pub_cursor,
    deserialize_stored_entry,
    deserialize_stream_snapshot,
    parse_pub_cursor,
    select_unpublished_versions,
    validate_append_continuity,
)

logger = logging.getLogger(__name__)


def _require_duplicate_key_error() -> type[Exception]:
    try:
        from pymongo.errors import DuplicateKeyError
    except ImportError as exc:
        raise ImportError(
            'MongoLedgerStorage requires the "mongo" extra: pip install "dapr-ledger[mongo]"'
        ) from exc
    return DuplicateKeyError


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


class MongoLedgerStorage:
    """Append-only MongoDB LedgerStorage with two-head stream cursors and leases.

    Persists immutable entries in `{ledger_id}` and snapshots in `{ledger_id}__snapshots` using
    `insert_one` only (`find`, `insert`). Tracks per-stream write heads in `heads_collection`
    (write-ahead `$max`) and publisher watermarks/leases in `cursors_collection`
    (`find`, `insert`, `update`; no `remove`). Requires no multi-document transactions.
    """

    supports_stream_filter: bool = True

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
        self._lease_cache: dict[tuple[str, str], tuple[str, float]] = {}
        self._indexed_ledgers: set[str] = set()
        self._meta_indexed = False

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
        await col.create_index([("stream_key", 1), ("version", 1)], unique=True)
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

    async def append_entry(self, ledger_id: str, record: StoredLedgerEntry) -> StoredLedgerEntry:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(record.stream_key, field_name="stream_key")
        duplicate_key_error = _require_duplicate_key_error()

        if self._auto_create_indexes and ledger_id not in self._indexed_ledgers:
            await self.ensure_indexes(ledger_id)

        col = self._collection(ledger_id)
        latest = await col.find_one(
            {"stream_key": stream_key},
            projection={"version": 1, "entry_hash": 1},
            sort=[("version", -1)],
        )
        current_head = None if latest is None else (latest.get("version"), latest.get("entry_hash"))
        validate_append_continuity(stream_key, record, current_head)

        heads = self._collection(self.heads_collection)
        head_filter = {"ledger_id": ledger_id, "stream_key": stream_key}
        head_update = {
            "$max": {"head_version": record.version},
            "$set": {"updated_at": self._clock()},
        }
        try:
            await heads.update_one(head_filter, head_update, upsert=True)
        except duplicate_key_error:
            await heads.update_one(head_filter, head_update, upsert=True)

        try:
            await col.insert_one(record.model_dump(mode="json"))
        except duplicate_key_error as exc:
            raise ConcurrentWriteError(
                f"Concurrent update detected for stream {stream_key!r}; retry."
            ) from exc
        return record

    async def mark_published(self, ledger_id: str, stream_key: str, version: int) -> None:
        await self.mark_published_batch(ledger_id, stream_key, (version,))

    async def mark_published_batch(
        self, ledger_id: str, stream_key: str, versions: Sequence[int]
    ) -> None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(stream_key, field_name="stream_key")
        done_vers = sorted({v for v in versions if _is_strict_int(v) and v >= 1})
        if not done_vers:
            return
        duplicate_key_error = _require_duplicate_key_error()
        cursors = self._collection(self.cursors_collection)
        key_filter = {"ledger_id": ledger_id, "stream_key": stream_key}
        for _ in range(10):
            cur = await cursors.find_one(key_filter)
            pt, extra = parse_pub_cursor(cur)
            new_pt, new_extra, changed = advance_pub_cursor(pt, extra, done_vers)
            if not changed:
                return
            if cur is None:
                try:
                    await cursors.insert_one(
                        {
                            **key_filter,
                            "published_through": new_pt,
                            "extra": sorted(new_extra),
                            "lease_owner": None,
                            "lease_expires_at": None,
                        }
                    )
                    return
                except duplicate_key_error:
                    continue
            cas_filter = {
                **key_filter,
                "published_through": cur.get("published_through", 0),
                "extra": cur.get("extra", []),
            }
            res = await cursors.update_one(
                cas_filter,
                {"$set": {"published_through": new_pt, "extra": sorted(new_extra)}},
            )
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
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be finite and > 0")
        if not isinstance(owner, str) or not owner.strip():
            raise ValueError("owner is required")
        cache_key = (ledger_id, stream_key)
        now = self._clock()
        cached = self._lease_cache.get(cache_key)
        if cached is not None and cached[0] == owner and now < cached[1]:
            return True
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
            self._lease_cache[cache_key] = (owner, now + ttl_seconds * (2.0 / 3.0))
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
            self._lease_cache[cache_key] = (owner, now + ttl_seconds * (2.0 / 3.0))
            return True
        except duplicate_key_error:
            self._lease_cache.pop(cache_key, None)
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
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        if limit is not None and limit < 1:
            raise ValueError("limit must be >= 1")
        allowed: set[str] | None = None
        if stream_keys is not None:
            allowed = {s for s in stream_keys if not exclude_streams or s not in exclude_streams}
            if not allowed:
                return []
        heads = self._collection(self.heads_collection)
        cursors = self._collection(self.cursors_collection)
        head_docs = await heads.find({"ledger_id": ledger_id}, sort=[("stream_key", 1)]).to_list(
            length=None
        )
        cursor_docs = await cursors.find({"ledger_id": ledger_id}).to_list(length=None)
        cursor_map = {str(d.get("stream_key", "")): d for d in cursor_docs}

        behind: list[tuple[str, int, int, set[int]]] = []
        head_meta: dict[str, tuple[int, Any]] = {}
        for hdoc in head_docs:
            sk = hdoc.get("stream_key")
            head_ver = hdoc.get("head_version")
            if not isinstance(sk, str) or not _is_strict_int(head_ver) or head_ver < 1:
                continue
            if allowed is not None and sk not in allowed:
                continue
            if exclude_streams and sk in exclude_streams:
                continue
            pt, extra = parse_pub_cursor(cursor_map.get(sk))
            if pt < head_ver:
                behind.append((sk, pt, head_ver, extra))
                head_meta[sk] = (head_ver, hdoc.get("updated_at"))
        if not behind:
            return []

        col = self._collection(ledger_id)
        now = self._clock()
        results: list[StoredEntry] = []
        excluded_missing: set[str] = set()
        while cur_behind := [b for b in behind if b[0] not in excluded_missing]:
            rem = None if limit is None else (limit - len(results))
            pairs = select_unpublished_versions(cur_behind, limit=rem)
            if not pairs:
                break

            wanted_by_stream: dict[str, list[int]] = defaultdict(list)
            for sk, ver in pairs:
                wanted_by_stream[sk].append(ver)

            found: dict[tuple[str, int], StoredEntry] = {}
            newly_missing = False
            for sk, vers in wanted_by_stream.items():
                docs = await col.find(
                    {"stream_key": sk, "version": {"$gte": min(vers), "$lte": max(vers)}},
                    sort=[("version", 1)],
                ).to_list(length=None)
                present: set[int] = set()
                for doc in docs:
                    dv = doc.get("version")
                    if _is_strict_int(dv):
                        present.add(dv)
                        found[(sk, dv)] = deserialize_stored_entry(doc)
                if any(v not in present for v in vers):
                    newly_missing = True
                    excluded_missing.add(sk)
                    head_ver, updated_at = head_meta[sk]
                    if self._is_stale_head(updated_at, now):
                        latest = await col.find_one(
                            {"stream_key": sk}, projection={"version": 1}, sort=[("version", -1)]
                        )
                        actual_max = (
                            latest.get("version")
                            if isinstance(latest, dict) and _is_strict_int(latest.get("version"))
                            else 0
                        )
                        if actual_max < head_ver:
                            await heads.update_one(
                                {
                                    "ledger_id": ledger_id,
                                    "stream_key": sk,
                                    "head_version": head_ver,
                                },
                                {"$set": {"head_version": actual_max}},
                            )
            results.extend(found[pair] for pair in pairs if pair in found)
            if limit is None or not newly_missing or len(results) >= limit:
                break
        return results

    async def get_latest(self, ledger_id: str, stream_key: str) -> StoredEntry | None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(stream_key, field_name="stream_key")
        doc = await self._collection(ledger_id).find_one(
            {"stream_key": stream_key}, sort=[("version", -1)]
        )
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
        if limit is not None and limit < 1:
            raise ValueError("limit must be >= 1")
        query: dict[str, Any] = {"stream_key": stream_key}
        ver_filter: dict[str, int] = {}
        if min_version > 1:
            ver_filter["$gte"] = min_version
        if max_version is not None:
            ver_filter["$lte"] = max_version
        if ver_filter:
            query["version"] = ver_filter
        cursor = self._collection(ledger_id).find(query, sort=[("version", 1)])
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
        keys = await self._collection(ledger_id).distinct("stream_key")
        return sorted({str(k) for k in keys})
