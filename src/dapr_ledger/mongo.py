from __future__ import annotations

import json
import logging
import math
import time
from collections.abc import Callable, Iterable
from typing import Any

from pydantic import ValidationError

from dapr_ledger.errors import ConcurrentWriteError, LedgerTamperedError
from dapr_ledger.models import StoredLedgerEntry, StreamSnapshot, validate_identifier
from dapr_ledger.storage import StoredEntry, deserialize_stored_entry

logger = logging.getLogger(__name__)


def _require_duplicate_key_error() -> type[Exception]:
    try:
        from pymongo.errors import DuplicateKeyError
    except ImportError as exc:
        raise ImportError(
            'MongoLedgerStorage requires the "mongo" extra: pip install "dapr-ledger[mongo]"'
        ) from exc
    return DuplicateKeyError


class MongoLedgerStorage:
    """Append-only MongoDB LedgerStorage adapter using PyMongo AsyncMongoClient (or Motor).

    Persists immutable entries in `{ledger_id}` and snapshots in `{ledger_id}__snapshots` using
    `insert_one` only, and tracks unpublished entries in a separate `outbox_collection` using
    `find`/`insert`/`remove`. No `update` permission is required anywhere, and `entry_hash`-scoped
    outbox pointers prevent concurrent-write races without multi-document transactions.
    """

    def __init__(
        self,
        database: Any,
        *,
        outbox_collection: str = "dapr_ledger_outbox",
        auto_create_indexes: bool = True,
        orphan_grace_seconds: float = 60.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._db = database
        self.outbox_collection = validate_identifier(
            outbox_collection, field_name="outbox_collection", is_ledger_id=True
        )
        if not math.isfinite(orphan_grace_seconds) or orphan_grace_seconds < 0:
            raise ValueError("orphan_grace_seconds must be finite and >= 0")
        self._auto_create_indexes = auto_create_indexes
        self._orphan_grace_seconds = orphan_grace_seconds
        self._clock = clock
        self._indexed_ledgers: set[str] = set()
        self._outbox_indexed = False

    @staticmethod
    def grant_append_only_role_js(
        role_name: str,
        *,
        database: str,
        ledger_ids: Iterable[str],
        outbox_collection: str = "dapr_ledger_outbox",
    ) -> str:
        """Return a mongosh script creating a custom role with no update/remove on ledgers."""
        if (
            not isinstance(role_name, str)
            or not role_name.strip()
            or any(ord(c) < 0x20 for c in role_name)
        ):
            raise ValueError("role_name must be a non-empty string without control characters")
        db_name = validate_identifier(database, field_name="database")
        outbox_name = validate_identifier(
            outbox_collection, field_name="outbox_collection", is_ledger_id=True
        )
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
        privileges.append(
            {
                "resource": {"db": db_name, "collection": outbox_name},
                "actions": ["find", "insert", "remove"],
            }
        )
        role_doc = {"role": role_name.strip(), "privileges": privileges, "roles": []}
        return (
            f"db.getSiblingDB({json.dumps(db_name)})"
            f".createRole({json.dumps(role_doc, indent=2)});"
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
        if not self._outbox_indexed:
            outbox = self._collection(self.outbox_collection)
            await outbox.create_index(
                [("ledger_id", 1), ("stream_key", 1), ("version", 1), ("entry_hash", 1)],
                unique=True,
            )
            await outbox.create_index([("ledger_id", 1), ("stream_key", 1), ("version", 1)])
            self._outbox_indexed = True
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
        if latest is None:
            expected_version = 1
            expected_prev_hash: str | None = None
        else:
            ver, eh = latest.get("version"), latest.get("entry_hash")
            if (
                not isinstance(ver, int)
                or isinstance(ver, bool)
                or ver < 1
                or not isinstance(eh, str)
                or not eh
            ):
                raise LedgerTamperedError(stream_key, ["corrupted_head"])
            expected_version = ver + 1
            expected_prev_hash = eh

        if record.version != expected_version or record.prev_hash != expected_prev_hash:
            raise ConcurrentWriteError(
                f"Concurrent update detected for stream {stream_key!r}; retry."
            )

        outbox = self._collection(self.outbox_collection)
        outbox_filter = {
            "ledger_id": ledger_id,
            "stream_key": stream_key,
            "version": record.version,
            "entry_hash": record.entry_hash,
        }
        try:
            await outbox.insert_one({**outbox_filter, "created_at": self._clock()})
        except duplicate_key_error:
            pass

        try:
            await col.insert_one(record.model_dump(mode="json", exclude={"published"}))
        except duplicate_key_error as exc:
            try:
                await outbox.delete_one(outbox_filter)
            except Exception as del_exc:
                logger.warning("Failed cleaning up losing outbox pointer: %s", del_exc)
            raise ConcurrentWriteError(
                f"Concurrent update detected for stream {stream_key!r}; retry."
            ) from exc
        return record

    async def mark_published(self, ledger_id: str, stream_key: str, version: int) -> None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(stream_key, field_name="stream_key")
        await self._collection(self.outbox_collection).delete_many(
            {"ledger_id": ledger_id, "stream_key": stream_key, "version": version}
        )

    async def list_unpublished(
        self, ledger_id: str, *, limit: int | None = None
    ) -> list[StoredEntry]:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        if limit is not None and limit < 1:
            raise ValueError("limit must be >= 1")
        col = self._collection(ledger_id)
        outbox = self._collection(self.outbox_collection)
        results: list[StoredEntry] = []
        seen: set[tuple[str, int]] = set()
        while True:
            cursor = outbox.find(
                {"ledger_id": ledger_id}, sort=[("stream_key", 1), ("version", 1)]
            )
            if limit is not None:
                cursor = cursor.limit(limit)
            queue_docs = await cursor.to_list(length=limit)
            if not queue_docs:
                break
            reaped = 0
            now = self._clock()
            for ptr in queue_docs:
                sk, ver, eh = ptr.get("stream_key"), ptr.get("version"), ptr.get("entry_hash")
                if not isinstance(sk, str) or not isinstance(ver, int) or isinstance(ver, bool):
                    continue
                doc = await col.find_one({"stream_key": sk, "version": ver})
                if doc is None:
                    created = ptr.get("created_at")
                    age = (now - created) if isinstance(created, (int, float)) else -1.0
                    if age >= self._orphan_grace_seconds:
                        await outbox.delete_one(
                            {
                                "ledger_id": ledger_id,
                                "stream_key": sk,
                                "version": ver,
                                "entry_hash": eh,
                            }
                        )
                        reaped += 1
                    continue
                if doc.get("entry_hash") != eh:
                    await outbox.delete_one(
                        {
                            "ledger_id": ledger_id,
                            "stream_key": sk,
                            "version": ver,
                            "entry_hash": eh,
                        }
                    )
                    reaped += 1
                    continue
                if (sk, ver) in seen:
                    continue
                seen.add((sk, ver))
                doc["published"] = False
                results.append(deserialize_stored_entry(doc))
                if limit is not None and len(results) >= limit:
                    return results
            if limit is None or reaped == 0 or len(queue_docs) < limit:
                break
        return results

    async def get_latest(self, ledger_id: str, stream_key: str) -> StoredEntry | None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(stream_key, field_name="stream_key")
        doc = await self._collection(ledger_id).find_one(
            {"stream_key": stream_key}, sort=[("version", -1)]
        )
        if doc is None:
            return None
        pending = await self._collection(self.outbox_collection).find_one(
            {
                "ledger_id": ledger_id,
                "stream_key": stream_key,
                "version": doc.get("version"),
                "entry_hash": doc.get("entry_hash"),
            },
            projection={"version": 1},
        )
        doc["published"] = pending is None
        return deserialize_stored_entry(doc)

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
        if not docs:
            return []
        pending_docs = (
            await self._collection(self.outbox_collection)
            .find({"ledger_id": ledger_id, "stream_key": stream_key})
            .to_list(length=None)
        )
        pending = {(p.get("version"), p.get("entry_hash")) for p in pending_docs}
        for doc in docs:
            doc["published"] = (doc.get("version"), doc.get("entry_hash")) not in pending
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
        clean = dict(doc)
        clean.pop("_id", None)
        try:
            snap = StreamSnapshot.model_validate(clean)
        except ValidationError as exc:
            raise LedgerTamperedError(stream_key, ["corrupted_snapshot"]) from exc
        if snap.snapshot.ledger_id != ledger_id or snap.snapshot.stream_key != stream_key:
            raise LedgerTamperedError(stream_key, ["corrupted_snapshot"])
        return snap

    async def list_stream_keys(self, ledger_id: str) -> list[str]:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        keys = await self._collection(ledger_id).distinct("stream_key")
        return sorted({str(k) for k in keys})
