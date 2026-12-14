from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from dapr_ledger.errors import ConcurrentWriteError, LedgerTamperedError
from dapr_ledger.models import StoredLedgerEntry, StreamSnapshot, validate_identifier
from dapr_ledger.storage import StoredEntry, deserialize_stored_entry


class MongoLedgerStorage:
    """Transactional MongoDB LedgerStorage adapter using PyMongo AsyncMongoClient (or Motor).

    Uses one collection per ledger_id (`database[ledger_id]`) with a unique compound index on
    `(stream_key, version)`. Atomic `insert_one` with optimistic version checks supports both
    standalone MongoDB instances and replica sets without holding open transactions across signing.
    """

    is_transactional: bool = True

    def __init__(self, database: Any) -> None:
        self._db = database
        self._indexed_ledgers: set[str] = set()

    def _collection(self, ledger_id: str) -> Any:
        col = self._db[ledger_id]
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
        await col.create_index([("published", 1)])
        snap_col = self._collection(f"{ledger_id}__snapshots")
        await snap_col.create_index(
            [("snapshot.stream_key", 1), ("snapshot.version", 1)], unique=True
        )
        self._indexed_ledgers.add(ledger_id)

    async def append_entry(self, ledger_id: str, record: StoredLedgerEntry) -> StoredLedgerEntry:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(record.stream_key, field_name="stream_key")
        try:
            from pymongo.errors import DuplicateKeyError
        except ImportError as exc:
            raise ImportError(
                'MongoLedgerStorage requires the "mongo" extra: pip install "dapr-ledger[mongo]"'
            ) from exc

        if ledger_id not in self._indexed_ledgers:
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

        try:
            await col.insert_one(record.model_dump(mode="json"))
        except DuplicateKeyError as exc:
            raise ConcurrentWriteError(
                f"Concurrent update detected for stream {stream_key!r}; retry."
            ) from exc
        return record

    async def mark_published(self, ledger_id: str, stream_key: str, version: int) -> None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(stream_key, field_name="stream_key")
        await self._collection(ledger_id).update_one(
            {"stream_key": stream_key, "version": version},
            {"$set": {"published": True}},
        )

    async def list_unpublished(
        self, ledger_id: str, *, limit: int | None = None
    ) -> list[StoredEntry]:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        if limit is not None and limit < 1:
            raise ValueError("limit must be >= 1")
        cursor = self._collection(ledger_id).find(
            {"published": False}, sort=[("stream_key", 1), ("version", 1)]
        )
        if limit is not None:
            cursor = cursor.limit(limit)
        docs = await cursor.to_list(length=limit)
        return [deserialize_stored_entry(d) for d in docs]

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
        if ledger_id not in self._indexed_ledgers:
            await self.ensure_indexes(ledger_id)
        try:
            from pymongo.errors import DuplicateKeyError
        except ImportError as exc:
            raise ImportError(
                'MongoLedgerStorage requires the "mongo" extra: pip install "dapr-ledger[mongo]"'
            ) from exc
        try:
            await self._collection(f"{ledger_id}__snapshots").insert_one(
                snapshot.model_dump(mode="json")
            )
        except DuplicateKeyError:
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
