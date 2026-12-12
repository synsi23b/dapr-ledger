from __future__ import annotations

import copy
from collections.abc import Awaitable, Callable
from typing import Any


class MongoLedgerStorage:
    """Transactional MongoDB (rs0) LedgerStorage adapter using Motor."""

    is_transactional: bool = True

    def __init__(self, database: Any) -> None:
        self._db = database

    async def ensure_indexes(self, ledger_id: str) -> None:
        col = self._db[ledger_id]
        await col.create_index([("stream_key", 1), ("version", 1)], unique=True)
        await col.create_index([("published", 1)])

    async def append_entry(
        self,
        ledger_id: str,
        stream_key: str,
        build_doc: Callable[[int, str | None], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]:
        try:
            from pymongo.errors import DuplicateKeyError, OperationFailure
        except ImportError as exc:
            raise ImportError(
                'MongoLedgerStorage requires the "mongo" extra: pip install "dapr-ledger[mongo]"'
            ) from exc

        from dapr_ledger.errors import ConcurrentWriteError

        col = self._db[ledger_id]
        client = col.database.client
        try:
            async with await client.start_session() as session:
                async with session.start_transaction():
                    latest = await col.find_one(
                        {"stream_key": stream_key},
                        sort=[("version", -1)],
                        session=session,
                    )
                    if latest is None:
                        version = 1
                        prev_hash: str | None = None
                    else:
                        version = int(latest["version"]) + 1
                        prev_hash = str(latest["entry_hash"])
                    doc = await build_doc(version, prev_hash)
                    await col.insert_one(doc, session=session)
                    return copy.deepcopy(doc)
        except DuplicateKeyError as exc:
            raise ConcurrentWriteError(
                f"Concurrent update detected for stream {stream_key!r}; retry."
            ) from exc
        except OperationFailure as exc:
            if exc.code == 112 or exc.has_error_label("TransientTransactionError"):
                raise ConcurrentWriteError(
                    f"Write conflict for stream {stream_key!r}; retry."
                ) from exc
            raise

    async def mark_published(self, ledger_id: str, stream_key: str, version: int) -> None:
        await self._db[ledger_id].update_one(
            {"stream_key": stream_key, "version": version},
            {"$set": {"published": True}},
        )

    async def list_unpublished(self, ledger_id: str) -> list[dict[str, Any]]:
        cursor = self._db[ledger_id].find(
            {"published": False}, sort=[("stream_key", 1), ("version", 1)]
        )
        docs = await cursor.to_list(length=None)
        return [self._clean(d) for d in docs]

    async def get_latest(self, ledger_id: str, stream_key: str) -> dict[str, Any] | None:
        doc = await self._db[ledger_id].find_one(
            {"stream_key": stream_key}, sort=[("version", -1)]
        )
        return self._clean(doc) if doc is not None else None

    async def get_history(self, ledger_id: str, stream_key: str) -> list[dict[str, Any]]:
        cursor = self._db[ledger_id].find(
            {"stream_key": stream_key}, sort=[("version", 1)]
        )
        docs = await cursor.to_list(length=None)
        return [self._clean(d) for d in docs]

    async def list_stream_keys(self, ledger_id: str) -> list[str]:
        keys = await self._db[ledger_id].distinct("stream_key")
        return sorted(str(k) for k in keys)

    @staticmethod
    def _clean(doc: dict[str, Any]) -> dict[str, Any]:
        out = dict(doc)
        out.pop("_id", None)
        return out
