from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from types import TracebackType
from typing import Any, Self

import httpx2

from dapr_ledger._internal import validate_pos_int
from dapr_ledger.dapr_http import (
    ENV_API_TOKEN,
    ApiTokenArg,
    DaprClientMixin,
    DaprHttpClient,
    first_write_item,
)
from dapr_ledger.dapr_state import DEFAULT_KEY_PREFIX, DaprStateLedgerStorage
from dapr_ledger.errors import PreconditionFailedError, PrivacyError, StorageUnavailableError
from dapr_ledger.models import validate_identifier
from dapr_ledger.mongo import MongoLedgerStorage, _require_duplicate_key_error
from dapr_ledger.postgres import PostgresLedgerStorage, _require_psycopg, _validate_pg_ident
from dapr_ledger.privacy import (
    InMemorySubjectStore,
    KeyWrapper,
    PrivacyManager,
    SubjectRecord,
    SubjectStore,
)
from dapr_ledger.privacy_cache import CachingSubjectStore as CachingSubjectStore
from dapr_ledger.storage import LedgerStorage
from dapr_ledger.testing import InMemoryLedgerStorage

__all__ = [
    "CachingSubjectStore",
    "DaprStateSubjectStore",
    "MongoSubjectStore",
    "PostgresSubjectStore",
    "create_privacy_manager",
    "create_subject_store",
]

_MakeRec = Callable[[], Awaitable[SubjectRecord]]
_MAX_CAS_ATTEMPTS = 5
_PG_SEL_EXT = (
    "SELECT subject_id, external_id, wrapped_dek, stream_epochs FROM {tbl} WHERE external_id = %s"
)
_PG_SEL_ID = (
    "SELECT subject_id, external_id, wrapped_dek, stream_epochs FROM {tbl} WHERE subject_id = %s"
)
_PG_SEL_MANY = (
    "SELECT subject_id, external_id, wrapped_dek, stream_epochs "
    "FROM {tbl} WHERE subject_id = ANY(%s)"
)
_PG_INS = (
    "INSERT INTO {tbl} (subject_id, external_id, wrapped_dek, stream_epochs) "
    "VALUES (%s, %s, %s, %s::jsonb) ON CONFLICT (external_id) DO NOTHING "
    "RETURNING subject_id, external_id, wrapped_dek, stream_epochs"
)
_PG_SET_EPOCH = (
    "UPDATE {tbl} "
    "SET stream_epochs = jsonb_set(stream_epochs, ARRAY[%s], to_jsonb(%s::text), true) "
    "WHERE subject_id = %s RETURNING subject_id, external_id, wrapped_dek, stream_epochs"
)
_PG_SET_EPOCH_CAS = (
    "UPDATE {tbl} "
    "SET stream_epochs = jsonb_set(stream_epochs, ARRAY[%s], to_jsonb(%s::text), true) "
    "WHERE subject_id = %s AND COALESCE(stream_epochs ->> %s, subject_id) = %s "
    "RETURNING subject_id, external_id, wrapped_dek, stream_epochs"
)
_PG_RENAME = (
    "UPDATE {tbl} SET external_id = %s WHERE external_id = %s "
    "RETURNING subject_id, external_id, wrapped_dek, stream_epochs"
)
_PG_DEL_EXT = "DELETE FROM {tbl} WHERE external_id = %s RETURNING subject_id"
_PG_DEL_ID = "DELETE FROM {tbl} WHERE subject_id = %s RETURNING subject_id"


def _pg_idents(schema: str, table_prefix: str) -> tuple[str, str, str]:
    sch = _validate_pg_ident(schema, label="schema")
    pfx = _validate_pg_ident(table_prefix, label="table_prefix")
    return sch, pfx, _validate_pg_ident(f"{pfx}_subjects", label="table_name")


def _pg_row(row: Sequence[Any]) -> SubjectRecord:
    sid, ext, dek, epochs = row
    parsed = (
        json.loads(epochs)
        if isinstance(epochs, str)
        else (dict(epochs) if epochs is not None else {})
    )
    return SubjectRecord(str(sid), str(ext), bytes(dek), parsed)


def _dup_err_and_after() -> tuple[type[Exception], Any]:
    dup_err = _require_duplicate_key_error()
    from pymongo import ReturnDocument

    return dup_err, ReturnDocument.AFTER


def _mongo_rec(doc: Mapping[str, Any]) -> SubjectRecord:
    epochs = {e["ledger_id"]: e["stream_key"] for e in (doc.get("stream_epochs") or ())}
    return SubjectRecord(
        str(doc["subject_id"]), str(doc["external_id"]), bytes(doc["wrapped_dek"]), epochs
    )


def _enc_dapr(external_id: str, rec: SubjectRecord) -> dict[str, Any]:
    return {
        "external_id": external_id,
        "wrapped_dek": base64.b64encode(rec.wrapped_dek).decode("ascii"),
        "stream_epochs": dict(rec.stream_epochs),
    }


def _dec_dapr(subject_id: str, raw: Mapping[str, Any]) -> SubjectRecord:
    try:
        ext_id = raw["external_id"]
        if not isinstance(ext_id, str) or not ext_id:
            raise TypeError("external_id must be a non-empty string")
        raw_dek = raw["wrapped_dek"]
        if not isinstance(raw_dek, str):
            raise TypeError("wrapped_dek must be a base64 string")
        epochs_raw = raw.get("stream_epochs") or {}
        if not isinstance(epochs_raw, Mapping):
            raise TypeError("stream_epochs must be a mapping")
        return SubjectRecord(
            subject_id,
            ext_id,
            base64.b64decode(raw_dek.encode("ascii"), validate=True),
            dict(epochs_raw),
        )
    except (KeyError, TypeError, ValueError, binascii.Error) as exc:
        raise PrivacyError(f"Corrupted subject record for {subject_id!r}: {exc}") from exc


def _upsert_op(key: str, value: Any, etag: str | None = None) -> dict[str, Any]:
    return {"operation": "upsert", "request": first_write_item(key, value, etag)}


def _delete_op(key: str, etag: str | None = None) -> dict[str, Any]:
    req: dict[str, Any] = (
        {"key": key}
        if etag is None
        else {
            "key": key,
            "etag": etag,
            "options": {"concurrency": "first-write", "consistency": "strong"},
        }
    )
    return {"operation": "delete", "request": req}


class PostgresSubjectStore:
    """Mutable PostgreSQL SubjectStore holding identity mappings and wrapped DEKs."""

    def __init__(
        self,
        storage: PostgresLedgerStorage | None = None,
        *,
        conninfo: str | None = None,
        pool: Any = None,
        schema: str = "public",
        table_prefix: str = "dapr_ledger",
        auto_create_tables: bool = True,
        min_size: int = 1,
        max_size: int = 10,
    ) -> None:
        if storage is not None:
            if conninfo is not None or pool is not None:
                raise ValueError("Pass either storage or conninfo/pool, not both")
            sch, pfx, tbl = _pg_idents(storage.schema, storage.table_prefix)
            self._storage: PostgresLedgerStorage | None = storage
            self._conninfo: str | None = None
            self._pool: Any = None
            self._owns_pool, self._pool_opened = False, False
        else:
            if pool is None and (not conninfo or not conninfo.strip()):
                raise ValueError("Either storage, conninfo, or pool is required")
            validate_pos_int("min_size", min_size)
            validate_pos_int("max_size", max_size)
            if max_size < min_size:
                raise ValueError("Pool sizes must satisfy 1 <= min_size <= max_size")
            sch, pfx, tbl = _pg_idents(schema, table_prefix)
            self._storage = None
            self._conninfo = conninfo.strip() if conninfo else None
            self._pool = pool
            self._owns_pool, self._pool_opened = pool is None, pool is not None
        self.schema, self.table_prefix, self.subjects_table = sch, pfx, tbl
        self._min_size, self._max_size = min_size, max_size
        self._pool_lock = asyncio.Lock()
        self._auto_create_tables, self._tables_ensured = auto_create_tables, False

    @staticmethod
    def schema_ddl(*, schema: str = "public", table_prefix: str = "dapr_ledger") -> str:
        """Return idempotent DDL creating the mutable subjects table."""
        sch, _, tbl = _pg_idents(schema, table_prefix)
        return (
            f'CREATE TABLE IF NOT EXISTS "{sch}"."{tbl}" (\n'
            "  subject_id TEXT PRIMARY KEY,\n"
            "  external_id TEXT UNIQUE NOT NULL,\n"
            "  wrapped_dek BYTEA NOT NULL,\n"
            "  stream_epochs JSONB NOT NULL DEFAULT '{}'::jsonb,\n"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()\n"
            ");"
        )

    @staticmethod
    def grant_role_sql(
        role_name: str, *, schema: str = "public", table_prefix: str = "dapr_ledger"
    ) -> str:
        """Grant SELECT/INSERT/UPDATE/DELETE exclusively on the mutable subjects table."""
        role = _validate_pg_ident(role_name, label="role_name")
        sch, _, tbl = _pg_idents(schema, table_prefix)
        return (
            f'GRANT USAGE ON SCHEMA "{sch}" TO "{role}";\n'
            f'REVOKE ALL ON TABLE "{sch}"."{tbl}" FROM "{role}";\n'
            f'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "{sch}"."{tbl}" TO "{role}";'
        )

    async def _get_pool(self) -> Any:
        if self._storage is not None:
            return await self._storage.get_pool()
        if self._pool is not None and self._pool_opened:
            return self._pool
        async with self._pool_lock:
            if self._pool is None:
                _, _, AsyncConnectionPool = _require_psycopg()
                self._pool = AsyncConnectionPool(
                    conninfo=self._conninfo,
                    min_size=self._min_size,
                    max_size=self._max_size,
                    kwargs={"autocommit": True},
                    open=False,
                )
            if not self._pool_opened:
                try:
                    await self._pool.open(wait=True)
                except BaseException:
                    if self._owns_pool:
                        pool, self._pool = self._pool, None
                        await pool.close()
                    raise
                self._pool_opened = True
            return self._pool

    async def close(self) -> None:
        """Close the internally owned connection pool, leaving shared or injected pools open."""
        if not self._owns_pool:
            return
        async with self._pool_lock:
            if self._pool is not None:
                pool, self._pool, self._pool_opened = self._pool, None, False
                await pool.close()

    async def __aenter__(self) -> Self:
        await self._get_pool()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    async def _ready(self) -> tuple[Any, Any, Any, Any]:
        if self._auto_create_tables and not self._tables_ensured:
            await self.ensure_indexes()
        sql, unique_err, _ = _require_psycopg()
        tbl = sql.Identifier(self.schema, self.subjects_table)
        return await self._get_pool(), sql, unique_err, tbl

    async def _query_one(self, tpl: str, params: tuple[Any, ...], *, write: bool = False) -> Any:
        pool, sql, _, tbl = await self._ready()
        stmt = sql.SQL(tpl).format(tbl=tbl)
        async with pool.connection() as conn:
            cur = (
                await PostgresLedgerStorage._execute_write(conn, stmt, params)
                if write
                else await conn.execute(stmt, params)
            )
            return await cur.fetchone()

    async def ensure_indexes(self) -> None:
        """Create the subjects table if it does not already exist."""
        pool = await self._get_pool()
        ddl = self.schema_ddl(schema=self.schema, table_prefix=self.table_prefix)
        async with pool.connection() as conn:
            async with conn.transaction():
                await conn.execute(ddl)
        self._tables_ensured = True

    async def get_or_create(self, external_id: str, make_record: _MakeRec) -> SubjectRecord:
        pool, sql, _, tbl = await self._ready()
        sel_stmt = sql.SQL(_PG_SEL_EXT).format(tbl=tbl)
        async with pool.connection() as conn:
            row = await (await conn.execute(sel_stmt, (external_id,))).fetchone()
        if row is not None:
            return _pg_row(row)
        cand = await make_record()
        ins_stmt = sql.SQL(_PG_INS).format(tbl=tbl)
        params = (
            cand.subject_id,
            external_id,
            cand.wrapped_dek,
            json.dumps(dict(cand.stream_epochs)),
        )
        async with pool.connection() as conn:
            cur = await PostgresLedgerStorage._execute_write(conn, ins_stmt, params)
            row = await cur.fetchone()
            if row is None:
                row = await (await conn.execute(sel_stmt, (external_id,))).fetchone()
        if row is None:
            raise PrivacyError(f"Failed to resolve subject {external_id!r}")
        return _pg_row(row)

    async def get_by_external_id(self, external_id: str) -> SubjectRecord | None:
        row = await self._query_one(_PG_SEL_EXT, (external_id,))
        return _pg_row(row) if row is not None else None

    async def get_by_subject_id(self, subject_id: str) -> SubjectRecord | None:
        row = await self._query_one(_PG_SEL_ID, (subject_id,))
        return _pg_row(row) if row is not None else None

    async def get_many_by_subject_ids(
        self, subject_ids: Collection[str]
    ) -> dict[str, SubjectRecord]:
        if not subject_ids:
            return {}
        pool, sql, _, tbl = await self._ready()
        stmt = sql.SQL(_PG_SEL_MANY).format(tbl=tbl)
        async with pool.connection() as conn:
            rows = await (await conn.execute(stmt, (list(set(subject_ids)),))).fetchall()
        recs = [_pg_row(r) for r in rows]
        return {r.subject_id: r for r in recs}

    async def set_stream_epoch(
        self,
        subject_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        expected_stream_key: str | None = None,
    ) -> SubjectRecord:
        if expected_stream_key is None:
            row = await self._query_one(
                _PG_SET_EPOCH, (ledger_id, stream_key, subject_id), write=True
            )
        else:
            row = await self._query_one(
                _PG_SET_EPOCH_CAS,
                (ledger_id, stream_key, subject_id, ledger_id, expected_stream_key),
                write=True,
            )
        if row is None:
            if (
                expected_stream_key is not None
                and (cur := await self.get_by_subject_id(subject_id)) is not None
            ):
                raise ValueError(
                    f"Cannot activate epoch {stream_key!r}: "
                    f"active stream is {cur.active_stream_key(ledger_id)!r}, "
                    f"expected {expected_stream_key!r}"
                )
            raise PrivacyError(f"Subject {subject_id!r} not found or erased")
        return _pg_row(row)

    async def rename_external_id(
        self, old_external_id: str, new_external_id: str
    ) -> SubjectRecord | None:
        if old_external_id == new_external_id:
            return await self.get_by_external_id(old_external_id)
        pool, sql, unique_err, tbl = await self._ready()
        stmt = sql.SQL(_PG_RENAME).format(tbl=tbl)
        async with pool.connection() as conn:
            try:
                cur = await PostgresLedgerStorage._execute_write(
                    conn, stmt, (new_external_id, old_external_id)
                )
                row = await cur.fetchone()
            except Exception as exc:
                if isinstance(exc, unique_err) or type(exc).__name__ == "UniqueViolation":
                    raise ValueError(
                        f"Subject external_id {new_external_id!r} already exists"
                    ) from exc
                raise
        return _pg_row(row) if row is not None else None

    async def delete_by_external_id(self, external_id: str) -> str | None:
        row = await self._query_one(_PG_DEL_EXT, (external_id,), write=True)
        return str(row[0]) if row is not None else None

    async def delete_by_subject_id(self, subject_id: str) -> bool:
        return (await self._query_one(_PG_DEL_ID, (subject_id,), write=True)) is not None


class MongoSubjectStore:
    """Mutable MongoDB SubjectStore holding identity mappings and wrapped DEKs."""

    def __init__(
        self,
        storage: MongoLedgerStorage | None = None,
        *,
        database: Any = None,
        collection: str = "dapr_ledger_subjects",
        auto_create_indexes: bool = True,
    ) -> None:
        if (storage is None) == (database is None):
            raise ValueError("Specify exactly one of storage or database")
        self._db = storage.database if storage is not None else database
        self.collection_name = validate_identifier(
            collection, field_name="collection", is_ledger_id=True
        )
        self._owns_db = False
        self._auto_create_indexes, self._indexed = auto_create_indexes, False

    @staticmethod
    def grant_role_js(
        role_name: str, *, database: str, collection: str = "dapr_ledger_subjects"
    ) -> str:
        """Return a mongosh script granting find/insert/update/remove only on subjects."""
        if (
            not isinstance(role_name, str)
            or not role_name.strip()
            or any(ord(c) < 0x20 for c in role_name)
        ):
            raise ValueError("role_name must be a non-empty string without control characters")
        db_name = validate_identifier(database, field_name="database")
        col_name = validate_identifier(collection, field_name="collection", is_ledger_id=True)
        role_doc = {
            "role": role_name.strip(),
            "privileges": [
                {
                    "resource": {"db": db_name, "collection": col_name},
                    "actions": ["find", "insert", "update", "remove"],
                }
            ],
            "roles": [],
        }
        return (
            f"db.getSiblingDB({json.dumps(db_name)}).createRole({json.dumps(role_doc, indent=2)});"
        )

    def _collection(self) -> Any:
        col = self._db[self.collection_name]
        if callable(getattr(col, "with_options", None)):
            try:
                from pymongo import ReadPreference

                return col.with_options(read_preference=ReadPreference.PRIMARY)
            except ImportError:
                pass
        return col

    async def close(self) -> None:
        """No-op because MongoDB client lifecycle is owned by the caller."""
        return None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    async def _ready_col(self) -> Any:
        if self._auto_create_indexes and not self._indexed:
            await self.ensure_indexes()
        return self._collection()

    async def ensure_indexes(self) -> None:
        """Create unique indexes on external_id and subject_id."""
        col = self._collection()
        await col.create_index([("external_id", 1)], unique=True)
        await col.create_index([("subject_id", 1)], unique=True)
        self._indexed = True

    async def get_or_create(self, external_id: str, make_record: _MakeRec) -> SubjectRecord:
        col = await self._ready_col()
        dup_err, after = _dup_err_and_after()
        if (existing := await col.find_one({"external_id": external_id})) is not None:
            return _mongo_rec(existing)
        cand = await make_record()
        insert_doc = {
            "subject_id": cand.subject_id,
            "wrapped_dek": cand.wrapped_dek,
            "stream_epochs": [
                {"ledger_id": lid, "stream_key": sk} for lid, sk in cand.stream_epochs.items()
            ],
        }
        try:
            doc = await col.find_one_and_update(
                {"external_id": external_id},
                {"$setOnInsert": insert_doc},
                upsert=True,
                return_document=after,
            )
        except dup_err:
            doc = await col.find_one({"external_id": external_id})
        if doc is None:
            raise PrivacyError(f"Failed to resolve subject {external_id!r}")
        return _mongo_rec(doc)

    async def get_by_external_id(self, external_id: str) -> SubjectRecord | None:
        doc = await (await self._ready_col()).find_one({"external_id": external_id})
        return _mongo_rec(doc) if doc is not None else None

    async def get_by_subject_id(self, subject_id: str) -> SubjectRecord | None:
        doc = await (await self._ready_col()).find_one({"subject_id": subject_id})
        return _mongo_rec(doc) if doc is not None else None

    async def get_many_by_subject_ids(
        self, subject_ids: Collection[str]
    ) -> dict[str, SubjectRecord]:
        if not subject_ids:
            return {}
        col = await self._ready_col()
        docs = await col.find({"subject_id": {"$in": list(set(subject_ids))}}).to_list()
        recs = [_mongo_rec(d) for d in docs]
        return {r.subject_id: r for r in recs}

    async def set_stream_epoch(
        self,
        subject_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        expected_stream_key: str | None = None,
    ) -> SubjectRecord:
        col = await self._ready_col()
        _, after = _dup_err_and_after()
        upd = {"$set": {"stream_epochs.$.stream_key": stream_key}}
        if expected_stream_key is None:
            filt = {"subject_id": subject_id, "stream_epochs.ledger_id": ledger_id}
            doc = await col.find_one_and_update(filt, upd, return_document=after)
            if doc is None:
                doc = await col.find_one_and_update(
                    {"subject_id": subject_id, "stream_epochs.ledger_id": {"$ne": ledger_id}},
                    {
                        "$push": {
                            "stream_epochs": {"ledger_id": ledger_id, "stream_key": stream_key}
                        }
                    },
                    return_document=after,
                )
            if doc is None:
                doc = await col.find_one_and_update(filt, upd, return_document=after)
        else:
            cas_filt: dict[str, Any] = {
                "subject_id": subject_id,
                "stream_epochs": {
                    "$elemMatch": {"ledger_id": ledger_id, "stream_key": expected_stream_key}
                },
            }
            doc = await col.find_one_and_update(cas_filt, upd, return_document=after)
            if doc is None and expected_stream_key == subject_id:
                doc = await col.find_one_and_update(
                    {"subject_id": subject_id, "stream_epochs.ledger_id": {"$ne": ledger_id}},
                    {
                        "$push": {
                            "stream_epochs": {"ledger_id": ledger_id, "stream_key": stream_key}
                        }
                    },
                    return_document=after,
                )
        if doc is None:
            if (
                expected_stream_key is not None
                and (cur := await self.get_by_subject_id(subject_id)) is not None
            ):
                raise ValueError(
                    f"Cannot activate epoch {stream_key!r}: "
                    f"active stream is {cur.active_stream_key(ledger_id)!r}, "
                    f"expected {expected_stream_key!r}"
                )
            raise PrivacyError(f"Subject {subject_id!r} not found or erased")
        return _mongo_rec(doc)

    async def rename_external_id(
        self, old_external_id: str, new_external_id: str
    ) -> SubjectRecord | None:
        if old_external_id == new_external_id:
            return await self.get_by_external_id(old_external_id)
        col = await self._ready_col()
        dup_err, after = _dup_err_and_after()
        try:
            doc = await col.find_one_and_update(
                {"external_id": old_external_id},
                {"$set": {"external_id": new_external_id}},
                return_document=after,
            )
        except dup_err as exc:
            raise ValueError(f"Subject external_id {new_external_id!r} already exists") from exc
        return _mongo_rec(doc) if doc is not None else None

    async def delete_by_external_id(self, external_id: str) -> str | None:
        doc = await (await self._ready_col()).find_one_and_delete({"external_id": external_id})
        return str(doc["subject_id"]) if doc is not None else None

    async def delete_by_subject_id(self, subject_id: str) -> bool:
        res = await (await self._ready_col()).delete_one({"subject_id": subject_id})
        return bool(res.deleted_count > 0)


class DaprStateSubjectStore(DaprClientMixin):
    """Transactional Dapr State Store SubjectStore partitioned under `{prefix}:subjects`."""

    def __init__(
        self,
        storage: DaprStateLedgerStorage | None = None,
        *,
        store_name: str = "statestore",
        dapr_http_url: str | None = None,
        api_token: ApiTokenArg = ENV_API_TOKEN,
        key_prefix: str = DEFAULT_KEY_PREFIX,
        timeout_seconds: float = 5.0,
        client: httpx2.AsyncClient | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
        http: DaprHttpClient | None = None,
    ) -> None:
        if storage is not None:
            if any(x is not None for x in (dapr_http_url, client, transport, http)):
                raise ValueError(
                    "Pass either storage or dapr_http_url/client/transport/http, not both"
                )
            self.store_name, self.key_prefix = storage.store_name, storage.key_prefix
            self._init_dapr_client(http=storage.http_client)
        else:
            self.store_name, self.key_prefix = store_name, key_prefix
            self._init_dapr_client(
                dapr_http_url=dapr_http_url,
                api_token=api_token,
                timeout_seconds=timeout_seconds,
                client=client,
                transport=transport,
                http=http,
            )
        self._meta = {"partitionKey": f"{self.key_prefix}:subjects"}

    def _ext_key(self, external_id: str) -> str:
        digest = hashlib.sha256(external_id.encode("utf-8")).hexdigest()
        return f"{self.key_prefix}:subject-ext:{digest}"

    def _id_key(self, subject_id: str) -> str:
        return f"{self.key_prefix}:subject-id:{subject_id}"

    async def _get(self, key: str) -> tuple[Any | None, str | None]:
        return await self._http.state_get(self.store_name, key, metadata=self._meta)

    async def ensure_indexes(self) -> None:
        """No-op because Dapr state stores do not require index setup."""
        return None

    async def get_or_create(self, external_id: str, make_record: _MakeRec) -> SubjectRecord:
        if (existing := await self.get_by_external_id(external_id)) is not None:
            return existing
        cand = await make_record()
        ops = [
            _upsert_op(self._ext_key(external_id), {"subject_id": cand.subject_id}),
            _upsert_op(self._id_key(cand.subject_id), _enc_dapr(external_id, cand)),
        ]
        try:
            await self._http.state_transaction(self.store_name, ops, metadata=self._meta)
        except PreconditionFailedError:
            if (winner := await self.get_by_external_id(external_id)) is None:
                raise PrivacyError(f"Failed to resolve subject {external_id!r}") from None
            return winner
        return SubjectRecord(cand.subject_id, external_id, cand.wrapped_dek, cand.stream_epochs)

    async def get_by_external_id(self, external_id: str) -> SubjectRecord | None:
        ext_val, _ = await self._get(self._ext_key(external_id))
        if ext_val is None:
            return None
        if not isinstance(ext_val, Mapping) or not isinstance(
            sid := ext_val.get("subject_id"), str
        ):
            raise PrivacyError(f"Corrupted subject index for {external_id!r}")
        return await self.get_by_subject_id(sid)

    async def get_by_subject_id(self, subject_id: str) -> SubjectRecord | None:
        id_val, _ = await self._get(self._id_key(subject_id))
        return _dec_dapr(subject_id, id_val) if id_val is not None else None

    async def get_many_by_subject_ids(
        self, subject_ids: Collection[str]
    ) -> dict[str, SubjectRecord]:
        if not subject_ids:
            return {}
        unique_ids = list(set(subject_ids))
        keys = [self._id_key(sid) for sid in unique_ids]
        fetched = await self._http.state_bulk_get(self.store_name, keys, metadata=self._meta)
        return {
            sid: _dec_dapr(sid, raw)
            for sid, key in zip(unique_ids, keys, strict=True)
            if (raw := fetched.get(key)) is not None
        }

    async def set_stream_epoch(
        self,
        subject_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        expected_stream_key: str | None = None,
    ) -> SubjectRecord:
        id_key = self._id_key(subject_id)
        for attempt in range(_MAX_CAS_ATTEMPTS):
            raw, etag = await self._get(id_key)
            if raw is None:
                raise PrivacyError(f"Subject {subject_id!r} not found or erased")
            active = (raw.get("stream_epochs") or {}).get(ledger_id, subject_id)
            if expected_stream_key is not None and active != expected_stream_key:
                raise ValueError(
                    f"Cannot activate epoch {stream_key!r}: "
                    f"active stream is {active!r}, expected {expected_stream_key!r}"
                )
            updated = {
                **raw,
                "stream_epochs": {**(raw.get("stream_epochs") or {}), ledger_id: stream_key},
            }
            try:
                await self._http.state_save(
                    self.store_name, [first_write_item(id_key, updated, etag)], metadata=self._meta
                )
                return _dec_dapr(subject_id, updated)
            except PreconditionFailedError:
                if attempt == _MAX_CAS_ATTEMPTS - 1:
                    raise
        raise PrivacyError(f"Subject {subject_id!r} update exhausted retries")  # pragma: no cover

    async def rename_external_id(
        self, old_external_id: str, new_external_id: str
    ) -> SubjectRecord | None:
        if old_external_id == new_external_id:
            return await self.get_by_external_id(old_external_id)
        old_key, new_key = self._ext_key(old_external_id), self._ext_key(new_external_id)
        old_val, old_etag = await self._get(old_key)
        if old_val is None:
            return None
        if (await self._get(new_key))[0] is not None:
            raise ValueError(f"Subject external_id {new_external_id!r} already exists")
        sid = str(old_val["subject_id"])
        id_key = self._id_key(sid)
        id_val, id_etag = await self._get(id_key)
        if id_val is None:
            return None
        updated = {**id_val, "external_id": new_external_id}
        ops = [
            _delete_op(old_key, old_etag),
            _upsert_op(new_key, {"subject_id": sid}),
            _upsert_op(id_key, updated, id_etag),
        ]
        try:
            await self._http.state_transaction(self.store_name, ops, metadata=self._meta)
        except PreconditionFailedError as exc:
            if (await self._get(new_key))[0] is not None:
                raise ValueError(f"Subject external_id {new_external_id!r} already exists") from exc
            raise
        return _dec_dapr(sid, updated)

    async def delete_by_external_id(self, external_id: str) -> str | None:
        ext_key = self._ext_key(external_id)
        for attempt in range(_MAX_CAS_ATTEMPTS):
            ext_val, ext_etag = await self._get(ext_key)
            if ext_val is None:
                return None
            if not isinstance(ext_val, Mapping) or not isinstance(
                sid := ext_val.get("subject_id"), str
            ):
                raise PrivacyError(f"Corrupted subject index for {external_id!r}")
            id_key = self._id_key(sid)
            id_val, id_etag = await self._get(id_key)
            ops = [_delete_op(ext_key, ext_etag)]
            if isinstance(id_val, Mapping) and id_val.get("external_id") == external_id:
                ops.append(_delete_op(id_key, id_etag))
            try:
                await self._http.state_transaction(self.store_name, ops, metadata=self._meta)
                return sid
            except PreconditionFailedError as exc:
                if attempt == _MAX_CAS_ATTEMPTS - 1:
                    raise StorageUnavailableError(
                        f"Subject {external_id!r} delete exhausted CAS retries"
                    ) from exc
        raise StorageUnavailableError(  # pragma: no cover
            f"Subject {external_id!r} delete exhausted CAS retries"
        )

    async def delete_by_subject_id(self, subject_id: str) -> bool:
        id_key = self._id_key(subject_id)
        for attempt in range(_MAX_CAS_ATTEMPTS):
            id_val, id_etag = await self._get(id_key)
            if id_val is None:
                return False
            if not isinstance(id_val, Mapping) or not isinstance(
                ext_id := id_val.get("external_id"), str
            ):
                raise PrivacyError(f"Corrupted subject record for {subject_id!r}")
            ext_key = self._ext_key(ext_id)
            ext_val, ext_etag = await self._get(ext_key)
            ops = [_delete_op(id_key, id_etag)]
            if isinstance(ext_val, Mapping) and ext_val.get("subject_id") == subject_id:
                ops.insert(0, _delete_op(ext_key, ext_etag))
            try:
                await self._http.state_transaction(self.store_name, ops, metadata=self._meta)
                return True
            except PreconditionFailedError as exc:
                if attempt == _MAX_CAS_ATTEMPTS - 1:
                    raise StorageUnavailableError(
                        f"Subject {subject_id!r} delete exhausted CAS retries"
                    ) from exc
        raise StorageUnavailableError(  # pragma: no cover
            f"Subject {subject_id!r} delete exhausted CAS retries"
        )


def create_subject_store(
    storage: LedgerStorage,
    *,
    cache_ttl_seconds: float | None = None,
    cache_max_entries: int = 10_000,
    **kwargs: Any,
) -> SubjectStore:
    """Create a SubjectStore matching the given LedgerStorage backend."""
    store: SubjectStore
    if isinstance(storage, PostgresLedgerStorage):
        store = PostgresSubjectStore(storage, **kwargs)
    elif isinstance(storage, MongoLedgerStorage):
        store = MongoSubjectStore(storage, **kwargs)
    elif isinstance(storage, DaprStateLedgerStorage):
        store = DaprStateSubjectStore(storage, **kwargs)
    elif isinstance(storage, InMemoryLedgerStorage):
        store = InMemorySubjectStore()
    else:
        raise TypeError(f"Unsupported LedgerStorage type: {type(storage).__name__}")
    if cache_ttl_seconds is not None:
        return CachingSubjectStore(
            store, ttl_seconds=cache_ttl_seconds, max_entries=cache_max_entries
        )
    return store


def create_privacy_manager(
    storage: LedgerStorage,
    *,
    key_wrapper: KeyWrapper,
    cache_ttl_seconds: float | None = None,
    cache_max_entries: int = 10_000,
    **kwargs: Any,
) -> PrivacyManager:
    """Create a PrivacyManager backed by a SubjectStore matching the LedgerStorage backend."""
    return PrivacyManager(
        create_subject_store(
            storage,
            cache_ttl_seconds=cache_ttl_seconds,
            cache_max_entries=cache_max_entries,
            **kwargs,
        ),
        key_wrapper=key_wrapper,
    )
