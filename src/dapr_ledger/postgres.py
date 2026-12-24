from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import Callable, Collection, Sequence
from types import TracebackType
from typing import Any, Self

from dapr_ledger._internal import validate_pos_int
from dapr_ledger.errors import ConcurrentWriteError
from dapr_ledger.models import StoredLedgerEntry, StreamSnapshot, validate_identifier
from dapr_ledger.storage import (
    LedgerStorage,
    PublishCursor,
    StoredEntry,
    deserialize_stored_entry,
    deserialize_stream_snapshot,
    normalize_published_versions,
    resolve_unpublished_filter,
    validate_append_continuity,
    validate_lease_request,
)

_PG_IDENT_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,62}\Z")

_ENTRY_COLUMNS = (
    "app_id",
    "ledger_id",
    "ledger_module_version",
    "stream_key",
    "version",
    "schema_version",
    "allow_chain_reset",
    "actor",
    "notes",
    "timestamp",
    "prev_hash",
    "payload",
    "entry_hash",
    "key_id",
    "algorithm",
    "signature",
)


def _validate_pg_ident(value: str, *, label: str) -> str:
    if not isinstance(value, str) or not _PG_IDENT_RE.fullmatch(value):
        raise ValueError(
            f"Invalid PostgreSQL {label} {value!r}: must match [A-Za-z_][A-Za-z0-9_]{{0,62}}"
        )
    return value


def _require_psycopg() -> tuple[Any, Any, Any]:
    try:
        from psycopg import sql
        from psycopg.errors import UniqueViolation
        from psycopg_pool import AsyncConnectionPool
    except ImportError as exc:
        raise ImportError(
            'PostgresLedgerStorage requires the "postgres" extra: '
            'pip install "dapr-ledger[postgres]"'
        ) from exc
    return sql, UniqueViolation, AsyncConnectionPool


def _row_to_stored_entry(row: tuple[Any, ...]) -> StoredEntry:
    data = dict(zip(_ENTRY_COLUMNS, row, strict=True))
    if isinstance(data.get("payload"), str):
        try:
            data["payload"] = json.loads(data["payload"])
        except ValueError:
            pass
    return deserialize_stored_entry(data)


class PostgresLedgerStorage(LedgerStorage):
    """Transactional PostgreSQL LedgerStorage with immutable entries and two-head cursors.

    Persists immutable entries in `{schema}.{table_prefix}_entries` and snapshots in
    `{schema}.{table_prefix}_snapshots` (`SELECT, INSERT`-only). Per-stream write heads live
    in `{schema}.{table_prefix}_stream_heads` and publisher watermarks/leases live in
    `{schema}.{table_prefix}_pub_cursors` (`SELECT, INSERT, UPDATE`; no `DELETE`).
    """

    def __init__(
        self,
        conninfo: str | None = None,
        *,
        pool: Any = None,
        schema: str = "public",
        table_prefix: str = "dapr_ledger",
        auto_create_tables: bool = True,
        min_size: int = 1,
        max_size: int = 10,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if pool is None and (not conninfo or not conninfo.strip()):
            raise ValueError("Either conninfo or pool is required")
        if min_size < 1 or max_size < min_size:
            raise ValueError("Pool sizes must satisfy 1 <= min_size <= max_size")
        self.schema = _validate_pg_ident(schema, label="schema")
        self.table_prefix = _validate_pg_ident(table_prefix, label="table_prefix")
        self.entries_table = _validate_pg_ident(f"{self.table_prefix}_entries", label="table_name")
        self.heads_table = _validate_pg_ident(
            f"{self.table_prefix}_stream_heads", label="table_name"
        )
        self.cursors_table = _validate_pg_ident(
            f"{self.table_prefix}_pub_cursors", label="table_name"
        )
        self.snapshots_table = _validate_pg_ident(
            f"{self.table_prefix}_snapshots", label="table_name"
        )
        self.index_name = _validate_pg_ident(
            f"{self.table_prefix}_entries_stream_idx", label="index_name"
        )
        self._conninfo = conninfo.strip() if conninfo else None
        self._min_size = min_size
        self._max_size = max_size
        self._pool = pool
        self._owns_pool = pool is None
        self._pool_opened = pool is not None
        self._pool_lock = asyncio.Lock()
        self._auto_create_tables = auto_create_tables
        self._clock = clock
        self._tables_ensured = False
        self._initialized_ledgers: set[str] = set()

    @staticmethod
    def schema_ddl(*, schema: str = "public", table_prefix: str = "dapr_ledger") -> str:
        """Return idempotent DDL creating entries, stream_heads, pub_cursors, and snapshots."""
        sch = _validate_pg_ident(schema, label="schema")
        pfx = _validate_pg_ident(table_prefix, label="table_prefix")
        entries = _validate_pg_ident(f"{pfx}_entries", label="table_name")
        heads = _validate_pg_ident(f"{pfx}_stream_heads", label="table_name")
        cursors = _validate_pg_ident(f"{pfx}_pub_cursors", label="table_name")
        snapshots = _validate_pg_ident(f"{pfx}_snapshots", label="table_name")
        idx = _validate_pg_ident(f"{pfx}_entries_stream_idx", label="index_name")
        return (
            f'CREATE TABLE IF NOT EXISTS "{sch}"."{entries}" (\n'
            "  ledger_id TEXT NOT NULL,\n"
            "  stream_key TEXT NOT NULL,\n"
            "  version INTEGER NOT NULL CHECK (version >= 1),\n"
            "  schema_version INTEGER NOT NULL DEFAULT 0 CHECK (schema_version >= 0),\n"
            "  allow_chain_reset BOOLEAN NOT NULL DEFAULT FALSE,\n"
            "  app_id TEXT NOT NULL,\n"
            "  ledger_module_version TEXT NOT NULL,\n"
            "  actor TEXT NOT NULL,\n"
            "  notes TEXT NOT NULL,\n"
            "  timestamp TEXT NOT NULL,\n"
            "  prev_hash TEXT,\n"
            "  payload JSONB NOT NULL,\n"
            "  entry_hash TEXT NOT NULL,\n"
            "  key_id TEXT NOT NULL,\n"
            "  algorithm TEXT NOT NULL,\n"
            "  signature TEXT NOT NULL,\n"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),\n"
            "  PRIMARY KEY (ledger_id, stream_key, version)\n"
            ");\n"
            f'CREATE INDEX IF NOT EXISTS "{idx}" '
            f'ON "{sch}"."{entries}" (ledger_id, stream_key, version DESC);\n'
            f'CREATE TABLE IF NOT EXISTS "{sch}"."{heads}" (\n'
            "  ledger_id TEXT NOT NULL,\n"
            "  stream_key TEXT NOT NULL,\n"
            "  head_version INTEGER NOT NULL CHECK (head_version >= 1),\n"
            "  head_hash TEXT NOT NULL,\n"
            "  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),\n"
            "  PRIMARY KEY (ledger_id, stream_key)\n"
            ");\n"
            f'CREATE TABLE IF NOT EXISTS "{sch}"."{cursors}" (\n'
            "  ledger_id TEXT NOT NULL,\n"
            "  stream_key TEXT NOT NULL,\n"
            "  published_through INTEGER NOT NULL DEFAULT 0 CHECK (published_through >= 0),\n"
            "  extra JSONB NOT NULL DEFAULT '[]'::jsonb,\n"
            "  lease_owner TEXT,\n"
            "  lease_expires_at DOUBLE PRECISION,\n"
            "  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),\n"
            "  PRIMARY KEY (ledger_id, stream_key)\n"
            ");\n"
            f'CREATE TABLE IF NOT EXISTS "{sch}"."{snapshots}" (\n'
            "  ledger_id TEXT NOT NULL,\n"
            "  stream_key TEXT NOT NULL,\n"
            "  version INTEGER NOT NULL CHECK (version >= 1),\n"
            "  snapshot JSONB NOT NULL,\n"
            "  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),\n"
            "  PRIMARY KEY (ledger_id, stream_key, version)\n"
            ");"
        )

    @staticmethod
    def grant_append_only_role_sql(
        role_name: str, *, schema: str = "public", table_prefix: str = "dapr_ledger"
    ) -> str:
        """Grant SELECT/INSERT on immutable audit tables and SELECT/INSERT/UPDATE on heads."""
        role = _validate_pg_ident(role_name, label="role_name")
        sch = _validate_pg_ident(schema, label="schema")
        pfx = _validate_pg_ident(table_prefix, label="table_prefix")
        entries = _validate_pg_ident(f"{pfx}_entries", label="table_name")
        heads = _validate_pg_ident(f"{pfx}_stream_heads", label="table_name")
        cursors = _validate_pg_ident(f"{pfx}_pub_cursors", label="table_name")
        snapshots = _validate_pg_ident(f"{pfx}_snapshots", label="table_name")
        audit_tables = f'"{sch}"."{entries}", "{sch}"."{snapshots}"'
        state_tables = f'"{sch}"."{heads}", "{sch}"."{cursors}"'
        return (
            f'GRANT USAGE ON SCHEMA "{sch}" TO "{role}";\n'
            f'REVOKE ALL ON TABLE {audit_tables}, {state_tables} FROM "{role}";\n'
            f'GRANT SELECT, INSERT ON TABLE {audit_tables} TO "{role}";\n'
            f'GRANT SELECT, INSERT, UPDATE ON TABLE {state_tables} TO "{role}";'
        )

    async def _get_pool(self) -> Any:
        if self._pool is not None and self._pool_opened:
            return self._pool
        async with self._pool_lock:
            if self._pool is None:
                _, _, AsyncConnectionPool = _require_psycopg()
                self._pool = AsyncConnectionPool(
                    conninfo=self._conninfo,
                    min_size=self._min_size,
                    max_size=self._max_size,
                    open=False,
                )
            if not self._pool_opened:
                try:
                    await self._pool.open(wait=True)
                except BaseException:
                    if self._owns_pool:
                        pool = self._pool
                        self._pool = None
                        await pool.close()
                    raise
                self._pool_opened = True
            return self._pool

    async def close(self) -> None:
        """Close the internally owned connection pool, leaving any injected pool open."""
        async with self._pool_lock:
            if self._owns_pool and self._pool is not None:
                pool = self._pool
                self._pool = None
                self._pool_opened = False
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

    def _tbl(self, sql: Any, table_name: str) -> Any:
        return sql.Identifier(self.schema, table_name)

    async def ensure_indexes(self, ledger_id: str) -> None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        if self._auto_create_tables and not self._tables_ensured:
            pool = await self._get_pool()
            ddl = self.schema_ddl(schema=self.schema, table_prefix=self.table_prefix)
            async with pool.connection() as conn:
                async with conn.transaction():
                    await conn.execute(ddl)
            self._tables_ensured = True
        self._initialized_ledgers.add(ledger_id)

    async def append_entry(self, ledger_id: str, record: StoredLedgerEntry) -> StoredLedgerEntry:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(record.stream_key, field_name="stream_key")
        sql, UniqueViolation, _ = _require_psycopg()

        if self._auto_create_tables and ledger_id not in self._initialized_ledgers:
            await self.ensure_indexes(ledger_id)

        entries_tbl = self._tbl(sql, self.entries_table)
        heads_tbl = self._tbl(sql, self.heads_table)
        select_head = sql.SQL(
            "SELECT version, entry_hash FROM {tbl} "
            "WHERE ledger_id = %s AND stream_key = %s "
            "ORDER BY version DESC LIMIT 1"
        ).format(tbl=entries_tbl)
        insert_entry = sql.SQL(
            "INSERT INTO {tbl} ("
            "ledger_id, stream_key, version, schema_version, allow_chain_reset, "
            "app_id, ledger_module_version, "
            "actor, notes, timestamp, prev_hash, payload, entry_hash, key_id, algorithm, signature"
            ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s)"
        ).format(tbl=entries_tbl)
        upsert_head = sql.SQL(
            "INSERT INTO {heads} (ledger_id, stream_key, head_version, head_hash) "
            "VALUES (%s, %s, %s, %s) "
            "ON CONFLICT (ledger_id, stream_key) DO UPDATE "
            "SET head_version = GREATEST({heads}.head_version, EXCLUDED.head_version), "
            "head_hash = CASE WHEN EXCLUDED.head_version >= {heads}.head_version "
            "THEN EXCLUDED.head_hash ELSE {heads}.head_hash END, "
            "updated_at = NOW()"
        ).format(heads=heads_tbl)

        pool = await self._get_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                await conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                    (f"{self.schema}/{self.table_prefix}/{ledger_id}/{stream_key}",),
                )
                cur = await conn.execute(select_head, (ledger_id, stream_key))
                latest = await cur.fetchone()
                current_head = None if latest is None else (latest[0], latest[1])
                validate_append_continuity(stream_key, record, current_head)

                try:
                    await conn.execute(
                        insert_entry,
                        (
                            ledger_id,
                            stream_key,
                            record.version,
                            record.schema_version,
                            record.allow_chain_reset,
                            record.app_id,
                            record.ledger_module_version,
                            record.actor,
                            record.notes,
                            record.timestamp,
                            record.prev_hash,
                            json.dumps(record.payload),
                            record.entry_hash,
                            record.key_id,
                            record.algorithm,
                            record.signature,
                        ),
                    )
                except Exception as exc:
                    if isinstance(exc, UniqueViolation) or type(exc).__name__ == "UniqueViolation":
                        raise ConcurrentWriteError(
                            f"Concurrent update detected for stream {stream_key!r}; retry."
                        ) from exc
                    raise
                await conn.execute(
                    upsert_head, (ledger_id, stream_key, record.version, record.entry_hash)
                )
        return record

    async def mark_published(
        self, ledger_id: str, stream_key: str, versions: int | Sequence[int]
    ) -> None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(stream_key, field_name="stream_key")
        done_vers = normalize_published_versions(versions)
        if not done_vers:
            return
        sql, _, _ = _require_psycopg()
        cursors_tbl = self._tbl(sql, self.cursors_table)
        ensure_row = sql.SQL(
            "INSERT INTO {cur} (ledger_id, stream_key) VALUES (%s, %s) "
            "ON CONFLICT (ledger_id, stream_key) DO NOTHING"
        ).format(cur=cursors_tbl)
        lock_row = sql.SQL(
            "SELECT published_through, extra FROM {cur} "
            "WHERE ledger_id = %s AND stream_key = %s FOR UPDATE"
        ).format(cur=cursors_tbl)
        update_row = sql.SQL(
            "UPDATE {cur} SET published_through = %s, extra = %s::jsonb, updated_at = NOW() "
            "WHERE ledger_id = %s AND stream_key = %s"
        ).format(cur=cursors_tbl)
        pool = await self._get_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                await conn.execute(ensure_row, (ledger_id, stream_key))
                cur = await conn.execute(lock_row, (ledger_id, stream_key))
                row = await cur.fetchone()
                updated = PublishCursor.from_fields(row[0], row[1]).advance(done_vers)
                if updated is not None:
                    await conn.execute(
                        update_row,
                        (
                            updated.published_through,
                            json.dumps(sorted(updated.extra)),
                            ledger_id,
                            stream_key,
                        ),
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
        sql, _, _ = _require_psycopg()
        cursors_tbl = self._tbl(sql, self.cursors_table)
        stmt = sql.SQL(
            "INSERT INTO {cur} (ledger_id, stream_key, lease_owner, lease_expires_at) "
            "VALUES (%s, %s, %s, %s) "
            "ON CONFLICT (ledger_id, stream_key) DO UPDATE "
            "SET lease_owner = EXCLUDED.lease_owner, "
            "lease_expires_at = EXCLUDED.lease_expires_at, updated_at = NOW() "
            "WHERE {cur}.lease_owner IS NULL "
            "OR {cur}.lease_owner = EXCLUDED.lease_owner "
            "OR {cur}.lease_expires_at IS NULL "
            "OR {cur}.lease_expires_at <= %s "
            "RETURNING lease_owner"
        ).format(cur=cursors_tbl)
        pool = await self._get_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                cur = await conn.execute(
                    stmt, (ledger_id, stream_key, owner, now + ttl_seconds, now)
                )
                row = await cur.fetchone()
        return row is not None

    def _select_entries(self, sql: Any) -> Any:
        return sql.SQL(
            "SELECT e.app_id, e.ledger_id, e.ledger_module_version, e.stream_key, "
            "e.version, e.schema_version, e.allow_chain_reset, e.actor, e.notes, "
            "e.timestamp, e.prev_hash, e.payload, "
            "e.entry_hash, e.key_id, e.algorithm, e.signature FROM {entries} e "
        ).format(entries=self._tbl(sql, self.entries_table))

    async def list_unpublished(
        self,
        ledger_id: str,
        *,
        limit: int | None = None,
        stream_keys: Sequence[str] | None = None,
        exclude_streams: Collection[str] | None = None,
    ) -> list[StoredEntry]:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        included, excluded = resolve_unpublished_filter(
            limit=limit, stream_keys=stream_keys, exclude_streams=exclude_streams
        )
        clauses = ["WHERE h.ledger_id = %s AND h.head_version > COALESCE(c.published_through, 0)"]
        params: list[Any] = [ledger_id]
        if included is not None:
            if not included:
                return []
            clauses.append("AND h.stream_key = ANY(%s)")
            params.append(included)
        elif excluded:
            clauses.append("AND NOT (h.stream_key = ANY(%s))")
            params.append(sorted(excluded))
        sql, _, _ = _require_psycopg()
        cols = sql.SQL(", ").join(sql.Identifier("e", c) for c in _ENTRY_COLUMNS)
        behind_cte = sql.SQL(
            "WITH behind AS ("
            "SELECT h.stream_key, "
            "COALESCE(c.published_through, 0) AS pt, "
            "CASE WHEN jsonb_typeof(c.extra) = 'array' THEN c.extra ELSE '[]'::jsonb END AS extra "
            "FROM {heads} h LEFT JOIN {cur} c "
            "ON c.ledger_id = h.ledger_id AND c.stream_key = h.stream_key "
        ).format(
            heads=self._tbl(sql, self.heads_table),
            cur=self._tbl(sql, self.cursors_table),
        ) + sql.SQL(" ".join(clauses) + ")")
        if limit is not None:
            query = behind_cte + sql.SQL(
                ", ranked AS ("
                "SELECT {cols}, "
                "ROW_NUMBER() OVER (PARTITION BY e.stream_key ORDER BY e.version ASC) AS rn "
                "FROM behind b "
                "JOIN {entries} e ON e.ledger_id = %s AND e.stream_key = b.stream_key "
                "AND e.version > b.pt "
                "WHERE NOT (b.extra @> to_jsonb(e.version))"
                ") SELECT {out_cols} FROM ranked ORDER BY rn ASC, stream_key ASC LIMIT %s"
            ).format(
                cols=cols,
                out_cols=sql.SQL(", ").join(sql.Identifier(c) for c in _ENTRY_COLUMNS),
                entries=self._tbl(sql, self.entries_table),
            )
            params.extend([ledger_id, limit])
        else:
            query = behind_cte + sql.SQL(
                " SELECT {cols} FROM behind b "
                "JOIN {entries} e ON e.ledger_id = %s AND e.stream_key = b.stream_key "
                "AND e.version > b.pt "
                "WHERE NOT (b.extra @> to_jsonb(e.version)) "
                "ORDER BY e.stream_key ASC, e.version ASC"
            ).format(cols=cols, entries=self._tbl(sql, self.entries_table))
            params.append(ledger_id)
        pool = await self._get_pool()
        async with pool.connection() as conn:
            cur = await conn.execute(query, tuple(params))
            rows = await cur.fetchall()
        return [_row_to_stored_entry(r) for r in rows]

    async def get_latest(self, ledger_id: str, stream_key: str) -> StoredEntry | None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(stream_key, field_name="stream_key")
        sql, _, _ = _require_psycopg()
        query = self._select_entries(sql) + sql.SQL(
            "WHERE e.ledger_id = %s AND e.stream_key = %s ORDER BY e.version DESC LIMIT 1"
        )
        pool = await self._get_pool()
        async with pool.connection() as conn:
            cur = await conn.execute(query, (ledger_id, stream_key))
            row = await cur.fetchone()
        return _row_to_stored_entry(row) if row is not None else None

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
        if max_version is not None and max_version < min_version:
            return []
        sql, _, _ = _require_psycopg()
        clauses = ["WHERE e.ledger_id = %s AND e.stream_key = %s"]
        params: list[Any] = [ledger_id, stream_key]
        if min_version > 1:
            clauses.append("AND e.version >= %s")
            params.append(min_version)
        if max_version is not None:
            clauses.append("AND e.version <= %s")
            params.append(max_version)
        clauses.append("ORDER BY e.version ASC")
        if limit is not None:
            clauses.append("LIMIT %s")
            params.append(limit)
        query = self._select_entries(sql) + sql.SQL(" ".join(clauses))
        pool = await self._get_pool()
        async with pool.connection() as conn:
            cur = await conn.execute(query, tuple(params))
            rows = await cur.fetchall()
        return [_row_to_stored_entry(r) for r in rows]

    async def put_snapshot(self, ledger_id: str, snapshot: StreamSnapshot) -> None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(snapshot.snapshot.stream_key, field_name="stream_key")
        if snapshot.snapshot.ledger_id != ledger_id:
            raise ValueError(f"Snapshot ledger_id {snapshot.snapshot.ledger_id!r} != {ledger_id!r}")
        sql, _, _ = _require_psycopg()
        if self._auto_create_tables and ledger_id not in self._initialized_ledgers:
            await self.ensure_indexes(ledger_id)
        stmt = sql.SQL(
            "INSERT INTO {snaps} (ledger_id, stream_key, version, snapshot) "
            "VALUES (%s, %s, %s, %s::jsonb) "
            "ON CONFLICT (ledger_id, stream_key, version) DO NOTHING"
        ).format(snaps=self._tbl(sql, self.snapshots_table))
        pool = await self._get_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                await conn.execute(
                    stmt,
                    (ledger_id, stream_key, snapshot.snapshot.version, snapshot.model_dump_json()),
                )

    async def get_latest_snapshot(self, ledger_id: str, stream_key: str) -> StreamSnapshot | None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(stream_key, field_name="stream_key")
        sql, _, _ = _require_psycopg()
        query = sql.SQL(
            "SELECT version, snapshot FROM {snaps} "
            "WHERE ledger_id = %s AND stream_key = %s "
            "ORDER BY version DESC LIMIT 1"
        ).format(snaps=self._tbl(sql, self.snapshots_table))
        pool = await self._get_pool()
        async with pool.connection() as conn:
            cur = await conn.execute(query, (ledger_id, stream_key))
            row = await cur.fetchone()
        if row is None:
            return None
        return deserialize_stream_snapshot(
            row[1], ledger_id=ledger_id, stream_key=stream_key, expected_version=row[0]
        )

    async def list_stream_keys(self, ledger_id: str) -> list[str]:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        sql, _, _ = _require_psycopg()
        query = sql.SQL(
            "SELECT DISTINCT stream_key FROM {entries} WHERE ledger_id = %s ORDER BY stream_key ASC"
        ).format(entries=self._tbl(sql, self.entries_table))
        pool = await self._get_pool()
        async with pool.connection() as conn:
            cur = await conn.execute(query, (ledger_id,))
            rows = await cur.fetchall()
        return [str(r[0]) for r in rows]
