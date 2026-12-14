from __future__ import annotations

import asyncio
import json
import re
from types import TracebackType
from typing import Any, Self

from pydantic import ValidationError

from dapr_ledger.errors import ConcurrentWriteError, LedgerTamperedError
from dapr_ledger.models import StoredLedgerEntry, StreamSnapshot, validate_identifier
from dapr_ledger.storage import StoredEntry, deserialize_stored_entry

_PG_IDENT_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,62}\Z")

_ENTRY_COLUMNS = (
    "app_id",
    "ledger_id",
    "ledger_module_version",
    "stream_key",
    "version",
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


class PostgresLedgerStorage:
    """Transactional append-only PostgreSQL LedgerStorage adapter (`SELECT, INSERT`-only capable).

    Persists entries in `{schema}.{table_prefix}_entries`, publication state in
    `{schema}.{table_prefix}_published`, and stream snapshots in `{schema}.{table_prefix}_snapshots`
    using pure `INSERT` statements (no `UPDATE` or `DELETE`), allowing the runtime database role
    to hold only `SELECT` and `INSERT` privileges.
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
    ) -> None:
        if pool is None and (not conninfo or not conninfo.strip()):
            raise ValueError("Either conninfo or pool is required")
        if min_size < 1 or max_size < min_size:
            raise ValueError("Pool sizes must satisfy 1 <= min_size <= max_size")
        self.schema = _validate_pg_ident(schema, label="schema")
        self.table_prefix = _validate_pg_ident(table_prefix, label="table_prefix")
        self.entries_table = _validate_pg_ident(f"{self.table_prefix}_entries", label="table_name")
        self.published_table = _validate_pg_ident(
            f"{self.table_prefix}_published", label="table_name"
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
        self._tables_ensured = False
        self._initialized_ledgers: set[str] = set()

    @staticmethod
    def schema_ddl(*, schema: str = "public", table_prefix: str = "dapr_ledger") -> str:
        """Return idempotent DDL creating the append-only entries and published tables."""
        sch = _validate_pg_ident(schema, label="schema")
        pfx = _validate_pg_ident(table_prefix, label="table_prefix")
        entries = _validate_pg_ident(f"{pfx}_entries", label="table_name")
        published = _validate_pg_ident(f"{pfx}_published", label="table_name")
        snapshots = _validate_pg_ident(f"{pfx}_snapshots", label="table_name")
        idx = _validate_pg_ident(f"{pfx}_entries_stream_idx", label="index_name")
        return (
            f'CREATE TABLE IF NOT EXISTS "{sch}"."{entries}" (\n'
            "  ledger_id TEXT NOT NULL,\n"
            "  stream_key TEXT NOT NULL,\n"
            "  version INTEGER NOT NULL CHECK (version >= 1),\n"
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
            f'CREATE TABLE IF NOT EXISTS "{sch}"."{published}" (\n'
            "  ledger_id TEXT NOT NULL,\n"
            "  stream_key TEXT NOT NULL,\n"
            "  version INTEGER NOT NULL,\n"
            "  published_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),\n"
            "  PRIMARY KEY (ledger_id, stream_key, version),\n"
            "  FOREIGN KEY (ledger_id, stream_key, version)\n"
            f'    REFERENCES "{sch}"."{entries}" (ledger_id, stream_key, version)\n'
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
        """Return SQL granting only SELECT and INSERT (no UPDATE/DELETE) to `role_name`."""
        role = _validate_pg_ident(role_name, label="role_name")
        sch = _validate_pg_ident(schema, label="schema")
        pfx = _validate_pg_ident(table_prefix, label="table_prefix")
        entries = _validate_pg_ident(f"{pfx}_entries", label="table_name")
        published = _validate_pg_ident(f"{pfx}_published", label="table_name")
        snapshots = _validate_pg_ident(f"{pfx}_snapshots", label="table_name")
        tables = f'"{sch}"."{entries}", "{sch}"."{published}", "{sch}"."{snapshots}"'
        return (
            f'GRANT USAGE ON SCHEMA "{sch}" TO "{role}";\n'
            f'REVOKE ALL ON TABLE {tables} FROM "{role}";\n'
            f'GRANT SELECT, INSERT ON TABLE {tables} TO "{role}";'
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
                await self._pool.open(wait=True)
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
        select_head = sql.SQL(
            "SELECT version, entry_hash FROM {tbl} "
            "WHERE ledger_id = %s AND stream_key = %s "
            "ORDER BY version DESC LIMIT 1"
        ).format(tbl=entries_tbl)
        insert_entry = sql.SQL(
            "INSERT INTO {tbl} ("
            "ledger_id, stream_key, version, app_id, ledger_module_version, "
            "actor, notes, timestamp, prev_hash, payload, entry_hash, key_id, algorithm, signature"
            ") VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s)"
        ).format(tbl=entries_tbl)

        pool = await self._get_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                await conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                    (f"{self.schema}/{self.table_prefix}/{ledger_id}/{stream_key}",),
                )
                cur = await conn.execute(select_head, (ledger_id, stream_key))
                latest = await cur.fetchone()
                if latest is None:
                    expected_version = 1
                    expected_prev_hash: str | None = None
                else:
                    ver, eh = latest[0], latest[1]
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
                    await conn.execute(
                        insert_entry,
                        (
                            ledger_id,
                            stream_key,
                            record.version,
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
        return record

    async def mark_published(self, ledger_id: str, stream_key: str, version: int) -> None:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_key = validate_identifier(stream_key, field_name="stream_key")
        sql, _, _ = _require_psycopg()
        stmt = sql.SQL(
            "INSERT INTO {pub} (ledger_id, stream_key, version) "
            "VALUES (%s, %s, %s) "
            "ON CONFLICT (ledger_id, stream_key, version) DO NOTHING"
        ).format(pub=self._tbl(sql, self.published_table))
        pool = await self._get_pool()
        async with pool.connection() as conn:
            async with conn.transaction():
                await conn.execute(stmt, (ledger_id, stream_key, version))

    def _select_entries(self, sql: Any, *, join_unpublished: bool = False) -> Any:
        query = sql.SQL(
            "SELECT e.app_id, e.ledger_id, e.ledger_module_version, e.stream_key, "
            "e.version, e.actor, e.notes, e.timestamp, e.prev_hash, e.payload, "
            "e.entry_hash, e.key_id, e.algorithm, e.signature FROM {entries} e "
        ).format(entries=self._tbl(sql, self.entries_table))
        if not join_unpublished:
            return query
        return query + sql.SQL("LEFT JOIN {pub} p USING (ledger_id, stream_key, version) ").format(
            pub=self._tbl(sql, self.published_table)
        )

    async def list_unpublished(
        self, ledger_id: str, *, limit: int | None = None
    ) -> list[StoredEntry]:
        ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        if limit is not None and limit < 1:
            raise ValueError("limit must be >= 1")
        sql, _, _ = _require_psycopg()
        base = (
            "WHERE e.ledger_id = %s AND p.version IS NULL ORDER BY e.stream_key ASC, e.version ASC"
        )
        if limit is not None:
            query = self._select_entries(sql, join_unpublished=True) + sql.SQL(f"{base} LIMIT %s")
            params: tuple[Any, ...] = (ledger_id, limit)
        else:
            query = self._select_entries(sql, join_unpublished=True) + sql.SQL(base)
            params = (ledger_id,)
        pool = await self._get_pool()
        async with pool.connection() as conn:
            cur = await conn.execute(query, params)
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
        if limit is not None and limit < 1:
            raise ValueError("limit must be >= 1")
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
        row_version, raw = row[0], row[1]
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except ValueError as exc:
                raise LedgerTamperedError(stream_key, ["corrupted_snapshot"]) from exc
        try:
            snap = StreamSnapshot.model_validate(raw)
        except ValidationError as exc:
            raise LedgerTamperedError(stream_key, ["corrupted_snapshot"]) from exc
        if (
            snap.snapshot.version != row_version
            or snap.snapshot.ledger_id != ledger_id
            or snap.snapshot.stream_key != stream_key
        ):
            raise LedgerTamperedError(stream_key, ["corrupted_snapshot"])
        return snap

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
