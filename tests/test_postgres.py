from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from psycopg.errors import UniqueViolation

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger import (  # noqa: E402
    ConcurrentWriteError,
    Ledger,
    LedgerRuntime,
    LedgerTamperedError,
    LocalSigner,
    NullPublisher,
)
from dapr_ledger.models import StoredLedgerEntry  # noqa: E402
from dapr_ledger.postgres import PostgresLedgerStorage  # noqa: E402


class _FakeCursor:
    def __init__(self, rows: list[tuple[Any, ...]]) -> None:
        self._rows = rows

    async def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    async def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)


class _FakeTx:
    async def __aenter__(self) -> _FakeTx:
        return self

    async def __aexit__(self, *_: Any) -> None:
        return None


class _FakeConn:
    def __init__(self, pool: _FakePool) -> None:
        self._pool = pool

    def transaction(self) -> _FakeTx:
        return _FakeTx()

    async def execute(self, query: Any, params: tuple[Any, ...] = ()) -> _FakeCursor:
        sql_text = query.as_string(None) if hasattr(query, "as_string") else str(query)
        self._pool.statements.append((sql_text, params))

        if sql_text.startswith("CREATE TABLE"):
            self._pool.ddl_calls += 1
            return _FakeCursor([])

        if "pg_advisory_xact_lock" in sql_text:
            self._pool.advisory_locks.append(params[0])
            return _FakeCursor([])

        if "SELECT version, entry_hash FROM" in sql_text:
            ledger_id, stream_key = params
            matches = [
                r
                for r in self._pool.entries
                if r["ledger_id"] == ledger_id and r["stream_key"] == stream_key
            ]
            matches.sort(key=lambda r: r["version"], reverse=True)
            if not matches:
                return _FakeCursor([])
            return _FakeCursor([(matches[0]["version"], matches[0]["entry_hash"])])

        if "INSERT INTO" in sql_text and "_entries" in sql_text:
            if self._pool.inject_unique_violation_next:
                self._pool.inject_unique_violation_next = False
                raise UniqueViolation("duplicate key")
            (
                ledger_id,
                stream_key,
                version,
                app_id,
                lmv,
                actor,
                notes,
                ts,
                prev_hash,
                payload_json,
                entry_hash,
                key_id,
                alg,
                sig,
            ) = params
            for existing in self._pool.entries:
                if (
                    existing["ledger_id"] == ledger_id
                    and existing["stream_key"] == stream_key
                    and existing["version"] == version
                ):
                    raise UniqueViolation("duplicate key")
            self._pool.entries.append(
                {
                    "ledger_id": ledger_id,
                    "stream_key": stream_key,
                    "version": version,
                    "app_id": app_id,
                    "ledger_module_version": lmv,
                    "actor": actor,
                    "notes": notes,
                    "timestamp": ts,
                    "prev_hash": prev_hash,
                    "payload": json.loads(payload_json),
                    "entry_hash": entry_hash,
                    "key_id": key_id,
                    "algorithm": alg,
                    "signature": sig,
                }
            )
            return _FakeCursor([])

        if "INSERT INTO" in sql_text and "_published" in sql_text:
            self._pool.published.add((params[0], params[1], params[2]))
            return _FakeCursor([])

        if "SELECT DISTINCT stream_key FROM" in sql_text:
            ledger_id = params[0]
            keys = sorted(
                {r["stream_key"] for r in self._pool.entries if r["ledger_id"] == ledger_id}
            )
            return _FakeCursor([(k,) for k in keys])

        if "FROM" in sql_text and "LEFT JOIN" in sql_text:
            if "p.version IS NULL" in sql_text:
                ledger_id = params[0]
                rows = [
                    r
                    for r in self._pool.entries
                    if r["ledger_id"] == ledger_id
                    and (r["ledger_id"], r["stream_key"], r["version"]) not in self._pool.published
                ]
                rows.sort(key=lambda r: (r["stream_key"], r["version"]))
            elif "ORDER BY e.version DESC LIMIT 1" in sql_text:
                ledger_id, stream_key = params
                rows = [
                    r
                    for r in self._pool.entries
                    if r["ledger_id"] == ledger_id and r["stream_key"] == stream_key
                ]
                rows.sort(key=lambda r: r["version"], reverse=True)
                rows = rows[:1]
            else:
                ledger_id, stream_key = params[0], params[1]
                min_ver = params[2] if len(params) > 2 else 1
                rows = [
                    r
                    for r in self._pool.entries
                    if r["ledger_id"] == ledger_id
                    and r["stream_key"] == stream_key
                    and r["version"] >= min_ver
                ]
                rows.sort(key=lambda r: r["version"])

            return _FakeCursor(
                [
                    (
                        r["app_id"],
                        r["ledger_id"],
                        r["ledger_module_version"],
                        r["stream_key"],
                        r["version"],
                        r["actor"],
                        r["notes"],
                        r["timestamp"],
                        r["prev_hash"],
                        r["payload"],
                        r["entry_hash"],
                        r["key_id"],
                        r["algorithm"],
                        r["signature"],
                        (r["ledger_id"], r["stream_key"], r["version"]) in self._pool.published,
                    )
                    for r in rows
                ]
            )

        raise AssertionError(f"Unexpected SQL: {sql_text}")


class _FakeConnCtx:
    def __init__(self, pool: _FakePool) -> None:
        self._pool = pool

    async def __aenter__(self) -> _FakeConn:
        return _FakeConn(self._pool)

    async def __aexit__(self, *_: Any) -> None:
        return None


class _FakePool:
    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []
        self.published: set[tuple[str, str, int]] = set()
        self.statements: list[tuple[str, tuple[Any, ...]]] = []
        self.advisory_locks: list[str] = []
        self.ddl_calls = 0
        self.inject_unique_violation_next = False
        self.closed = False

    def connection(self) -> _FakeConnCtx:
        return _FakeConnCtx(self)

    async def close(self) -> None:
        self.closed = True


class _FailingPublisher:
    async def publish(self, topic: str, event: Any) -> None:
        raise RuntimeError(f"offline: {topic}")


class TestPostgresLedgerStorage(unittest.IsolatedAsyncioTestCase):
    async def test_ddl_role_grant_and_identifier_validation(self) -> None:
        with self.assertRaises(ValueError):
            PostgresLedgerStorage()
        with self.assertRaises(ValueError):
            PostgresLedgerStorage("postgresql://u:p@h/db", min_size=5, max_size=2)
        with self.assertRaises(ValueError):
            PostgresLedgerStorage("postgresql://u:p@h/db", schema="bad;DROP")
        with self.assertRaises(ValueError):
            PostgresLedgerStorage("postgresql://u:p@h/db", table_prefix="123bad")
        with self.assertRaises(ValueError):
            PostgresLedgerStorage.grant_append_only_role_sql("bad role!")

        ddl = PostgresLedgerStorage.schema_ddl(schema="audit", table_prefix="ldg")
        self.assertIn('CREATE TABLE IF NOT EXISTS "audit"."ldg_entries"', ddl)
        self.assertIn('CREATE TABLE IF NOT EXISTS "audit"."ldg_published"', ddl)

        grant_sql = PostgresLedgerStorage.grant_append_only_role_sql(
            "ledger_writer", schema="audit", table_prefix="ldg"
        )
        self.assertIn('GRANT SELECT, INSERT ON TABLE "audit"."ldg_entries"', grant_sql)
        self.assertNotIn("UPDATE", grant_sql)
        self.assertNotIn("DELETE", grant_sql)

    async def test_append_outbox_history_and_concurrency_without_updates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "pg.pem")
            pool = _FakePool()
            storage = PostgresLedgerStorage(pool=pool, schema="audit", table_prefix="ledger")

            runtime = LedgerRuntime.create(
                app_id="pg-app",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
            )
            ledger = runtime.get_ledger("orders")
            e1 = await ledger.append("ord-1", {"amount": 10}, actor="alice", notes="init")
            e2 = await ledger.append("ord-1", {"amount": 20}, actor="alice", notes="second")
            self.assertEqual(e1.version, 1)
            self.assertEqual(e2.version, 2)
            self.assertTrue(e1.published and e2.published)
            self.assertEqual(pool.ddl_calls, 1)
            self.assertEqual(len(pool.advisory_locks), 2)

            # Verify zero UPDATE or DELETE statements were ever issued
            for sql_text, _ in pool.statements:
                head_kw = sql_text.strip().split(None, 1)[0].upper()
                self.assertNotIn(head_kw, ("UPDATE", "DELETE"))

            # Cold read + min_version + list_stream_keys
            cold = Ledger(
                app_id="pg-app",
                ledger_id="orders",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
            )
            latest = await cold.get_latest("ord-1")
            self.assertIsNotNone(latest)
            self.assertEqual(latest.version, 2)  # type: ignore[union-attr]
            tail = await storage.get_history("orders", "ord-1", min_version=2)
            self.assertEqual([e.version for e in tail], [2])
            self.assertEqual(await storage.list_stream_keys("orders"), ["ord-1"])

            # Outbox with failing publisher
            offline = Ledger(
                app_id="pg-app",
                ledger_id="orders",
                storage=storage,
                signer=signer,
                publisher=_FailingPublisher(),
            )
            e3 = await offline.append("ord-2", {"x": 1}, actor="bob", notes="queued")
            self.assertFalse(e3.published)
            unpub = await storage.list_unpublished("orders")
            self.assertEqual(len(unpub), 1)
            self.assertEqual(unpub[0].stream_key, "ord-2")  # type: ignore[union-attr]
            await storage.mark_published("orders", "ord-2", 1)
            await storage.mark_published("orders", "ord-2", 1)  # idempotent ON CONFLICT DO NOTHING
            self.assertEqual(await storage.list_unpublished("orders"), [])

            # Optimistic version mismatch & UniqueViolation -> ConcurrentWriteError
            stale_rec = StoredLedgerEntry(
                app_id="pg-app",
                ledger_id="orders",
                ledger_module_version="0.1.1",
                stream_key="ord-1",
                version=1,
                actor="alice",
                notes="stale",
                timestamp=e1.timestamp.isoformat().replace("+00:00", "Z"),
                prev_hash=None,
                payload={"x": 1},
                entry_hash="a" * 64,
                key_id=signer.key_id,
                algorithm="ES256",
                signature="b" * 88,
            )
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", stale_rec)

            pool.inject_unique_violation_next = True
            next_rec = stale_rec.model_copy(update={"version": 3, "prev_hash": e2.entry_hash})
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", next_rec)

            # Corrupted head row raises LedgerTamperedError
            pool.entries[1]["entry_hash"] = ""
            with self.assertRaises(LedgerTamperedError):
                await storage.append_entry("orders", next_rec)

            # Injected pool is not closed by storage.close()
            await storage.close()
            self.assertFalse(pool.closed)

            # auto_create_tables=False skips DDL (for restricted SELECT/INSERT role)
            ro_pool = _FakePool()
            ro_storage = PostgresLedgerStorage(pool=ro_pool, auto_create_tables=False)
            await ro_storage.ensure_indexes("orders")
            self.assertEqual(ro_pool.ddl_calls, 0)


if __name__ == "__main__":
    unittest.main()
