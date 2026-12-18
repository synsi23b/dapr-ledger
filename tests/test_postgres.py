from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from psycopg.errors import UniqueViolation

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger import (  # noqa: E402
    ConcurrentWriteError,
    Ledger,
    LedgerRuntime,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
    NullPublisher,
)
from dapr_ledger.models import StoredLedgerEntry  # noqa: E402
from dapr_ledger.postgres import (  # noqa: E402
    PostgresLedgerStorage,
    _require_psycopg,
    _row_to_stored_entry,
)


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
                schema_version,
                allow_chain_reset,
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
                    "schema_version": schema_version,
                    "allow_chain_reset": allow_chain_reset,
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

        if "INSERT INTO" in sql_text and "_snapshots" in sql_text:
            key = (params[0], params[1], params[2])
            self._pool.snapshots.setdefault(key, json.loads(params[3]))
            return _FakeCursor([])

        if "SELECT version, snapshot FROM" in sql_text and "_snapshots" in sql_text:
            ledger_id, stream_key = params
            matches = [
                (ver, snap)
                for (lid, sk, ver), snap in self._pool.snapshots.items()
                if lid == ledger_id and sk == stream_key
            ]
            matches.sort(key=lambda pair: pair[0], reverse=True)
            return _FakeCursor([(matches[0][0], matches[0][1])] if matches else [])

        if "SELECT DISTINCT stream_key FROM" in sql_text:
            ledger_id = params[0]
            keys = sorted(
                {r["stream_key"] for r in self._pool.entries if r["ledger_id"] == ledger_id}
            )
            return _FakeCursor([(k,) for k in keys])

        if "FROM" in sql_text:
            is_joined = "LEFT JOIN" in sql_text
            if is_joined and "p.version IS NULL" in sql_text:
                ledger_id = params[0]
                rows = [
                    r
                    for r in self._pool.entries
                    if r["ledger_id"] == ledger_id
                    and (r["ledger_id"], r["stream_key"], r["version"]) not in self._pool.published
                ]
                rows.sort(key=lambda r: (r["stream_key"], r["version"]))
                if "LIMIT %s" in sql_text:
                    rows = rows[: params[1]]
            elif not is_joined and "ORDER BY e.version DESC LIMIT 1" in sql_text:
                ledger_id, stream_key = params
                rows = [
                    r
                    for r in self._pool.entries
                    if r["ledger_id"] == ledger_id and r["stream_key"] == stream_key
                ]
                rows.sort(key=lambda r: r["version"], reverse=True)
                rows = rows[:1]
            elif not is_joined:
                ledger_id, stream_key = params[0], params[1]
                idx = 2
                min_ver = 1
                max_ver: int | None = None
                limit_val: int | None = None
                if "e.version >= %s" in sql_text:
                    min_ver = params[idx]
                    idx += 1
                if "e.version <= %s" in sql_text:
                    max_ver = params[idx]
                    idx += 1
                if "LIMIT %s" in sql_text:
                    limit_val = params[idx]
                rows = [
                    r
                    for r in self._pool.entries
                    if r["ledger_id"] == ledger_id
                    and r["stream_key"] == stream_key
                    and r["version"] >= min_ver
                    and (max_ver is None or r["version"] <= max_ver)
                ]
                rows.sort(key=lambda r: r["version"])
                if limit_val is not None:
                    rows = rows[:limit_val]
            else:
                raise AssertionError(f"Unexpected joined SQL: {sql_text}")

            return _FakeCursor(
                [
                    (
                        r["app_id"],
                        r["ledger_id"],
                        r["ledger_module_version"],
                        r["stream_key"],
                        r["version"],
                        r["schema_version"],
                        r["allow_chain_reset"],
                        r["actor"],
                        r["notes"],
                        r["timestamp"],
                        r["prev_hash"],
                        r["payload"],
                        r["entry_hash"],
                        r["key_id"],
                        r["algorithm"],
                        r["signature"],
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
        self.snapshots: dict[tuple[str, str, int], Any] = {}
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
        self.assertIn('CREATE TABLE IF NOT EXISTS "audit"."ldg_snapshots"', ddl)

        grant_sql = PostgresLedgerStorage.grant_append_only_role_sql(
            "ledger_writer", schema="audit", table_prefix="ldg"
        )
        self.assertIn(
            'GRANT SELECT, INSERT ON TABLE "audit"."ldg_entries", '
            '"audit"."ldg_published", "audit"."ldg_snapshots"',
            grant_sql,
        )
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
            ledger = runtime.get_ledger("orders", stream_key="stream_key")
            e1 = await ledger.append(
                {"amount": 10}, actor="alice", notes="init", stream_key="ord-1"
            )
            e2 = await ledger.append(
                {"amount": 20}, actor="alice", notes="second", stream_key="ord-1"
            )
            self.assertEqual(e1.version, 1)
            self.assertEqual(e2.version, 2)
            self.assertEqual(await storage.list_unpublished("orders"), [])
            self.assertEqual(pool.ddl_calls, 1)
            self.assertEqual(len(pool.advisory_locks), 2)

            # Verify zero UPDATE or DELETE statements were ever issued
            for sql_text, _ in pool.statements:
                head_kw = sql_text.strip().split(None, 1)[0].upper()
                self.assertNotIn(head_kw, ("UPDATE", "DELETE"))

            # Cold read + min_version + list_stream_keys (zero LEFT JOIN on normal reads)
            stmt_count_before_reads = len(pool.statements)
            cold = Ledger(
                app_id="pg-app",
                ledger_id="orders",
                stream_key="stream_key",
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
            read_stmts = [s for s, _ in pool.statements[stmt_count_before_reads:]]
            self.assertTrue(all("LEFT JOIN" not in s for s in read_stmts))

            # Outbox with failing publisher
            offline = Ledger(
                app_id="pg-app",
                ledger_id="orders",
                stream_key="stream_key",
                storage=storage,
                signer=signer,
                publisher=_FailingPublisher(),
            )
            e3 = await offline.append({"x": 1}, actor="bob", notes="queued", stream_key="ord-2")
            self.assertEqual(e3.version, 1)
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

    async def test_snapshots_and_bounded_history_without_updates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "pg.pem")
            resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
            pool = _FakePool()
            storage = PostgresLedgerStorage(pool=pool, schema="audit", table_prefix="ledger")

            runtime = LedgerRuntime.create(
                app_id="pg-app",
                storage=storage,
                signer=signer,
                publisher=_FailingPublisher(),
                key_resolver=resolver,
                snapshot_interval=2,
            )
            writer = runtime.get_ledger("orders", stream_key="stream_key")
            for i in range(1, 6):
                await writer.append({"step": i}, actor="alice", notes=f"n{i}", stream_key="s1")

            # Auto-snapshots at v2 and v4 -> latest is v4
            latest_snap = await storage.get_latest_snapshot("orders", "s1")
            self.assertIsNotNone(latest_snap)
            self.assertEqual(latest_snap.snapshot.version, 4)  # type: ignore[union-attr]

            # Manual snapshot at tip (v5) + idempotent put_snapshot
            manual_snap = await writer.create_snapshot("s1")
            self.assertIsNotNone(manual_snap)
            self.assertEqual(manual_snap.snapshot.version, 5)  # type: ignore[union-attr]
            await storage.put_snapshot("orders", manual_snap)  # type: ignore[arg-type]

            # Append v6 (triggers auto-snap v6) and v7; cold read on fresh Ledger skips v1..v5
            await writer.append({"step": 6}, actor="alice", notes="n6", stream_key="s1")
            await writer.append({"step": 7}, actor="alice", notes="n7", stream_key="s1")
            cold = Ledger(
                app_id="pg-app",
                ledger_id="orders",
                stream_key="stream_key",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                key_resolver=resolver,
            )
            stmt_start = len(pool.statements)
            cold_latest = await cold.get_latest("s1")
            self.assertIsNotNone(cold_latest)
            self.assertEqual(cold_latest.version, 7)  # type: ignore[union-attr]
            cold_queries = pool.statements[stmt_start:]
            hist_queries = [q for q in cold_queries if "e.version >= %s" in q[0]]
            self.assertEqual(len(hist_queries), 1)
            self.assertEqual(hist_queries[0][1], ("orders", "s1", 6))

            # Bounded get_history + edge cases
            self.assertEqual(
                [
                    e.version
                    for e in await storage.get_history("orders", "s1", min_version=2, max_version=4)
                ],
                [2, 3, 4],
            )
            self.assertEqual(
                [
                    e.version
                    for e in await storage.get_history("orders", "s1", min_version=2, limit=2)
                ],
                [2, 3],
            )
            self.assertEqual(
                await storage.get_history("orders", "s1", min_version=5, max_version=3),
                [],
            )
            with self.assertRaises(ValueError):
                await storage.get_history("orders", "s1", limit=0)

            # iter_history & iter_history_unverified pagination
            self.assertEqual(
                [e.version async for e in cold.iter_history("s1", page_size=2)],
                [1, 2, 3, 4, 5, 6, 7],
            )
            self.assertEqual(
                [
                    e.version
                    async for e in cold.iter_history_unverified("s1", min_version=3, page_size=2)
                ],
                [3, 4, 5, 6, 7],
            )

            # Bounded list_unpublished + retry_unpublished batch drain
            self.assertEqual(len(await storage.list_unpublished("orders", limit=2)), 2)
            with self.assertRaises(ValueError):
                await storage.list_unpublished("orders", limit=0)
            drained = await cold.retry_unpublished(batch_size=2)
            self.assertEqual(drained, 7)
            self.assertEqual(await storage.list_unpublished("orders"), [])

            # Corrupted snapshot raises LedgerTamperedError
            pool.snapshots[("orders", "s1", 99)] = {"corrupt": True}
            with self.assertRaises(LedgerTamperedError) as ctx:
                await storage.get_latest_snapshot("orders", "s1")
            self.assertIn("corrupted_snapshot", ctx.exception.reasons)

            # Verify zero UPDATE or DELETE statements across all operations
            for sql_text, _ in pool.statements:
                head_kw = sql_text.strip().split(None, 1)[0].upper()
                self.assertNotIn(head_kw, ("UPDATE", "DELETE"))

    async def test_postgres_require_row_decode_lazy_pool_and_snapshot_edges(self) -> None:
        with patch.dict(sys.modules, {"psycopg": None}):
            with self.assertRaisesRegex(ImportError, r"dapr-ledger\[postgres\]"):
                _require_psycopg()

        # _row_to_stored_entry handles valid JSON string payload and falls back on invalid JSON
        doc_ok = _row_to_stored_entry(
            (
                "app",
                "orders",
                "0.1.0",
                "s1",
                1,
                0,
                False,
                "alice",
                "n",
                "2026-12-12T12:00:00Z",
                None,
                '{"k":1}',
                "h",
                "k",
                "ES256",
                "sig",
            )
        )
        self.assertIsInstance(doc_ok, StoredLedgerEntry)
        assert isinstance(doc_ok, StoredLedgerEntry)
        self.assertEqual(doc_ok.payload, {"k": 1})
        doc_bad = _row_to_stored_entry(
            (
                "app",
                "orders",
                "0.1.0",
                "s1",
                1,
                0,
                False,
                "alice",
                "n",
                "2026-12-12T12:00:00Z",
                None,
                "{not-json",
                "h",
                "k",
                "ES256",
                "sig",
            )
        )
        self.assertIsInstance(doc_bad, dict)
        self.assertEqual(doc_bad["payload"], "{not-json")

        # Lazy pool creation + async context manager
        events: list[str] = []

        class _FakeAsyncPool:
            def __init__(self, conninfo: str, *, min_size: int, max_size: int, open: bool) -> None:
                events.append(f"init:{conninfo}:{min_size}:{max_size}:{open}")

            async def open(self, wait: bool = True) -> None:
                events.append(f"open:{wait}")

            async def close(self) -> None:
                events.append("close")

        open_started = asyncio.Event()
        allow_open_finish = asyncio.Event()

        class _ConcurrentFakeAsyncPool(_FakeAsyncPool):
            async def open(self, *, wait: bool = True) -> None:
                open_started.set()
                await allow_open_finish.wait()
                await super().open(wait=wait)

        with patch(
            "dapr_ledger.postgres._require_psycopg",
            return_value=(object(), object(), _ConcurrentFakeAsyncPool),
        ):
            st = PostgresLedgerStorage("postgresql://user:pass@localhost/db")
            try:
                t1 = asyncio.create_task(st.__aenter__())
                await open_started.wait()
                t2 = asyncio.create_task(st._get_pool())
                await asyncio.sleep(0)
                allow_open_finish.set()
                entered, p2 = await asyncio.gather(t1, t2)
                self.assertIs(entered, st)
                self.assertIs(st._pool, p2)
                self.assertIs(await st._get_pool(), p2)
            finally:
                await st.__aexit__(None, None, None)
        self.assertEqual(
            events, ["init:postgresql://user:pass@localhost/db:1:10:False", "open:True", "close"]
        )

        # Non-UniqueViolation error re-raises; snapshot mismatch, auto_create, bad json
        pool = _FakePool()
        storage = PostgresLedgerStorage(pool=pool, auto_create_tables=True)
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            led = LedgerRuntime.create(
                app_id="app",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
            ).get_ledger("orders", stream_key="stream_key")
            e1 = await led.append({"step": 1}, actor="alice", notes="v1", stream_key="s1")
            snap = await led.create_snapshot("s1")
            assert snap is not None

            with self.assertRaisesRegex(ValueError, "Snapshot ledger_id"):
                await storage.put_snapshot("other", snap)

            # Clear _initialized_ledgers/_tables_ensured to cover ensure_indexes in put_snapshot
            storage._initialized_ledgers.discard("orders")
            storage._tables_ensured = False
            await storage.put_snapshot("orders", snap)
            self.assertTrue(storage._tables_ensured)

            # Corrupted string JSON snapshot -> LedgerTamperedError
            pool.snapshots[("orders", "s1", 99)] = "{corrupt-json"  # type: ignore[assignment]
            with self.assertRaisesRegex(LedgerTamperedError, "corrupted_snapshot"):
                await storage.get_latest_snapshot("orders", "s1")

            # Non-unique error during append_entry re-raises
            class _ErrConn(_FakeConn):
                async def execute(self, query: Any, params: tuple[Any, ...] = ()) -> _FakeCursor:
                    sql_text = query.as_string(None) if hasattr(query, "as_string") else str(query)
                    if sql_text.startswith("INSERT INTO") and "entries" in sql_text:
                        raise RuntimeError("pg network drop")
                    return await super().execute(query, params)

            class _ErrConnCtx:
                async def __aenter__(self) -> _ErrConn:
                    return _ErrConn(pool)

                async def __aexit__(self, *_: Any) -> None:
                    return None

            with patch.object(pool, "connection", return_value=_ErrConnCtx()):
                rec2 = StoredLedgerEntry(
                    app_id="app",
                    ledger_id="orders",
                    ledger_module_version="0.1.0",
                    stream_key="s1",
                    version=2,
                    payload={"step": 2},
                    notes="v2",
                    actor="alice",
                    timestamp="2026-12-12T12:00:00Z",
                    prev_hash=e1.entry_hash,
                    entry_hash="f" * 64,
                    key_id=signer.key_id,
                    algorithm="ES256",
                    signature="s" * 88,
                )
                with self.assertRaisesRegex(RuntimeError, "pg network drop"):
                    await storage.append_entry("orders", rec2)


if __name__ == "__main__":
    unittest.main()
