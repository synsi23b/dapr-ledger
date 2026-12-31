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
from dapr_ledger.storage import PublishCursor  # noqa: E402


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
        self.autocommit = pool.autocommit

    def transaction(self) -> _FakeTx:
        self._pool.tx_calls += 1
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
            if sql_text.startswith("WITH claimed AS ("):
                if "DO UPDATE" in sql_text:
                    c_lid, c_sk, c_ver, c_hash = params[:4]
                    entry_params = params[4:]
                    cur_head = self._pool.heads.get((c_lid, c_sk))
                    if cur_head is not None and cur_head[0] >= c_ver:
                        return _FakeCursor([])
                    claimed_head = (c_ver, c_hash)
                elif "DO NOTHING" in sql_text:
                    c_lid, c_sk, c_ver, c_hash = params[:4]
                    entry_params = params[4:]
                    if (c_lid, c_sk) in self._pool.heads:
                        return _FakeCursor([])
                    claimed_head = (c_ver, c_hash)
                else:
                    c_ver, c_hash, c_lid, c_sk, exp_ver, exp_hash = params[:6]
                    entry_params = params[6:]
                    cur_head = self._pool.heads.get((c_lid, c_sk))
                    if cur_head != (exp_ver, exp_hash):
                        return _FakeCursor([])
                    claimed_head = (c_ver, c_hash)
            else:
                entry_params = params
                claimed_head = None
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
            ) = entry_params
            for existing in self._pool.entries:
                if (
                    existing["ledger_id"] == ledger_id
                    and existing["stream_key"] == stream_key
                    and existing["version"] == version
                ):
                    raise UniqueViolation("duplicate key")
            if claimed_head is not None:
                self._pool.heads[(ledger_id, stream_key)] = claimed_head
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
            return _FakeCursor([(version,)] if claimed_head is not None else [])

        if "INSERT INTO" in sql_text and "_stream_heads" in sql_text:
            ledger_id, stream_key, head_version, head_hash = params
            key = (ledger_id, stream_key)
            cur = self._pool.heads.get(key)
            if cur is None or head_version >= cur[0]:
                self._pool.heads[key] = (head_version, head_hash)
            return _FakeCursor([])

        if "INSERT INTO" in sql_text and "_pub_cursors" in sql_text and "RETURNING" in sql_text:
            ledger_id, stream_key, owner, new_exp, now = params
            key = (ledger_id, stream_key)
            cur = self._pool.cursors.get(key)
            if cur is None:
                self._pool.cursors[key] = {
                    "published_through": 0,
                    "extra": [],
                    "lease_owner": owner,
                    "lease_expires_at": new_exp,
                }
                return _FakeCursor([(owner,)])
            if (
                cur["lease_owner"] is None
                or cur["lease_owner"] == owner
                or cur["lease_expires_at"] is None
                or cur["lease_expires_at"] <= now
            ):
                cur["lease_owner"] = owner
                cur["lease_expires_at"] = new_exp
                return _FakeCursor([(owner,)])
            return _FakeCursor([])

        if "INSERT INTO" in sql_text and "_pub_cursors" in sql_text:
            ledger_id, stream_key = params
            self._pool.cursors.setdefault(
                (ledger_id, stream_key),
                {
                    "published_through": 0,
                    "extra": [],
                    "lease_owner": None,
                    "lease_expires_at": None,
                },
            )
            return _FakeCursor([])

        if "SELECT published_through, extra FROM" in sql_text and "_pub_cursors" in sql_text:
            ledger_id, stream_key = params
            cur = self._pool.cursors[(ledger_id, stream_key)]
            return _FakeCursor([(cur["published_through"], cur["extra"])])

        if sql_text.startswith("UPDATE") and "_pub_cursors" in sql_text:
            pt, extra_json, ledger_id, stream_key = params
            cur = self._pool.cursors[(ledger_id, stream_key)]
            cur["published_through"] = pt
            cur["extra"] = json.loads(extra_json)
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

        if "SELECT DISTINCT stream_key FROM" in sql_text and "_entries" in sql_text:
            ledger_id = params[0]
            keys = sorted(
                {str(r["stream_key"]) for r in self._pool.entries if r["ledger_id"] == ledger_id}
            )
            return _FakeCursor([(k,) for k in keys])

        if sql_text.startswith("SELECT DISTINCT ON (e.stream_key)"):
            ledger_id = params[0]
            latest: dict[str, dict[str, Any]] = {}
            for r in self._pool.entries:
                if r["ledger_id"] != ledger_id:
                    continue
                sk = str(r["stream_key"])
                prev = latest.get(sk)
                if prev is None or r["version"] > prev["version"]:
                    latest[sk] = r
            return _FakeCursor([(sk, *self._entry_row(latest[sk])) for sk in sorted(latest)])

        if "WITH behind AS (" in sql_text and "_stream_heads" in sql_text:
            ledger_id = params[0]
            idx = 1
            include: set[str] | None = None
            exclude: set[str] | None = None
            if "AND h.stream_key = ANY(%s)" in sql_text:
                include = set(params[idx])
                idx += 1
            elif "AND NOT (h.stream_key = ANY(%s))" in sql_text:
                exclude = set(params[idx])
                idx += 1
            entries_ledger_id = params[idx]
            idx += 1
            row_limit = params[idx] if "LIMIT %s" in sql_text else None
            behind_map: dict[str, tuple[int, set[int]]] = {}
            for (lid, sk), (head_ver, _hash) in sorted(self._pool.heads.items()):
                if lid != ledger_id:
                    continue
                if include is not None and sk not in include:
                    continue
                if exclude is not None and sk in exclude:
                    continue
                cur_doc = self._pool.cursors.get((lid, sk))
                pt = cur_doc["published_through"] if cur_doc else 0
                raw_extra = cur_doc["extra"] if cur_doc else []
                extra_set = (
                    {v for v in raw_extra if isinstance(v, int) and not isinstance(v, bool)}
                    if isinstance(raw_extra, list)
                    else set()
                )
                if head_ver > pt:
                    behind_map[sk] = (pt, extra_set)
            per_stream: dict[str, list[dict[str, Any]]] = {}
            for r in self._pool.entries:
                if r["ledger_id"] != entries_ledger_id:
                    continue
                info = behind_map.get(r["stream_key"])
                if info is None:
                    continue
                pt, extra_set = info
                if r["version"] > pt and r["version"] not in extra_set:
                    per_stream.setdefault(r["stream_key"], []).append(r)
            for sk in per_stream:
                per_stream[sk].sort(key=lambda x: x["version"])
            if row_limit is not None:
                ranked: list[tuple[int, str, dict[str, Any]]] = []
                for sk, rows_for_sk in per_stream.items():
                    for rn, r in enumerate(rows_for_sk, start=1):
                        ranked.append((rn, sk, r))
                ranked.sort(key=lambda item: (item[0], item[1]))
                out = [self._entry_row(r) for _, _, r in ranked[:row_limit]]
            else:
                ordered: list[dict[str, Any]] = []
                for sk in sorted(per_stream):
                    ordered.extend(per_stream[sk])
                out = [self._entry_row(r) for r in ordered]
            return _FakeCursor(out)

        if "FROM" in sql_text:
            if "ORDER BY e.version DESC LIMIT 1" in sql_text:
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
            return _FakeCursor([self._entry_row(r) for r in rows])

        raise AssertionError(f"Unexpected SQL: {sql_text}")

    @staticmethod
    def _entry_row(r: dict[str, Any]) -> tuple[Any, ...]:
        return (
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


class _FakeConnCtx:
    def __init__(self, pool: _FakePool) -> None:
        self._pool = pool

    async def __aenter__(self) -> _FakeConn:
        return _FakeConn(self._pool)

    async def __aexit__(self, *_: Any) -> None:
        return None


class _FakePool:
    def __init__(self, *, autocommit: bool = True) -> None:
        self.autocommit = autocommit
        self.entries: list[dict[str, Any]] = []
        self.heads: dict[tuple[str, str], tuple[int, str]] = {}
        self.cursors: dict[tuple[str, str], dict[str, Any]] = {}
        self.snapshots: dict[tuple[str, str, int], Any] = {}
        self.statements: list[tuple[str, tuple[Any, ...]]] = []
        self.advisory_locks: list[str] = []
        self.ddl_calls = 0
        self.tx_calls = 0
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
        self.assertIn('CREATE TABLE IF NOT EXISTS "audit"."ldg_stream_heads"', ddl)
        self.assertIn('CREATE TABLE IF NOT EXISTS "audit"."ldg_pub_cursors"', ddl)
        self.assertIn('CREATE TABLE IF NOT EXISTS "audit"."ldg_snapshots"', ddl)
        self.assertNotIn("ldg_published", ddl)

        grant_sql = PostgresLedgerStorage.grant_append_only_role_sql(
            "ledger_writer", schema="audit", table_prefix="ldg"
        )
        self.assertIn(
            'GRANT SELECT, INSERT ON TABLE "audit"."ldg_entries", "audit"."ldg_snapshots"',
            grant_sql,
        )
        self.assertIn(
            "GRANT SELECT, INSERT, UPDATE ON TABLE "
            '"audit"."ldg_stream_heads", "audit"."ldg_pub_cursors"',
            grant_sql,
        )
        self.assertNotIn("DELETE", grant_sql)

    async def test_append_two_head_outbox_leases_and_concurrency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            now = [100.0]
            signer = LocalSigner(Path(tmp) / "pg.pem")
            pool = _FakePool()
            storage = PostgresLedgerStorage(
                pool=pool, schema="audit", table_prefix="ledger", clock=lambda: now[0]
            )

            runtime = LedgerRuntime.create(
                app_id="pg-app",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                background_worker=False,
            )
            ledger = runtime.get_ledger("orders", stream_key="stream_key")
            e1 = await ledger.append(
                {"amount": 10}, actor="alice", notes="init", stream_key="ord-1"
            )
            stmt_before_v2 = len(pool.statements)
            tx_before_v2 = pool.tx_calls
            e2 = await ledger.append(
                {"amount": 20}, actor="alice", notes="second", stream_key="ord-1"
            )
            v2_stmts = pool.statements[stmt_before_v2:]
            self.assertEqual(len(v2_stmts), 2)
            self.assertTrue(v2_stmts[0][0].startswith("SELECT "))
            self.assertTrue(v2_stmts[1][0].startswith("WITH claimed AS ("))
            self.assertEqual(pool.tx_calls, tx_before_v2)
            self.assertEqual((e1.version, e2.version), (1, 2))
            # Outbox-only: entries remain unpublished until flush/worker runs
            self.assertEqual(len(await storage.list_unpublished("orders")), 2)
            self.assertTrue(await ledger.flush())
            self.assertEqual(await storage.list_unpublished("orders"), [])
            self.assertEqual(pool.ddl_calls, 1)
            self.assertEqual(pool.advisory_locks, [])

            # Audit tables never receive UPDATE or DELETE statements
            for sql_text, _ in pool.statements:
                head_kw = sql_text.strip().split(None, 1)[0].upper()
                self.assertNotEqual(head_kw, "DELETE")
                if head_kw == "UPDATE":
                    self.assertIn("_pub_cursors", sql_text)

            # Cold read + min_version + list_stream_keys
            cold = Ledger(
                app_id="pg-app",
                ledger_id="orders",
                stream_key="stream_key",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
            )
            latest = await cold.get_latest("ord-1")
            assert latest is not None
            self.assertEqual(latest.version, 2)
            tail = await storage.get_history("orders", "ord-1", min_version=2)
            self.assertEqual([e.version for e in tail], [2])
            self.assertEqual(await storage.list_stream_keys("orders"), ["ord-1"])

            # Outbox with failing publisher + round-robin + stream_keys + exclude_streams
            offline = Ledger(
                app_id="pg-app",
                ledger_id="orders",
                stream_key="stream_key",
                storage=storage,
                signer=signer,
                publisher=_FailingPublisher(),
            )
            await offline.append({"x": 1}, actor="bob", notes="a1", stream_key="ord-2")
            await offline.append({"x": 2}, actor="bob", notes="a2", stream_key="ord-2")
            await offline.append({"x": 1}, actor="bob", notes="b1", stream_key="ord-3")
            rr = await storage.list_unpublished("orders", limit=2)
            self.assertEqual(
                [(e.stream_key, e.version) for e in rr],  # type: ignore[union-attr]
                [("ord-2", 1), ("ord-3", 1)],
            )
            self.assertEqual(
                await storage.list_unpublished(
                    "orders", stream_keys=["ord-2"], exclude_streams={"ord-2"}
                ),
                [],
            )
            only_ord2 = await storage.list_unpublished("orders", stream_keys=["ord-2"])
            self.assertEqual(len(only_ord2), 2)
            excl_ord2 = await storage.list_unpublished("orders", exclude_streams={"ord-2"})
            self.assertEqual([e.stream_key for e in excl_ord2], ["ord-3"])  # type: ignore[union-attr]

            # Empty/idempotent mark_published + out-of-order extra folding
            await storage.mark_published("orders", "ord-2", [])
            await storage.mark_published("orders", "ord-2", [2])
            # All versions up to head are in extra (covers pt < head_ver with empty pairs)
            await storage.mark_published("orders", "ord-2", [1])
            await storage.mark_published("orders", "ord-2", [1, 2])  # idempotent no-op
            await storage.mark_published("orders", "ord-3", 1)
            self.assertEqual(await storage.list_unpublished("orders"), [])

            # Manually seed a cursor whose extra already covers head_ver to cover empty pairs branch
            pool.heads[("orders", "ord-4")] = (1, "h")
            pool.cursors[("orders", "ord-4")] = {
                "published_through": 0,
                "extra": [1],
                "lease_owner": None,
                "lease_expires_at": None,
            }
            self.assertEqual(await storage.list_unpublished("orders", stream_keys=["ord-4"]), [])
            pool.heads.pop(("orders", "ord-4"))
            pool.cursors.pop(("orders", "ord-4"))

            # Lease acquisition, renewal, conflict, and expiry takeover
            with self.assertRaises(ValueError):
                await storage.try_acquire_stream_lease("orders", "ord-2", "w1", ttl_seconds=0)
            with self.assertRaises(ValueError):
                await storage.try_acquire_stream_lease("orders", "ord-2", "   ", ttl_seconds=10)
            self.assertTrue(
                await storage.try_acquire_stream_lease("orders", "ord-2", "w1", ttl_seconds=15.0)
            )
            # Re-entrant renewal by same owner
            self.assertTrue(
                await storage.try_acquire_stream_lease("orders", "ord-2", "w1", ttl_seconds=15.0)
            )
            # Contended by another owner before expiry
            self.assertFalse(
                await storage.try_acquire_stream_lease("orders", "ord-2", "w2", ttl_seconds=15.0)
            )
            # Advance past TTL -> takeover succeeds
            now[0] = 200.0
            self.assertTrue(
                await storage.try_acquire_stream_lease("orders", "ord-2", "w2", ttl_seconds=15.0)
            )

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

            # Corrupted head row raises LedgerTamperedError on append
            pool.entries[1]["entry_hash"] = ""
            with self.assertRaises(LedgerTamperedError):
                await ledger.append({"amount": 30}, actor="alice", notes="bad", stream_key="ord-1")

            # Injected non-autocommit pool wraps single-statement writes in conn.transaction()
            tx_pool = _FakePool(autocommit=False)
            tx_storage = PostgresLedgerStorage(pool=tx_pool, auto_create_tables=False)
            await tx_storage.append_entry("orders", stale_rec)
            self.assertEqual(tx_pool.tx_calls, 1)

            # Multi-replica handoff stays at 2 SQL statements (1 bounded tail SELECT + 1 CTE)
            await ledger.append({"amount": 1}, actor="alice", notes="h-1", stream_key="ord-h")
            peer = Ledger(
                app_id="pg-app",
                ledger_id="orders",
                stream_key="stream_key",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
            )
            await peer.append({"amount": 2}, actor="bob", notes="h-2", stream_key="ord-h")
            await peer.append({"amount": 3}, actor="bob", notes="h-3", stream_key="ord-h")
            stmt_before_h4 = len(pool.statements)
            tx_before_h4 = pool.tx_calls
            h4 = await ledger.append({"amount": 4}, actor="alice", notes="h-4", stream_key="ord-h")
            h4_stmts = pool.statements[stmt_before_h4:]
            self.assertEqual(h4.version, 4)
            self.assertEqual(len(h4_stmts), 2)
            self.assertIn("ORDER BY e.version ASC LIMIT %s", h4_stmts[0][0])
            self.assertTrue(h4_stmts[1][0].startswith("WITH claimed AS ("))
            self.assertEqual(pool.tx_calls, tx_before_h4)

            await storage.close()
            self.assertFalse(pool.closed)

            ro_pool = _FakePool()
            ro_storage = PostgresLedgerStorage(pool=ro_pool, auto_create_tables=False)
            await ro_storage.ensure_indexes("orders")
            self.assertEqual(ro_pool.ddl_calls, 0)

    async def test_snapshots_and_bounded_history_and_extra_decode(self) -> None:
        self.assertEqual(PublishCursor.from_fields(0, "[1, 2]").extra, frozenset({1, 2}))
        self.assertEqual(PublishCursor.from_fields(0, [3]).extra, frozenset({3}))
        self.assertEqual(PublishCursor.from_fields(0, None).extra, frozenset())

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
                background_worker=False,
            )
            writer = runtime.get_ledger("orders", stream_key="stream_key")
            for i in range(1, 6):
                await writer.append({"step": i}, actor="alice", notes=f"n{i}", stream_key="s1")

            latest_snap = await storage.get_latest_snapshot("orders", "s1")
            assert latest_snap is not None
            self.assertEqual(latest_snap.snapshot.version, 4)

            manual_snap = await writer.create_snapshot("s1")
            assert manual_snap is not None
            self.assertEqual(manual_snap.snapshot.version, 5)
            await storage.put_snapshot("orders", manual_snap)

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
            assert cold_latest is not None
            self.assertEqual(cold_latest.version, 7)
            cold_queries = pool.statements[stmt_start:]
            hist_queries = [q for q in cold_queries if "e.version >= %s" in q[0]]
            self.assertEqual(len(hist_queries), 1)
            self.assertEqual(hist_queries[0][1], ("orders", "s1", 6))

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

            self.assertEqual(len(await storage.list_unpublished("orders", limit=2)), 2)
            with self.assertRaises(ValueError):
                await storage.list_unpublished("orders", limit=0)
            self.assertTrue(await cold.flush(batch_size=2))
            self.assertEqual(await storage.list_unpublished("orders"), [])

            # List unpublished with a corrupted cursor row whose pt >= head_ver skips cleanly
            pool.heads[("orders", "s_skip")] = (1, "h")
            pool.cursors[("orders", "s_skip")] = {
                "published_through": 0,
                "extra": [1],
                "lease_owner": None,
                "lease_expires_at": None,
            }
            # Simulate pt=2 returned from a query with head_ver=1 via _FakePool override check
            orig_conn = pool.connection

            class _PtAheadConn(_FakeConn):
                async def execute(self, query: Any, params: tuple[Any, ...] = ()) -> _FakeCursor:
                    sql_text = query.as_string(None) if hasattr(query, "as_string") else str(query)
                    if "SELECT h.stream_key, h.head_version" in sql_text:
                        return _FakeCursor([("s_skip", 1, 2, [])])
                    return await super().execute(query, params)

            class _PtAheadCtx:
                async def __aenter__(self) -> _PtAheadConn:
                    return _PtAheadConn(pool)

                async def __aexit__(self, *_: Any) -> None:
                    return None

            with patch.object(pool, "connection", return_value=_PtAheadCtx()):
                self.assertEqual(await storage.list_unpublished("orders"), [])
            pool.connection = orig_conn  # type: ignore[method-assign]

            pool.snapshots[("orders", "s1", 99)] = {"corrupt": True}
            with self.assertRaises(LedgerTamperedError) as ctx:
                await storage.get_latest_snapshot("orders", "s1")
            self.assertIn("corrupted_snapshot", ctx.exception.reasons)

    async def test_postgres_require_row_decode_lazy_pool_and_snapshot_edges(self) -> None:
        with patch.dict(sys.modules, {"psycopg": None}):
            with self.assertRaisesRegex(ImportError, r"dapr-ledger\[postgres\]"):
                _require_psycopg()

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

        events: list[str] = []

        class _FakeAsyncPool:
            def __init__(
                self,
                conninfo: str,
                *,
                min_size: int,
                max_size: int,
                kwargs: dict[str, Any] | None = None,
                open: bool,
            ) -> None:
                events.append(f"init:{conninfo}:{min_size}:{max_size}:{kwargs}:{open}")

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
            events,
            [
                "init:postgresql://user:pass@localhost/db:1:10:{'autocommit': True}:False",
                "open:True",
                "close",
            ],
        )

        pool = _FakePool()
        storage = PostgresLedgerStorage(pool=pool, auto_create_tables=True)
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "k.pem")
            led = LedgerRuntime.create(
                app_id="app",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                background_worker=False,
            ).get_ledger("orders", stream_key="stream_key")
            e1 = await led.append({"step": 1}, actor="alice", notes="v1", stream_key="s1")
            snap = await led.create_snapshot("s1")
            assert snap is not None

            with self.assertRaisesRegex(ValueError, "Snapshot ledger_id"):
                await storage.put_snapshot("other", snap)

            storage._initialized_ledgers.discard("orders")
            storage._tables_ensured = False
            await storage.put_snapshot("orders", snap)
            self.assertTrue(storage._tables_ensured)

            pool.snapshots[("orders", "s1", 99)] = "{corrupt-json"  # type: ignore[assignment]
            with self.assertRaisesRegex(LedgerTamperedError, "corrupted_snapshot"):
                await storage.get_latest_snapshot("orders", "s1")

            class _ErrConn(_FakeConn):
                async def execute(self, query: Any, params: tuple[Any, ...] = ()) -> _FakeCursor:
                    sql_text = query.as_string(None) if hasattr(query, "as_string") else str(query)
                    if "INSERT INTO" in sql_text and "entries" in sql_text:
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

    async def test_append_continuity_and_chain_reset_races(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pool = _FakePool()
            storage = PostgresLedgerStorage(pool=pool, auto_create_tables=False)
            signer = LocalSigner(Path(tmp) / "k.pem")
            ledger = Ledger(
                app_id="pg-app",
                ledger_id="orders",
                stream_key="stream_key",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
                on_tamper="continue",
            )
            e1 = await ledger.append({"seq": 1}, actor="a", notes="v1", stream_key="s1")
            rec_base = await storage.get_latest("orders", "s1")
            assert isinstance(rec_base, StoredLedgerEntry)

            # Non-genesis v2 on empty stream and genesis v1 with prev_hash rejected
            v2_empty = rec_base.model_copy(
                update={"stream_key": "empty", "version": 2, "prev_hash": e1.entry_hash}
            )
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", v2_empty)
            bad_gen = rec_base.model_copy(
                update={"stream_key": "empty", "version": 1, "prev_hash": "x" * 64}
            )
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", bad_gen)

            # Duplicate genesis v1 rejected
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", rec_base)

            # Permitted forward chain reset at v3 after v1
            reset_v3 = rec_base.model_copy(
                update={
                    "version": 3,
                    "prev_hash": None,
                    "allow_chain_reset": True,
                    "entry_hash": "3" * 64,
                }
            )
            await storage.append_entry("orders", reset_v3)

            # Delayed v2 prepared against v1 is rejected and not inserted
            delayed_v2 = rec_base.model_copy(
                update={"version": 2, "prev_hash": e1.entry_hash, "entry_hash": "2" * 64}
            )
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", delayed_v2)
            self.assertEqual(
                [r["version"] for r in pool.entries if r["stream_key"] == "s1"],
                [1, 3],
            )

            # Stale chain reset at v2 when head is v3 is rejected
            stale_reset = reset_v3.model_copy(update={"version": 2, "entry_hash": "9" * 64})
            with self.assertRaises(ConcurrentWriteError):
                await storage.append_entry("orders", stale_reset)

    async def test_list_stream_heads_single_query_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pool = _FakePool()
            storage = PostgresLedgerStorage(pool=pool, auto_create_tables=False)
            signer = LocalSigner(Path(tmp) / "k.pem")
            ledger = Ledger(
                app_id="pg-app",
                ledger_id="orders",
                stream_key="stream_key",
                storage=storage,
                signer=signer,
                publisher=NullPublisher(),
            )
            await ledger.append({"seq": 1}, actor="a", notes="v1", stream_key="s-c")
            await ledger.append({"seq": 1}, actor="a", notes="v1", stream_key="s-a")
            await ledger.append({"seq": 2}, actor="a", notes="v2", stream_key="s-a")
            await ledger.append({"seq": 1}, actor="a", notes="v1", stream_key="s-b")

            # Healthy multi-stream ledger executes exactly 1 entry-derived SQL query
            stmt_start = len(pool.statements)
            heads = await storage.list_stream_heads("orders")
            self.assertEqual(len(pool.statements) - stmt_start, 1)
            self.assertIn("DISTINCT ON (e.stream_key)", pool.statements[stmt_start][0])
            self.assertEqual(list(heads), ["s-a", "s-b", "s-c"])
            self.assertEqual(heads["s-a"].version, 2)  # type: ignore[union-attr]
            self.assertEqual(heads["s-b"].version, 1)  # type: ignore[union-attr]
            self.assertEqual(heads["s-c"].version, 1)  # type: ignore[union-attr]

            # Stale, missing, ahead, and genesis-absent head rows do not affect entry-derived heads
            pool.heads[("orders", "s-a")] = (1, "stale")
            del pool.heads[("orders", "s-b")]
            pool.heads[("orders", "s-c")] = (9, "ahead")
            pool.heads[("orders", "s-ghost")] = (1, "g" * 64)
            stmt_fb = len(pool.statements)
            heads_fb = await storage.list_stream_heads("orders")
            self.assertEqual(len(pool.statements) - stmt_fb, 1)
            self.assertEqual(list(heads_fb), ["s-a", "s-b", "s-c"])
            self.assertEqual(heads_fb["s-a"].version, 2)  # type: ignore[union-attr]
            self.assertEqual(heads_fb["s-b"].version, 1)  # type: ignore[union-attr]
            self.assertEqual(heads_fb["s-c"].version, 1)  # type: ignore[union-attr]


if __name__ == "__main__":
    unittest.main()
