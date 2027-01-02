from __future__ import annotations

import asyncio
import json
import sys
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from psycopg.errors import UniqueViolation

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_dapr import FakeDaprSidecar  # noqa: E402
from _fake_mongo import DuplicateKeyError, FakeAsyncDatabase  # noqa: E402

from dapr_ledger import (  # noqa: E402
    CachingSubjectStore,
    DaprStateLedgerStorage,
    DaprStateSubjectStore,
    InMemorySubjectStore,
    LocalAesKeyWrapper,
    MongoSubjectStore,
    PostgresSubjectStore,
    PrivacyError,
    PrivacyManager,
    SubjectRecord,
    create_privacy_manager,
    create_subject_store,
)
from dapr_ledger.dapr_http import DaprHttpClient  # noqa: E402
from dapr_ledger.errors import PreconditionFailedError  # noqa: E402
from dapr_ledger.mongo import MongoLedgerStorage  # noqa: E402
from dapr_ledger.postgres import PostgresLedgerStorage  # noqa: E402
from dapr_ledger.testing import InMemoryLedgerStorage  # noqa: E402


async def _rec(
    sid: str, ext: str, dek: bytes = b"d" * 32, epochs: dict[str, str] | None = None
) -> SubjectRecord:
    return SubjectRecord(sid, ext, dek, epochs or {})


class _PgCursor:
    def __init__(self, rows: list[tuple[Any, ...]]) -> None:
        self._rows = rows

    async def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    async def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)


class _PgTx:
    async def __aenter__(self) -> _PgTx:
        return self

    async def __aexit__(self, *_: Any) -> None:
        return None


class _PgConn:
    def __init__(self, pool: _FakePgPool) -> None:
        self._pool = pool
        self.autocommit = pool.autocommit

    def transaction(self) -> _PgTx:
        return _PgTx()

    async def execute(self, query: Any, params: tuple[Any, ...] = ()) -> _PgCursor:
        sql_text = query.as_string(None) if hasattr(query, "as_string") else str(query)
        self._pool.statements.append((sql_text, params))

        if sql_text.startswith("CREATE TABLE"):
            self._pool.ddl_calls += 1
            return _PgCursor([])

        if "INSERT INTO" in sql_text and "ON CONFLICT" in sql_text:
            sid, ext, dek, epochs_json = params
            if self._pool.on_before_insert is not None:
                hook = self._pool.on_before_insert
                self._pool.on_before_insert = None
                hook()
            if ext in self._pool.by_ext:
                return _PgCursor([])
            rec = {
                "subject_id": sid,
                "external_id": ext,
                "wrapped_dek": bytes(dek),
                "stream_epochs": json.loads(epochs_json),
            }
            self._pool.by_sid[sid] = rec
            self._pool.by_ext[ext] = sid
            return _PgCursor([self._row(rec)])

        if "WHERE external_id = ANY" in sql_text or "WHERE subject_id = ANY" in sql_text:
            sids = set(params[0])
            return _PgCursor([self._row(r) for sid, r in self._pool.by_sid.items() if sid in sids])

        if "WHERE external_id = %s" in sql_text and sql_text.startswith("SELECT"):
            sid = self._pool.by_ext.get(params[0])
            return _PgCursor([self._row(self._pool.by_sid[sid])]) if sid else _PgCursor([])

        if "WHERE subject_id = %s" in sql_text and sql_text.startswith("SELECT"):
            rec = self._pool.by_sid.get(params[0])
            return _PgCursor([self._row(rec)]) if rec else _PgCursor([])

        if "jsonb_set(stream_epochs" in sql_text:
            if len(params) == 3:
                lid, sk, sid = params
                rec = self._pool.by_sid.get(sid)
                if rec is None:
                    return _PgCursor([])
            else:
                lid, sk, sid, exp_lid, exp_sk = params
                rec = self._pool.by_sid.get(sid)
                if rec is None:
                    return _PgCursor([])
                epochs = rec["stream_epochs"]
                if isinstance(epochs, str):
                    epochs = json.loads(epochs)
                if epochs.get(exp_lid, sid) != exp_sk:
                    return _PgCursor([])
            rec["stream_epochs"][lid] = sk
            return _PgCursor([self._row(rec)])

        if sql_text.startswith("UPDATE") and "SET external_id = %s" in sql_text:
            new_ext, old_ext = params
            sid = self._pool.by_ext.get(old_ext)
            if sid is None:
                return _PgCursor([])
            if new_ext in self._pool.by_ext:
                raise UniqueViolation("duplicate key value violates unique constraint")
            if self._pool.inject_rename_error is not None:
                exc = self._pool.inject_rename_error
                self._pool.inject_rename_error = None
                raise exc
            del self._pool.by_ext[old_ext]
            self._pool.by_ext[new_ext] = sid
            self._pool.by_sid[sid]["external_id"] = new_ext
            return _PgCursor([self._row(self._pool.by_sid[sid])])

        if sql_text.startswith("DELETE") and "WHERE external_id = %s" in sql_text:
            sid = self._pool.by_ext.pop(params[0], None)
            if sid is not None:
                self._pool.by_sid.pop(sid, None)
                return _PgCursor([(sid,)])
            return _PgCursor([])

        if sql_text.startswith("DELETE") and "WHERE subject_id = %s" in sql_text:
            rec = self._pool.by_sid.pop(params[0], None)
            if rec is not None:
                self._pool.by_ext.pop(rec["external_id"], None)
                return _PgCursor([(params[0],)])
            return _PgCursor([])

        raise AssertionError(f"Unexpected SQL: {sql_text}")

    @staticmethod
    def _row(rec: dict[str, Any]) -> tuple[Any, ...]:
        return (rec["subject_id"], rec["external_id"], rec["wrapped_dek"], rec["stream_epochs"])


class _PgConnCtx:
    def __init__(self, pool: _FakePgPool) -> None:
        self._pool = pool

    async def __aenter__(self) -> _PgConn:
        return _PgConn(self._pool)

    async def __aexit__(self, *_: Any) -> None:
        return None


class _FakePgPool:
    def __init__(self, *, autocommit: bool = True, fail_open: bool = False) -> None:
        self.autocommit = autocommit
        self.fail_open = fail_open
        self.by_sid: dict[str, dict[str, Any]] = {}
        self.by_ext: dict[str, str] = {}
        self.statements: list[tuple[str, tuple[Any, ...]]] = []
        self.ddl_calls = 0
        self.closed = False
        self.opened = False
        self.on_before_insert: Any = None
        self.inject_rename_error: Exception | None = None

    def connection(self) -> _PgConnCtx:
        return _PgConnCtx(self)

    async def open(self, *, wait: bool = True) -> None:
        if self.fail_open:
            raise RuntimeError("connect failed")
        self.opened = True

    async def close(self) -> None:
        self.closed = True


class TestInMemorySubjectStore(unittest.IsolatedAsyncioTestCase):
    async def test_crud_concurrency_and_errors(self) -> None:
        store = InMemorySubjectStore()
        async with store:
            await store.ensure_indexes()

            # Concurrent get_or_create yields a single winner.
            gate = asyncio.Event()
            counter = 0

            async def _make(label: str) -> SubjectRecord:
                nonlocal counter
                counter += 1
                await gate.wait()
                return await _rec(f"sid-{label}", "alice")

            async def _run(label: str) -> SubjectRecord:
                return await store.get_or_create("alice", lambda: _make(label))

            t1 = asyncio.create_task(_run("1"))
            t2 = asyncio.create_task(_run("2"))
            await asyncio.sleep(0.01)
            gate.set()
            r1, r2 = await asyncio.gather(t1, t2)
            self.assertEqual(r1.subject_id, r2.subject_id)
            # Subsequent hit takes fast path.
            self.assertEqual(
                (await store.get_or_create("alice", lambda: _make("3"))).subject_id, r1.subject_id
            )

            self.assertEqual(await store.get_many_by_subject_ids([]), {})
            self.assertEqual(
                set(await store.get_many_by_subject_ids([r1.subject_id, "missing"])),
                {r1.subject_id},
            )
            self.assertEqual((await store.get_by_subject_id(r1.subject_id)), r1)

            upd = await store.set_stream_epoch(r1.subject_id, "users.v1", f"{r1.subject_id}.e2")
            self.assertEqual(upd.active_stream_key("users.v1"), f"{r1.subject_id}.e2")
            with self.assertRaises(PrivacyError):
                await store.set_stream_epoch("missing", "users", "missing.e2")

            self.assertIsNone(await store.rename_external_id("ghost", "bob"))
            self.assertEqual(await store.rename_external_id("alice", "alice"), upd)
            await store.get_or_create("bob", lambda: _rec("sid-bob", "bob"))
            with self.assertRaises(ValueError):
                await store.rename_external_id("alice", "bob")
            ren = await store.rename_external_id("alice", "alice2")
            assert ren is not None
            self.assertEqual(ren.subject_id, r1.subject_id)
            self.assertEqual(ren.wrapped_dek, r1.wrapped_dek)
            self.assertEqual(ren.active_stream_key("users.v1"), f"{r1.subject_id}.e2")
            self.assertIsNone(await store.get_by_external_id("alice"))

            self.assertEqual(await store.delete_by_external_id("alice2"), r1.subject_id)
            self.assertIsNone(await store.delete_by_external_id("alice2"))
            self.assertTrue(await store.delete_by_subject_id("sid-bob"))
            self.assertFalse(await store.delete_by_subject_id("sid-bob"))


class TestPostgresSubjectStore(unittest.IsolatedAsyncioTestCase):
    async def test_validation_ddl_grant_and_pool_lifecycle(self) -> None:
        pg_storage = PostgresLedgerStorage(pool=_FakePgPool(), schema="audit", table_prefix="app")
        with self.assertRaises(ValueError):
            PostgresSubjectStore(pg_storage, conninfo="postgresql://u:p@h/db")
        with self.assertRaises(ValueError):
            PostgresSubjectStore(pg_storage, pool=_FakePgPool())
        with self.assertRaises(ValueError):
            PostgresSubjectStore()
        with self.assertRaises(ValueError):
            PostgresSubjectStore(conninfo="   ")
        with self.assertRaises(ValueError):
            PostgresSubjectStore(conninfo="postgresql://u:p@h/db", min_size=0)
        with self.assertRaises(ValueError):
            PostgresSubjectStore(conninfo="postgresql://u:p@h/db", min_size=5, max_size=2)
        with self.assertRaises(ValueError):
            PostgresSubjectStore.schema_ddl(schema="bad;DROP")
        with self.assertRaises(ValueError):
            PostgresSubjectStore.grant_role_sql("bad role!")

        ddl = PostgresSubjectStore.schema_ddl(schema="audit", table_prefix="app")
        self.assertIn('"audit"."app_subjects"', ddl)
        grant = PostgresSubjectStore.grant_role_sql(
            "privacy_rw", schema="audit", table_prefix="app"
        )
        self.assertIn('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "audit"."app_subjects"', grant)
        self.assertNotIn("_entries", grant)
        self.assertNotIn("_stream_heads", grant)

        # Wrapping shared storage: close() is a no-op.
        shared_pool = _FakePgPool()
        shared_storage = PostgresLedgerStorage(pool=shared_pool)
        wrapped = PostgresSubjectStore(shared_storage)
        async with wrapped:
            await wrapped.ensure_indexes()
        self.assertFalse(shared_pool.closed)

        # Standalone conninfo owns pool and closes on close(); open failure cleans up.
        owned_pool = _FakePgPool()
        with patch("psycopg_pool.AsyncConnectionPool", return_value=owned_pool):
            standalone = PostgresSubjectStore(conninfo="postgresql://u:p@h/db")
            async with standalone:
                await standalone.ensure_indexes()
            self.assertTrue(owned_pool.opened)
            self.assertTrue(owned_pool.closed)
            # Second close is a no-op.
            await standalone.close()

        failing_pool = _FakePgPool(fail_open=True)
        with patch("psycopg_pool.AsyncConnectionPool", return_value=failing_pool):
            failing = PostgresSubjectStore(conninfo="postgresql://u:p@h/db")
            with self.assertRaisesRegex(RuntimeError, "connect failed"):
                await failing.ensure_indexes()
            self.assertTrue(failing_pool.closed)

        ext_fail_pool = _FakePgPool(fail_open=True)
        ext_failing = PostgresSubjectStore(pool=ext_fail_pool)
        ext_failing._pool_opened = False
        with self.assertRaisesRegex(RuntimeError, "connect failed"):
            await ext_failing.ensure_indexes()
        self.assertFalse(ext_fail_pool.closed)

    async def test_crud_concurrency_epoch_rename_and_errors(self) -> None:
        pool = _FakePgPool(autocommit=False)
        store = PostgresSubjectStore(pool=pool)

        # Inject a concurrent winner between SELECT and INSERT.
        def _inject_winner() -> None:
            pool.by_sid["sid-win"] = {
                "subject_id": "sid-win",
                "external_id": "alice",
                "wrapped_dek": b"w" * 32,
                "stream_epochs": {},
            }
            pool.by_ext["alice"] = "sid-win"

        pool.on_before_insert = _inject_winner
        winner = await store.get_or_create("alice", lambda: _rec("sid-lose", "alice"))
        self.assertEqual(winner.subject_id, "sid-win")
        self.assertEqual(pool.ddl_calls, 1)

        # Fast-path hit when already present.
        again = await store.get_or_create("alice", lambda: _rec("sid-never", "alice"))
        self.assertEqual(again.subject_id, "sid-win")

        # JSON string stream_epochs decoding path.
        pool.by_sid["sid-json"] = {
            "subject_id": "sid-json",
            "external_id": "jsonu",
            "wrapped_dek": b"j" * 32,
            "stream_epochs": '{"users": "sid-json.e2"}',
        }
        pool.by_ext["jsonu"] = "sid-json"
        jr = await store.get_by_subject_id("sid-json")
        assert jr is not None
        self.assertEqual(jr.active_stream_key("users"), "sid-json.e2")

        # Empty and partial bulk get.
        self.assertEqual(await store.get_many_by_subject_ids([]), {})
        many = await store.get_many_by_subject_ids(["sid-win", "missing"])
        self.assertEqual(set(many), {"sid-win"})

        # Concurrent get_or_create with asyncio.gather.
        res = await asyncio.gather(
            store.get_or_create("bob", lambda: _rec("sid-b1", "bob")),
            store.get_or_create("bob", lambda: _rec("sid-b2", "bob")),
        )
        self.assertEqual(res[0].subject_id, res[1].subject_id)

        # set_stream_epoch (create + update + missing).
        u1 = await store.set_stream_epoch("sid-win", "users", "sid-win.e2")
        self.assertEqual(u1.active_stream_key("users"), "sid-win.e2")
        u2 = await store.set_stream_epoch("sid-win", "users", "sid-win.e3")
        self.assertEqual(u2.active_stream_key("users"), "sid-win.e3")
        with self.assertRaises(PrivacyError):
            await store.set_stream_epoch("missing", "users", "missing.e2")

        # set_stream_epoch CAS (initial absent epoch, transition, stale mismatch, missing).
        c_init = await store.set_stream_epoch(
            "sid-win", "cas_led", "sid-win.e2", expected_stream_key="sid-win"
        )
        self.assertEqual(c_init.active_stream_key("cas_led"), "sid-win.e2")
        with self.assertRaisesRegex(ValueError, "Cannot activate epoch"):
            await store.set_stream_epoch(
                "sid-win", "cas_led", "sid-win.e9", expected_stream_key="sid-win"
            )
        cur_cas = await store.get_by_subject_id("sid-win")
        assert cur_cas is not None
        self.assertEqual(cur_cas.active_stream_key("cas_led"), "sid-win.e2")
        c_upd = await store.set_stream_epoch(
            "sid-win", "cas_led", "sid-win.e3", expected_stream_key="sid-win.e2"
        )
        self.assertEqual(c_upd.active_stream_key("cas_led"), "sid-win.e3")
        with self.assertRaises(PrivacyError):
            await store.set_stream_epoch(
                "missing", "cas_led", "missing.e2", expected_stream_key="missing"
            )

        # rename_external_id (idempotent, missing, duplicate, non-unique error, happy path).
        self.assertEqual(await store.rename_external_id("alice", "alice"), c_upd)
        self.assertIsNone(await store.rename_external_id("ghost", "new"))
        with self.assertRaises(ValueError):
            await store.rename_external_id("alice", "bob")
        pool.inject_rename_error = RuntimeError("db boom")
        with self.assertRaisesRegex(RuntimeError, "db boom"):
            await store.rename_external_id("alice", "alice2")
        ren = await store.rename_external_id("alice", "alice2")
        assert ren is not None
        self.assertEqual(ren.subject_id, "sid-win")
        self.assertEqual(ren.active_stream_key("users"), "sid-win.e3")
        self.assertIsNone(await store.get_by_external_id("alice"))

        # Insert + re-select both returning None raises PrivacyError.
        class _VanishingConn(_PgConn):
            async def execute(self, query: Any, params: tuple[Any, ...] = ()) -> _PgCursor:
                sql_text = query.as_string(None) if hasattr(query, "as_string") else str(query)
                if "ON CONFLICT" in sql_text or "WHERE external_id = %s" in sql_text:
                    return _PgCursor([])
                return await super().execute(query, params)

        class _VanishingCtx:
            def __init__(self, p: _FakePgPool) -> None:
                self._p = p

            async def __aenter__(self) -> _VanishingConn:
                return _VanishingConn(self._p)

            async def __aexit__(self, *_: Any) -> None:
                return None

        with patch.object(pool, "connection", side_effect=lambda: _VanishingCtx(pool)):
            with self.assertRaisesRegex(PrivacyError, "Failed to resolve"):
                await store.get_or_create("vanish", lambda: _rec("sid-v", "vanish"))

        # Deletes.
        self.assertEqual(await store.delete_by_external_id("alice2"), "sid-win")
        self.assertIsNone(await store.delete_by_external_id("alice2"))
        self.assertTrue(await store.delete_by_subject_id(res[0].subject_id))
        self.assertFalse(await store.delete_by_subject_id(res[0].subject_id))


class TestMongoSubjectStore(unittest.IsolatedAsyncioTestCase):
    async def test_validation_grant_crud_and_races(self) -> None:
        db = FakeAsyncDatabase()
        storage = MongoLedgerStorage(db)
        with self.assertRaises(ValueError):
            MongoSubjectStore()
        with self.assertRaises(ValueError):
            MongoSubjectStore(storage, database=db)
        with self.assertRaises(ValueError):
            MongoSubjectStore.grant_role_js("bad\nrole", database="mydb")
        with self.assertRaises(ValueError):
            MongoSubjectStore.grant_role_js("   ", database="mydb")

        role_js = MongoSubjectStore.grant_role_js(
            "privacy_rw", database="mydb", collection="app_subjects"
        )
        self.assertIn('"collection": "app_subjects"', role_js)
        self.assertIn(
            (
                '"actions": [\n        "find",\n        "insert",'
                '\n        "update",\n        "remove"\n      ]'
            ),
            role_js,
        )
        self.assertNotIn("entries", role_js)

        store = MongoSubjectStore(storage, collection="app_subjects")
        async with store:
            await store.ensure_indexes()

            # Read preference fallback when pymongo ImportError occurs.
            real_import = __import__

            def _hide_pymongo(name: str, *args: Any, **kwargs: Any) -> Any:
                if name == "pymongo":
                    raise ImportError("no pymongo")
                return real_import(name, *args, **kwargs)

            with patch("builtins.__import__", side_effect=_hide_pymongo):
                self.assertIs(store._collection(), db["app_subjects"])
            col_plain = object()
            plain_db = {"app_subjects": col_plain}
            self.assertIs(
                MongoSubjectStore(database=plain_db, collection="app_subjects")._collection(),
                col_plain,
            )

        # Auto-indexing on fresh store + DuplicateKeyError retry path on get_or_create.
        db2 = FakeAsyncDatabase()
        s2 = MongoSubjectStore(database=db2, collection="subjects")
        col = db2["subjects"]

        orig_fau = col.find_one_and_update

        async def _dup_then_seed(filt: dict[str, Any], update: dict[str, Any], **kw: Any) -> Any:
            if not col.docs:
                col.docs.append(
                    {
                        "external_id": "alice",
                        "subject_id": "sid-winner",
                        "wrapped_dek": b"w" * 32,
                        "stream_epochs": [],
                    }
                )
                raise DuplicateKeyError("E11000")
            return await orig_fau(filt, update, **kw)

        with patch.object(col, "find_one_and_update", side_effect=_dup_then_seed):
            win = await s2.get_or_create(
                "alice", lambda: _rec("sid-loser", "alice", epochs={"a": "a1"})
            )
        self.assertEqual(win.subject_id, "sid-winner")
        # Fast-path hit.
        self.assertEqual(
            (await s2.get_or_create("alice", lambda: _rec("sid-x", "alice"))).subject_id,
            "sid-winner",
        )

        # DuplicateKeyError followed by None raises PrivacyError.
        with patch.object(col, "find_one_and_update", side_effect=DuplicateKeyError("E11000")):
            with self.assertRaisesRegex(PrivacyError, "Failed to resolve"):
                await s2.get_or_create("ghost", lambda: _rec("sid-g", "ghost"))

        # Concurrent get_or_create via asyncio.gather.
        g1, g2 = await asyncio.gather(
            s2.get_or_create("bob", lambda: _rec("sid-b1", "bob")),
            s2.get_or_create("bob", lambda: _rec("sid-b2", "bob")),
        )
        self.assertEqual(g1.subject_id, g2.subject_id)

        self.assertEqual(await s2.get_many_by_subject_ids([]), {})
        self.assertEqual(
            set(await s2.get_many_by_subject_ids(["sid-winner", "missing"])), {"sid-winner"}
        )
        self.assertIsNotNone(await s2.get_by_subject_id("sid-winner"))

        # set_stream_epoch: dotted ledger_id initial push, update existing, retry race, missing.
        ep1 = await s2.set_stream_epoch("sid-winner", "tenant.users.v1", "sid-winner.e2")
        self.assertEqual(ep1.active_stream_key("tenant.users.v1"), "sid-winner.e2")
        ep2 = await s2.set_stream_epoch("sid-winner", "tenant.users.v1", "sid-winner.e3")
        self.assertEqual(ep2.active_stream_key("tenant.users.v1"), "sid-winner.e3")

        # Simulate concurrent push landing between attempt 1 and attempt 2 (triggers attempt 3).
        call_n = 0

        async def _epoch_race(filt: dict[str, Any], update: dict[str, Any], **kw: Any) -> Any:
            nonlocal call_n
            call_n += 1
            if call_n <= 2:
                if call_n == 2:
                    col.docs[0]["stream_epochs"].append(
                        {"ledger_id": "race.led", "stream_key": "sid-winner.e2"}
                    )
                return None
            return await orig_fau(filt, update, **kw)

        with patch.object(col, "find_one_and_update", side_effect=_epoch_race):
            ep3 = await s2.set_stream_epoch("sid-winner", "race.led", "sid-winner.e3")
        self.assertEqual(ep3.active_stream_key("race.led"), "sid-winner.e3")
        with self.assertRaises(PrivacyError):
            await s2.set_stream_epoch("missing", "users", "missing.e2")

        # set_stream_epoch CAS (initial absent epoch, transition, stale mismatch, missing).
        mc1 = await s2.set_stream_epoch(
            "sid-winner", "cas.led", "sid-winner.e2", expected_stream_key="sid-winner"
        )
        self.assertEqual(mc1.active_stream_key("cas.led"), "sid-winner.e2")
        with self.assertRaisesRegex(ValueError, "Cannot activate epoch"):
            await s2.set_stream_epoch(
                "sid-winner", "cas.led", "sid-winner.e9", expected_stream_key="sid-winner"
            )
        cur_mc = await s2.get_by_subject_id("sid-winner")
        assert cur_mc is not None
        self.assertEqual(cur_mc.active_stream_key("cas.led"), "sid-winner.e2")
        mc2 = await s2.set_stream_epoch(
            "sid-winner", "cas.led", "sid-winner.e3", expected_stream_key="sid-winner.e2"
        )
        self.assertEqual(mc2.active_stream_key("cas.led"), "sid-winner.e3")
        with self.assertRaises(PrivacyError):
            await s2.set_stream_epoch(
                "missing", "cas.led", "missing.e2", expected_stream_key="missing"
            )

        # rename_external_id.
        self.assertEqual(await s2.rename_external_id("alice", "alice"), mc2)
        self.assertIsNone(await s2.rename_external_id("missing", "new"))
        with self.assertRaises(ValueError):
            await s2.rename_external_id("alice", "bob")
        ren = await s2.rename_external_id("alice", "alice2")
        assert ren is not None
        self.assertEqual(ren.subject_id, "sid-winner")
        self.assertEqual(ren.active_stream_key("tenant.users.v1"), "sid-winner.e3")
        self.assertIsNone(await s2.get_by_external_id("alice"))

        # Deletes.
        self.assertEqual(await s2.delete_by_external_id("alice2"), "sid-winner")
        self.assertIsNone(await s2.delete_by_external_id("alice2"))
        self.assertTrue(await s2.delete_by_subject_id(g1.subject_id))
        self.assertFalse(await s2.delete_by_subject_id(g1.subject_id))


class TestDaprStateSubjectStore(unittest.IsolatedAsyncioTestCase):
    async def test_validation_lifecycle_crud_cas_and_races(self) -> None:
        sidecar = FakeDaprSidecar("statestore")
        shared_http = DaprHttpClient(client=sidecar.client())
        shared_storage = DaprStateLedgerStorage(store_name="statestore", http=shared_http)
        with self.assertRaises(ValueError):
            DaprStateSubjectStore(shared_storage, dapr_http_url="http://localhost:3500")
        with self.assertRaises(ValueError):
            DaprStateSubjectStore(shared_storage, client=sidecar.client())
        with self.assertRaises(ValueError):
            DaprStateSubjectStore(shared_storage, transport=sidecar.transport())
        with self.assertRaises(ValueError):
            DaprStateSubjectStore(shared_storage, http=shared_http)

        # Wrapping shared storage does not close caller's client.
        wrapped = DaprStateSubjectStore(shared_storage)
        async with wrapped:
            await wrapped.ensure_indexes()
        self.assertEqual(sidecar.aclose_count, 0)

        # Standalone mode with transport.
        standalone = DaprStateSubjectStore(store_name="statestore", transport=sidecar.transport())
        async with standalone:
            await standalone.ensure_indexes()

            # Concurrent get_or_create yields one winner.
            r1, r2 = await asyncio.gather(
                standalone.get_or_create("alice", lambda: _rec("sid-a1", "alice")),
                standalone.get_or_create("alice", lambda: _rec("sid-a2", "alice")),
            )
            self.assertEqual(r1.subject_id, r2.subject_id)
            self.assertEqual(
                (
                    await standalone.get_or_create("alice", lambda: _rec("sid-a3", "alice"))
                ).subject_id,
                r1.subject_id,
            )

            # Conflict with no winner raises PrivacyError.
            sidecar.inject_conflict_on_next_tx = True
            with self.assertRaisesRegex(PrivacyError, "Failed to resolve"):
                await standalone.get_or_create("ghost", lambda: _rec("sid-g", "ghost"))

            # Conflict where winner landed concurrently returns the winner.
            def _seed_race_winner(body: dict[str, Any]) -> None:
                ek, ik = standalone._ext_key("racer"), standalone._id_key("sid-rwin")
                pk = standalone._meta["partitionKey"]
                sidecar.items[ek] = ({"subject_id": "sid-rwin"}, 1)
                sidecar.items[ik] = (
                    {
                        "external_id": "racer",
                        "wrapped_dek": "Z" * 44,
                        "stream_epochs": {},
                    },
                    1,
                )
                sidecar.partitions[ek] = pk
                sidecar.partitions[ik] = pk

            sidecar.on_before_transaction = _seed_race_winner
            sidecar.inject_conflict_on_next_tx = True
            rwin = await standalone.get_or_create("racer", lambda: _rec("sid-rlose", "racer"))
            self.assertEqual(rwin.subject_id, "sid-rwin")

            # Bulk get (empty + partial).
            self.assertEqual(await standalone.get_many_by_subject_ids([]), {})
            bulk = await standalone.get_many_by_subject_ids([r1.subject_id, "missing"])
            self.assertEqual(set(bulk), {r1.subject_id})

            # set_stream_epoch: CAS retry handles transient 409, raises on exhaustion.
            orig_save = standalone._http.state_save
            save_calls = 0

            async def _flake_once(*args: Any, **kwargs: Any) -> Any:
                nonlocal save_calls
                save_calls += 1
                if save_calls == 1:
                    raise PreconditionFailedError("etag mismatch")
                return await orig_save(*args, **kwargs)

            with patch.object(standalone._http, "state_save", side_effect=_flake_once):
                ep1 = await standalone.set_stream_epoch(
                    r1.subject_id, "users", f"{r1.subject_id}.e2"
                )
            self.assertEqual(ep1.active_stream_key("users"), f"{r1.subject_id}.e2")

            with patch.object(
                standalone._http, "state_save", side_effect=PreconditionFailedError("always")
            ):
                with self.assertRaises(PreconditionFailedError):
                    await standalone.set_stream_epoch(r1.subject_id, "users", f"{r1.subject_id}.e3")

            with self.assertRaises(PrivacyError):
                await standalone.set_stream_epoch("missing", "users", "missing.e2")

            # set_stream_epoch CAS (absent epoch, transition, stale mismatch after ETag retry).
            dc1 = await standalone.set_stream_epoch(
                r1.subject_id, "cas_led", f"{r1.subject_id}.e2", expected_stream_key=r1.subject_id
            )
            self.assertEqual(dc1.active_stream_key("cas_led"), f"{r1.subject_id}.e2")
            with self.assertRaisesRegex(ValueError, "Cannot activate epoch"):
                await standalone.set_stream_epoch(
                    r1.subject_id,
                    "cas_led",
                    f"{r1.subject_id}.e9",
                    expected_stream_key=r1.subject_id,
                )
            dc2 = await standalone.set_stream_epoch(
                r1.subject_id,
                "cas_led",
                f"{r1.subject_id}.e3",
                expected_stream_key=f"{r1.subject_id}.e2",
            )
            self.assertEqual(dc2.active_stream_key("cas_led"), f"{r1.subject_id}.e3")
            # Simulate concurrent epoch update landing before retry re-read.
            cas_save_calls = 0

            async def _conflict_with_winner(*args: Any, **kwargs: Any) -> Any:
                nonlocal cas_save_calls
                cas_save_calls += 1
                ik = standalone._id_key(r1.subject_id)
                cur_raw, cur_ver = sidecar.items[ik]
                sidecar.items[ik] = (
                    {
                        **cur_raw,
                        "stream_epochs": {
                            **(cur_raw.get("stream_epochs") or {}),
                            "cas_led": f"{r1.subject_id}.e4",
                        },
                    },
                    cur_ver + 1,
                )
                raise PreconditionFailedError("etag mismatch")

            with patch.object(standalone._http, "state_save", side_effect=_conflict_with_winner):
                with self.assertRaisesRegex(ValueError, "Cannot activate epoch"):
                    await standalone.set_stream_epoch(
                        r1.subject_id,
                        "cas_led",
                        f"{r1.subject_id}.e5",
                        expected_stream_key=f"{r1.subject_id}.e3",
                    )
            self.assertEqual(cas_save_calls, 1)
            cur_dc = await standalone.get_by_subject_id(r1.subject_id)
            assert cur_dc is not None
            self.assertEqual(cur_dc.active_stream_key("cas_led"), f"{r1.subject_id}.e4")
            with self.assertRaises(PrivacyError):
                await standalone.set_stream_epoch(
                    "missing", "cas_led", "missing.e2", expected_stream_key="missing"
                )

            # rename_external_id: idempotent, missing, duplicate, dangling, races, ok.
            self.assertEqual(await standalone.rename_external_id("alice", "alice"), cur_dc)
            self.assertIsNone(await standalone.rename_external_id("missing", "x"))
            bob = await standalone.get_or_create("bob", lambda: _rec("sid-bob", "bob"))
            with self.assertRaises(ValueError):
                await standalone.rename_external_id("alice", "bob")

            # Dangling ext key with missing id record returns None.
            sidecar.items[standalone._ext_key("dangling")] = ({"subject_id": "gone"}, 1)
            sidecar.partitions[standalone._ext_key("dangling")] = standalone._meta["partitionKey"]
            self.assertIsNone(await standalone.rename_external_id("dangling", "new-d"))

            # Conflict where new key was concurrently created raises ValueError.
            def _race_create_new(body: dict[str, Any]) -> None:
                nk = standalone._ext_key("alice-race")
                sidecar.items[nk] = ({"subject_id": "other"}, 1)
                sidecar.partitions[nk] = standalone._meta["partitionKey"]

            sidecar.on_before_transaction = _race_create_new
            sidecar.inject_conflict_on_next_tx = True
            with self.assertRaises(ValueError):
                await standalone.rename_external_id("alice", "alice-race")

            # Conflict where new key does NOT exist re-raises PreconditionFailedError.
            sidecar.inject_conflict_on_next_tx = True
            with self.assertRaises(PreconditionFailedError):
                await standalone.rename_external_id("alice", "alice-tmp")

            ren = await standalone.rename_external_id("alice", "alice2")
            assert ren is not None
            self.assertEqual(ren.subject_id, r1.subject_id)
            self.assertEqual(ren.active_stream_key("users"), f"{r1.subject_id}.e2")
            self.assertIsNone(await standalone.get_by_external_id("alice"))

            # Atomic 2-key transaction deletes.
            req_before = len(sidecar.requests)
            self.assertEqual(await standalone.delete_by_external_id("alice2"), r1.subject_id)
            tx_reqs = [r for r in sidecar.requests[req_before:] if "/transaction" in r[1]]
            self.assertEqual(len(tx_reqs), 1)
            self.assertEqual(len(tx_reqs[0][3]["operations"]), 2)
            self.assertEqual({op["operation"] for op in tx_reqs[0][3]["operations"]}, {"delete"})
            self.assertIsNone(await standalone.delete_by_external_id("alice2"))
            self.assertTrue(await standalone.delete_by_subject_id(bob.subject_id))
            self.assertFalse(await standalone.delete_by_subject_id(bob.subject_id))
        self.assertGreaterEqual(sidecar.aclose_count, 1)


class TestFactories(unittest.IsolatedAsyncioTestCase):
    async def test_create_subject_store_and_privacy_manager(self) -> None:
        wrapper = LocalAesKeyWrapper(b"k" * 32)
        pg = PostgresLedgerStorage(pool=_FakePgPool())
        self.assertIsInstance(create_subject_store(pg), PostgresSubjectStore)
        mongo = MongoLedgerStorage(FakeAsyncDatabase())
        self.assertIsInstance(create_subject_store(mongo), MongoSubjectStore)
        dapr = DaprStateLedgerStorage(
            store_name="statestore", http=DaprHttpClient(client=FakeDaprSidecar().client())
        )
        self.assertIsInstance(create_subject_store(dapr), DaprStateSubjectStore)
        mem = InMemoryLedgerStorage()
        s1 = create_subject_store(mem)
        s2 = create_subject_store(mem)
        self.assertIsInstance(s1, InMemorySubjectStore)
        self.assertIsNot(s1, s2)
        pm = create_privacy_manager(mem, key_wrapper=wrapper)
        self.assertIsInstance(pm, PrivacyManager)
        self.assertIsInstance(pm.store, InMemorySubjectStore)
        with self.assertRaisesRegex(TypeError, "Unsupported LedgerStorage"):
            create_subject_store(object())  # type: ignore[arg-type]

        # Opt-in CachingSubjectStore wiring via factory kwargs.
        cached_pg = create_subject_store(pg, cache_ttl_seconds=120.0, cache_max_entries=50)
        self.assertIsInstance(cached_pg, CachingSubjectStore)
        self.assertEqual(cached_pg.ttl_seconds, 120.0)
        self.assertEqual(cached_pg.max_entries, 50)
        cached_mem = create_subject_store(mem, cache_ttl_seconds=60.0)
        self.assertIsInstance(cached_mem, CachingSubjectStore)
        cached_pm = create_privacy_manager(
            mem, key_wrapper=wrapper, cache_ttl_seconds=30.0, cache_max_entries=20
        )
        self.assertIsInstance(cached_pm.store, CachingSubjectStore)
        self.assertEqual(cached_pm.store.ttl_seconds, 30.0)
        self.assertEqual(cached_pm.store.max_entries, 20)


class _SpySubjectStore:
    def __init__(self, inner: InMemorySubjectStore) -> None:
        self._inner = inner
        self.calls: list[str] = []
        self.last_many: list[str] = []
        self.hook: Any = None
        self.closed = False
        self.indexed = False

    async def ensure_indexes(self) -> None:
        self.calls.append("ensure_indexes")
        self.indexed = True
        await self._inner.ensure_indexes()

    async def close(self) -> None:
        self.calls.append("close")
        self.closed = True
        await self._inner.close()

    async def get_or_create(self, external_id: str, make_record: Any) -> SubjectRecord:
        self.calls.append("get_or_create")
        if self.hook is not None:
            await self.hook()
        return await self._inner.get_or_create(external_id, make_record)

    async def get_by_external_id(self, external_id: str) -> SubjectRecord | None:
        self.calls.append("get_by_external_id")
        if self.hook is not None:
            await self.hook()
        return await self._inner.get_by_external_id(external_id)

    async def get_by_subject_id(self, subject_id: str) -> SubjectRecord | None:
        self.calls.append("get_by_subject_id")
        if self.hook is not None:
            await self.hook()
        return await self._inner.get_by_subject_id(subject_id)

    async def get_many_by_subject_ids(self, subject_ids: Any) -> dict[str, SubjectRecord]:
        self.calls.append("get_many_by_subject_ids")
        self.last_many = list(subject_ids)
        if self.hook is not None:
            await self.hook()
        return await self._inner.get_many_by_subject_ids(subject_ids)

    async def set_stream_epoch(
        self,
        subject_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        expected_stream_key: str | None = None,
    ) -> SubjectRecord:
        self.calls.append("set_stream_epoch")
        return await self._inner.set_stream_epoch(
            subject_id, ledger_id, stream_key, expected_stream_key=expected_stream_key
        )

    async def rename_external_id(
        self, old_external_id: str, new_external_id: str
    ) -> SubjectRecord | None:
        self.calls.append("rename_external_id")
        return await self._inner.rename_external_id(old_external_id, new_external_id)

    async def delete_by_external_id(self, external_id: str) -> str | None:
        self.calls.append("delete_by_external_id")
        return await self._inner.delete_by_external_id(external_id)

    async def delete_by_subject_id(self, subject_id: str) -> bool:
        self.calls.append("delete_by_subject_id")
        return await self._inner.delete_by_subject_id(subject_id)


class TestCachingSubjectStore(unittest.IsolatedAsyncioTestCase):
    async def test_validation(self) -> None:
        inner = InMemorySubjectStore()
        with self.assertRaisesRegex(ValueError, "inner store is required"):
            CachingSubjectStore(None)  # type: ignore[arg-type]
        for bad_ttl in (None, 0, -1.0, float("nan"), float("inf"), True):
            with self.assertRaises(ValueError):
                CachingSubjectStore(inner, ttl_seconds=bad_ttl)  # type: ignore[arg-type]
        for bad_max in (None, 0, -5, True):
            with self.assertRaises(ValueError):
                CachingSubjectStore(inner, max_entries=bad_max)  # type: ignore[arg-type]

    async def test_ttl_no_sliding_refresh_lru_and_negative_caching(self) -> None:
        now = 100.0
        inner = InMemorySubjectStore()
        spy = _SpySubjectStore(inner)
        async with CachingSubjectStore(
            spy, ttl_seconds=10.0, max_entries=2, clock=lambda: now
        ) as cache:
            await cache.ensure_indexes()
            self.assertTrue(spy.indexed)

            # Negative lookups are never cached.
            self.assertIsNone(await cache.get_by_external_id("missing"))
            self.assertIsNone(await cache.get_by_external_id("missing"))
            self.assertIsNone(await cache.get_by_subject_id("missing-sid"))
            self.assertEqual(spy.calls.count("get_by_external_id"), 2)
            self.assertEqual(spy.calls.count("get_by_subject_id"), 1)

            # get_or_create caches miss and serves fresh hit without calling make_record.
            a = await cache.get_or_create("alice", lambda: _rec("sid-a", "alice"))
            spy.calls.clear()
            made = False

            async def _should_not_run() -> SubjectRecord:
                nonlocal made
                made = True
                return await _rec("sid-x", "alice")

            self.assertEqual(await cache.get_or_create("alice", _should_not_run), a)
            self.assertFalse(made)
            self.assertEqual(spy.calls, [])

            # Load-time TTL does not slide when read before expiry.
            now = 105.0
            self.assertEqual(await cache.get_by_subject_id("sid-a"), a)
            self.assertEqual(await cache.get_by_external_id("alice"), a)
            self.assertEqual(spy.calls, [])
            now = 110.0
            self.assertEqual(await cache.get_by_subject_id("sid-a"), a)
            self.assertEqual(spy.calls, ["get_by_subject_id"])

            # LRU eviction removes oldest entry from both maps.
            spy.calls.clear()
            b = await cache.get_or_create("bob", lambda: _rec("sid-b", "bob"))
            now = 111.0
            await cache.get_by_external_id("alice")  # touch alice so bob is LRU
            c = await cache.get_or_create("carol", lambda: _rec("sid-c", "carol"))
            self.assertEqual(c.subject_id, "sid-c")
            self.assertNotIn("sid-b", cache._by_sid)
            self.assertNotIn("bob", cache._ext_to_sid)
            self.assertIn("sid-a", cache._by_sid)
            self.assertEqual(b.subject_id, "sid-b")

            # get_many_by_subject_ids: empty, partial miss, full hit, missing not cached.
            spy.calls.clear()
            self.assertEqual(await cache.get_many_by_subject_ids([]), {})
            self.assertEqual(spy.calls, [])
            got = await cache.get_many_by_subject_ids(["sid-a", "sid-b", "unknown", "sid-a"])
            self.assertEqual(set(got), {"sid-a", "sid-b"})
            self.assertEqual(spy.calls, ["get_many_by_subject_ids"])
            self.assertEqual(spy.last_many, ["sid-b", "unknown"])
            self.assertNotIn("unknown", cache._by_sid)
        self.assertTrue(spy.closed)

    async def test_mutations_remote_updates_and_generation_guard(self) -> None:
        inner = InMemorySubjectStore()
        spy = _SpySubjectStore(inner)
        cache = CachingSubjectStore(spy, ttl_seconds=60.0, max_entries=10)
        a = await cache.get_or_create("alice", lambda: _rec("sid-a", "alice"))

        # set_stream_epoch updates cache; failure evicts stale record.
        upd = await cache.set_stream_epoch("sid-a", "users", "sid-a.e2")
        self.assertEqual(upd.active_stream_key("users"), "sid-a.e2")
        spy.calls.clear()
        cached_a = await cache.get_by_subject_id("sid-a")
        assert cached_a is not None
        self.assertEqual(cached_a.active_stream_key("users"), "sid-a.e2")
        self.assertEqual(spy.calls, [])
        with self.assertRaises(PrivacyError):
            await cache.set_stream_epoch("sid-missing", "users", "sid-missing.e2")
        cache._store_record(a)
        with patch.object(inner, "set_stream_epoch", side_effect=PrivacyError("boom")):
            with self.assertRaises(PrivacyError):
                await cache.set_stream_epoch("sid-a", "users", "sid-a.e3")
        self.assertNotIn("sid-a", cache._by_sid)

        # rename_external_id updates cache and handles missing.
        await cache.get_by_external_id("alice")
        ren = await cache.rename_external_id("alice", "alice2")
        assert ren is not None
        self.assertIsNone(await cache.get_by_external_id("alice"))
        spy.calls.clear()
        self.assertEqual(await cache.get_by_external_id("alice2"), ren)
        self.assertEqual(spy.calls, [])
        self.assertIsNone(await cache.rename_external_id("missing", "missing2"))

        # delete_by_external_id and delete_by_subject_id evict immediately (incl. missing).
        self.assertEqual(await cache.delete_by_external_id("alice2"), "sid-a")
        self.assertNotIn("sid-a", cache._by_sid)
        self.assertNotIn("alice2", cache._ext_to_sid)
        self.assertIsNone(await cache.delete_by_external_id("alice2"))
        b = await cache.get_or_create("bob", lambda: _rec("sid-b", "bob"))
        self.assertTrue(await cache.delete_by_subject_id(b.subject_id))
        self.assertNotIn("sid-b", cache._by_sid)
        self.assertFalse(await cache.delete_by_subject_id(b.subject_id))

        # Remote rename (same sid, new ext) and delete+recreate (same ext, new sid).
        cache._store_record(await _rec("sid-r1", "ext-old"))
        cache._store_record(await _rec("sid-r1", "ext-new"))
        self.assertNotIn("ext-old", cache._ext_to_sid)
        self.assertEqual(cache._ext_to_sid["ext-new"], "sid-r1")
        cache._store_record(await _rec("sid-r2", "ext-new"))
        self.assertNotIn("sid-r1", cache._by_sid)
        self.assertEqual(cache._ext_to_sid["ext-new"], "sid-r2")

        # Generation guard prevents mid-flight reads from repopulating after clear_cache().
        cache.clear_cache()

        async def _clear_mid_flight() -> None:
            cache.clear_cache()

        await inner.get_or_create("carol", lambda: _rec("sid-c", "carol"))
        spy.hook = _clear_mid_flight
        await cache.get_by_external_id("carol")
        self.assertNotIn("sid-c", cache._by_sid)
        await cache.get_by_subject_id("sid-c")
        self.assertNotIn("sid-c", cache._by_sid)
        await cache.get_many_by_subject_ids(["sid-c"])
        self.assertNotIn("sid-c", cache._by_sid)
        await cache.get_or_create("dave", lambda: _rec("sid-d", "dave"))
        self.assertNotIn("sid-d", cache._by_sid)

    async def test_mutation_generation_guard_and_failure_eviction(self) -> None:
        inner = InMemorySubjectStore()
        cache = CachingSubjectStore(inner, ttl_seconds=60.0, max_entries=10)

        # 1a. set_stream_epoch racing with mid-flight clear_cache()
        await cache.get_or_create("alice", lambda: _rec("sid-a", "alice"))
        orig_set_epoch = inner.set_stream_epoch

        async def _epoch_with_clear(
            subject_id: str,
            ledger_id: str,
            stream_key: str,
            *,
            expected_stream_key: str | None = None,
        ) -> SubjectRecord:
            rec = await orig_set_epoch(
                subject_id, ledger_id, stream_key, expected_stream_key=expected_stream_key
            )
            cache.clear_cache()
            return rec

        with patch.object(inner, "set_stream_epoch", side_effect=_epoch_with_clear):
            upd = await cache.set_stream_epoch("sid-a", "users", "sid-a.e2")
        self.assertEqual(upd.active_stream_key("users"), "sid-a.e2")
        self.assertNotIn("sid-a", cache._by_sid)
        self.assertNotIn("alice", cache._ext_to_sid)

        # 1b. set_stream_epoch racing with mid-flight delete_by_subject_id()
        await cache.get_by_subject_id("sid-a")
        self.assertIn("sid-a", cache._by_sid)

        async def _epoch_with_delete(
            subject_id: str,
            ledger_id: str,
            stream_key: str,
            *,
            expected_stream_key: str | None = None,
        ) -> SubjectRecord:
            rec = await orig_set_epoch(
                subject_id, ledger_id, stream_key, expected_stream_key=expected_stream_key
            )
            self.assertTrue(await cache.delete_by_subject_id(subject_id))
            return rec

        with patch.object(inner, "set_stream_epoch", side_effect=_epoch_with_delete):
            upd2 = await cache.set_stream_epoch("sid-a", "users", "sid-a.e3")
        self.assertEqual(upd2.active_stream_key("users"), "sid-a.e3")
        self.assertNotIn("sid-a", cache._by_sid)
        self.assertNotIn("alice", cache._ext_to_sid)
        self.assertIsNone(await cache.get_by_subject_id("sid-a"))

        # 2a. rename_external_id racing with mid-flight clear_cache()
        await cache.get_or_create("bob", lambda: _rec("sid-b", "bob"))
        orig_rename = inner.rename_external_id

        async def _rename_with_clear(old_ext: str, new_ext: str) -> SubjectRecord | None:
            rec = await orig_rename(old_ext, new_ext)
            cache.clear_cache()
            return rec

        with patch.object(inner, "rename_external_id", side_effect=_rename_with_clear):
            ren = await cache.rename_external_id("bob", "bob2")
        assert ren is not None
        self.assertEqual(ren.external_id, "bob2")
        self.assertNotIn("bob", cache._ext_to_sid)
        self.assertNotIn("bob2", cache._ext_to_sid)
        self.assertNotIn("sid-b", cache._by_sid)

        # 2b. rename_external_id racing with overlapping delete_by_external_id()
        await cache.get_by_external_id("bob2")
        self.assertIn("bob2", cache._ext_to_sid)

        async def _rename_with_delete(old_ext: str, new_ext: str) -> SubjectRecord | None:
            rec = await orig_rename(old_ext, new_ext)
            self.assertEqual(await cache.delete_by_external_id(new_ext), "sid-b")
            return rec

        with patch.object(inner, "rename_external_id", side_effect=_rename_with_delete):
            ren2 = await cache.rename_external_id("bob2", "bob3")
        assert ren2 is not None
        self.assertEqual(ren2.external_id, "bob3")
        self.assertNotIn("bob2", cache._ext_to_sid)
        self.assertNotIn("bob3", cache._ext_to_sid)
        self.assertNotIn("sid-b", cache._by_sid)
        self.assertIsNone(await cache.get_by_external_id("bob3"))

        # 3. Backend exceptions preserve original error, evict entries, and bump _generation by 2.
        await cache.get_or_create("u1", lambda: _rec("sid-1", "u1"))
        gen = cache._generation
        err1 = RuntimeError("epoch fail")
        with patch.object(inner, "set_stream_epoch", side_effect=err1):
            with self.assertRaises(RuntimeError) as ctx1:
                await cache.set_stream_epoch("sid-1", "users", "sid-1.e2")
        self.assertIs(ctx1.exception, err1)
        self.assertNotIn("sid-1", cache._by_sid)
        self.assertNotIn("u1", cache._ext_to_sid)
        self.assertEqual(cache._generation, gen + 2)

        await cache.get_or_create("u-old", lambda: _rec("sid-old", "u-old"))
        await cache.get_or_create("u-new", lambda: _rec("sid-new", "u-new"))
        gen = cache._generation
        err2 = RuntimeError("rename fail")
        with patch.object(inner, "rename_external_id", side_effect=err2):
            with self.assertRaises(RuntimeError) as ctx2:
                await cache.rename_external_id("u-old", "u-new")
        self.assertIs(ctx2.exception, err2)
        self.assertNotIn("sid-old", cache._by_sid)
        self.assertNotIn("u-old", cache._ext_to_sid)
        self.assertNotIn("sid-new", cache._by_sid)
        self.assertNotIn("u-new", cache._ext_to_sid)
        self.assertEqual(cache._generation, gen + 2)

        await cache.get_or_create("u-de", lambda: _rec("sid-de", "u-de"))
        gen = cache._generation
        err3 = RuntimeError("delete ext fail")
        with patch.object(inner, "delete_by_external_id", side_effect=err3):
            with self.assertRaises(RuntimeError) as ctx3:
                await cache.delete_by_external_id("u-de")
        self.assertIs(ctx3.exception, err3)
        self.assertNotIn("sid-de", cache._by_sid)
        self.assertNotIn("u-de", cache._ext_to_sid)
        self.assertEqual(cache._generation, gen + 2)

        await cache.get_or_create("u-ds", lambda: _rec("sid-ds", "u-ds"))
        gen = cache._generation
        err4 = RuntimeError("delete sid fail")
        with patch.object(inner, "delete_by_subject_id", side_effect=err4):
            with self.assertRaises(RuntimeError) as ctx4:
                await cache.delete_by_subject_id("sid-ds")
        self.assertIs(ctx4.exception, err4)
        self.assertNotIn("sid-ds", cache._by_sid)
        self.assertNotIn("u-ds", cache._ext_to_sid)
        self.assertEqual(cache._generation, gen + 2)


if __name__ == "__main__":
    unittest.main()
