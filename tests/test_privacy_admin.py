from __future__ import annotations

import base64
import json
import sys
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_dapr import FakeDaprSidecar  # noqa: E402
from _fake_mongo import FakeAsyncDatabase  # noqa: E402

from dapr_ledger._privacy_dapr import (  # noqa: E402
    DaprStateSubjectStore,
    _parse_cache_epoch,
    _parse_subject_index,
)
from dapr_ledger.dapr_http import DaprHttpClient  # noqa: E402
from dapr_ledger.errors import PreconditionFailedError, PrivacyError, StorageUnavailableError  # noqa: E402
from dapr_ledger.mongo import MongoLedgerStorage  # noqa: E402
from dapr_ledger.postgres import PostgresLedgerStorage  # noqa: E402
from dapr_ledger.privacy import (  # noqa: E402
    InMemorySubjectStore,
    LocalAesKeyWrapper,
    SubjectRecord,
)
from dapr_ledger.privacy_admin import (  # noqa: E402
    bump_cache_epoch,
    get_cache_epoch,
    get_kek_inventory,
    grant_mongo_ops_role_js,
    grant_mongo_producer_subjects_role_js,
    grant_postgres_ops_role_sql,
    grant_postgres_producer_subjects_role_sql,
    list_subjects,
    parse_wrapped_dek_key_id,
    rewrap_subject_deks,
    unwrap_subject_store,
)
from dapr_ledger.privacy_cache import CachingSubjectStore  # noqa: E402
from dapr_ledger.privacy_stores import (  # noqa: E402
    MongoSubjectStore,
    PostgresSubjectStore,
    create_privacy_manager,
    create_subject_store,
)
from dapr_ledger.testing import InMemoryLedgerStorage  # noqa: E402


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
    def __init__(self, pool: _AdminPgPool) -> None:
        self._pool = pool
        self.autocommit = True

    def transaction(self) -> _PgTx:
        return _PgTx()

    async def execute(self, query: Any, params: tuple[Any, ...] = ()) -> _PgCursor:
        sql_text = query.as_string(None) if hasattr(query, "as_string") else str(query)
        self._pool.statements.append((sql_text, params))
        if sql_text.startswith("CREATE TABLE"):
            return _PgCursor([])
        if "SELECT epoch FROM" in sql_text:
            if self._pool.epoch is None:
                return _PgCursor([])
            return _PgCursor([(self._pool.epoch,)])
        if "ON CONFLICT (key) DO UPDATE SET epoch" in sql_text:
            self._pool.epoch = 1 if self._pool.epoch is None else self._pool.epoch + 1
            return _PgCursor([(self._pool.epoch,)])
        if "INSERT INTO" in sql_text and "ON CONFLICT (external_id)" in sql_text:
            sid, ext, dek, epochs_json = params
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
        if "WHERE external_id = %s" in sql_text and sql_text.startswith("SELECT"):
            sid = self._pool.by_ext.get(params[0])
            return _PgCursor([self._row(self._pool.by_sid[sid])]) if sid else _PgCursor([])
        if "WHERE subject_id = %s" in sql_text and sql_text.startswith("SELECT"):
            rec = self._pool.by_sid.get(params[0])
            return _PgCursor([self._row(rec)]) if rec is not None else _PgCursor([])
        if "ORDER BY external_id ASC, subject_id ASC" in sql_text:
            rows = list(self._pool.by_sid.values())
            if params:
                ext_pat, sid_pat = params
                needle = (
                    ext_pat.strip("%").replace("\\%", "%").replace("\\_", "_").replace("\\\\", "\\")
                )
                sid_pfx = (
                    sid_pat.rstrip("%")
                    .replace("\\%", "%")
                    .replace("\\_", "_")
                    .replace("\\\\", "\\")
                )
                rows = [
                    r
                    for r in rows
                    if needle.lower() in r["external_id"].lower()
                    or r["subject_id"].startswith(sid_pfx)
                ]
            rows.sort(key=lambda r: (r["external_id"], r["subject_id"]))
            return _PgCursor([self._row(r) for r in rows])
        if "SET wrapped_dek = %s WHERE subject_id = %s AND wrapped_dek = %s" in sql_text:
            new_dek, sid, old_dek = params
            if self._pool.inject_rewrap_conflict:
                self._pool.inject_rewrap_conflict = False
                return _PgCursor([])
            rec = self._pool.by_sid.get(sid)
            if rec is None or rec["wrapped_dek"] != bytes(old_dek):
                return _PgCursor([])
            rec["wrapped_dek"] = bytes(new_dek)
            return _PgCursor([(sid,)])
        raise AssertionError(f"Unexpected SQL: {sql_text}")

    @staticmethod
    def _row(rec: dict[str, Any]) -> tuple[Any, ...]:
        return (rec["subject_id"], rec["external_id"], rec["wrapped_dek"], rec["stream_epochs"])


class _PgConnCtx:
    def __init__(self, pool: _AdminPgPool) -> None:
        self._pool = pool

    async def __aenter__(self) -> _PgConn:
        return _PgConn(self._pool)

    async def __aexit__(self, *_: Any) -> None:
        return None


class _AdminPgPool:
    def __init__(self) -> None:
        self.by_sid: dict[str, dict[str, Any]] = {}
        self.by_ext: dict[str, str] = {}
        self.epoch: int | None = None
        self.statements: list[tuple[str, tuple[Any, ...]]] = []
        self.inject_rewrap_conflict = False

    def connection(self) -> _PgConnCtx:
        return _PgConnCtx(self)


class TestPrivacyAdminHelpers(unittest.IsolatedAsyncioTestCase):
    def test_parse_wrapped_dek_key_id(self) -> None:
        self.assertIsNone(parse_wrapped_dek_key_id(b"rawbytes"))
        self.assertIsNone(parse_wrapped_dek_key_id(b"kw:v1:missingcolon"))
        self.assertIsNone(parse_wrapped_dek_key_id(b"kw:v1:emptyblob:"))
        self.assertIsNone(parse_wrapped_dek_key_id(b"kw:v1:\xff\xfe:blob"))
        self.assertIsNone(parse_wrapped_dek_key_id(b"kw:v1:bad key!:blob"))
        self.assertEqual(parse_wrapped_dek_key_id(b"kw:v1:k1:ciphertext"), "k1")
        self.assertEqual(parse_wrapped_dek_key_id(b"kw:v1:prod_2027-01.a:xyz"), "prod_2027-01.a")

    def test_unwrap_subject_store_and_dapr_parsers(self) -> None:
        mem = InMemorySubjectStore()
        c1 = CachingSubjectStore(mem, ttl_seconds=10.0)
        c2 = CachingSubjectStore(c1, ttl_seconds=10.0)
        self.assertIs(unwrap_subject_store(mem), mem)
        self.assertIs(unwrap_subject_store(c2), mem)

        self.assertEqual(_parse_subject_index(None), set())
        self.assertEqual(_parse_subject_index(["a", "", 1, "b"]), {"a", "b"})
        with self.assertRaises(PrivacyError):
            _parse_subject_index({"bad": True})

        self.assertEqual(_parse_cache_epoch(None), 0)
        self.assertEqual(_parse_cache_epoch({"epoch": 7}), 7)
        for bad in ("nope", {"epoch": True}, {"epoch": -1}, {"epoch": "1"}):
            with self.assertRaises(PrivacyError):
                _parse_cache_epoch(bad)

    async def test_unsupported_store_and_factory_epoch_validation(self) -> None:
        class _NoEpochStore:
            pass

        with self.assertRaises(TypeError):
            await list_subjects(_NoEpochStore())  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            await get_kek_inventory(_NoEpochStore())  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            await get_cache_epoch(_NoEpochStore())  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            await bump_cache_epoch(_NoEpochStore())  # type: ignore[arg-type]
        wrapper = LocalAesKeyWrapper(keys={"k1": b"1" * 32}, active_key_id="k1")
        with self.assertRaises(TypeError):
            await rewrap_subject_deks(_NoEpochStore(), wrapper)  # type: ignore[arg-type]
        from dapr_ledger.privacy_admin import _cas_replace_dek

        with self.assertRaises(TypeError):
            await _cas_replace_dek(_NoEpochStore(), "s", b"a", b"b")  # type: ignore[arg-type]

        class _NoCountCol:
            def find(self, *_a: Any, **_k: Any) -> Any:
                class _Cur:
                    async def to_list(self) -> list[dict[str, Any]]:
                        return []

                return _Cur()

        no_count_mongo = MongoSubjectStore(database={"dapr_ledger_subjects": _NoCountCol()})
        self.assertEqual((await list_subjects(no_count_mongo)).total, 0)

        mem_storage = InMemoryLedgerStorage()
        with self.assertRaisesRegex(ValueError, "cache_ttl_seconds"):
            create_subject_store(mem_storage, cache_epoch_poll_interval_seconds=5.0)
        pm = create_privacy_manager(
            mem_storage,
            key_wrapper=wrapper,
            cache_ttl_seconds=60.0,
            cache_epoch_poll_interval_seconds=5.0,
        )
        self.assertIsInstance(pm.store, CachingSubjectStore)
        assert isinstance(pm.store, CachingSubjectStore)
        self.assertEqual(pm.store.epoch_poll_interval_seconds, 5.0)

    async def test_all_backends_list_inventory_rewrap_and_epoch(self) -> None:
        w1 = LocalAesKeyWrapper(keys={"k1": b"1" * 32}, active_key_id="k1")
        w2 = LocalAesKeyWrapper(keys={"k1": b"1" * 32, "k2": b"2" * 32}, active_key_id="k2")

        async def _mk(
            sid: str, ext: str, dek: bytes, epochs: dict[str, str] | None = None
        ) -> SubjectRecord:
            return SubjectRecord(sid, ext, dek, epochs or {})

        async def _seed(store: Any) -> None:
            dek_a = await w1.wrap(b"a" * 32)
            dek_b = await w1.wrap(b"b" * 32)
            dek_c = await w2.wrap(b"c" * 32)
            await store.get_or_create(
                "alice@example.com",
                lambda: _mk("sid-alice", "alice@example.com", dek_a, {"users": "sid-alice.e2"}),
            )
            await store.get_or_create(
                "bob@example.com",
                lambda: _mk("sid-bob", "bob@example.com", dek_b),
            )
            await store.get_or_create(
                "carol@example.com",
                lambda: _mk("sid-carol", "carol@example.com", dek_c),
            )
            await store.get_or_create(
                "legacy",
                lambda: _mk("sid-legacy", "legacy", b"unprefixed-raw-dek"),
            )

        mem = InMemorySubjectStore()
        mongo = MongoSubjectStore(MongoLedgerStorage(FakeAsyncDatabase()))
        pg_pool = _AdminPgPool()
        pg = PostgresSubjectStore(PostgresLedgerStorage(pool=pg_pool))
        sidecar = FakeDaprSidecar("statestore")
        dapr = DaprStateSubjectStore(
            store_name="statestore", http=DaprHttpClient(client=sidecar.client())
        )

        for name, store in (("memory", mem), ("mongo", mongo), ("postgres", pg), ("dapr", dapr)):
            with self.subTest(backend=name):
                await _seed(store)
                # Cache epoch starts at 0 and increments monotonically.
                cached = CachingSubjectStore(store, ttl_seconds=60.0)
                self.assertEqual(await get_cache_epoch(cached), 0)
                self.assertEqual(await bump_cache_epoch(cached), 1)
                self.assertEqual(await bump_cache_epoch(cached), 2)
                self.assertEqual(await get_cache_epoch(store), 2)

                # Validation errors.
                with self.assertRaises(ValueError):
                    await list_subjects(store, limit=0)
                with self.assertRaises(ValueError):
                    await list_subjects(store, offset=-1)
                with self.assertRaises(ValueError):
                    await rewrap_subject_deks(store, w2, source_key_id="unknown")

                # Listing never exposes wrapped_dek and supports query/kek/pagination.
                page = await list_subjects(store, limit=2, offset=0)
                self.assertEqual(page.total, 4)
                self.assertTrue(page.has_more)
                self.assertEqual(
                    [i.external_id for i in page.items], ["alice@example.com", "bob@example.com"]
                )
                self.assertFalse(hasattr(page.items[0], "wrapped_dek"))
                self.assertEqual(page.items[0].stream_epochs, {"users": "sid-alice.e2"})

                p2 = await list_subjects(store, limit=2, offset=2)
                self.assertFalse(p2.has_more)
                self.assertEqual(len(p2.items), 2)

                q_ext = await list_subjects(store, query="ALICE")
                self.assertEqual([i.subject_id for i in q_ext.items], ["sid-alice"])
                q_sid = await list_subjects(store, query="sid-bo")
                self.assertEqual([i.subject_id for i in q_sid.items], ["sid-bob"])
                q_kek = await list_subjects(store, kek_key_id="k1")
                self.assertEqual({i.subject_id for i in q_kek.items}, {"sid-alice", "sid-bob"})

                inv = await get_kek_inventory(store)
                self.assertEqual(dict(inv.counts), {"k1": 2, "k2": 1})
                self.assertEqual(inv.total_subjects, 4)
                self.assertEqual(inv.unprefixed_count, 1)

                # Dry run leaves data untouched and reports remaining_source_count.
                dry = await rewrap_subject_deks(
                    store, w2, source_key_id="k1", batch_size=1, dry_run=True
                )
                self.assertEqual(
                    (dry.scanned, dry.rewrapped, dry.skipped, dry.remaining_source_count),
                    (4, 0, 2, 2),
                )

                # Batch rewrap of 1 record preserves external_id and stream_epochs.
                b1 = await rewrap_subject_deks(store, w2, source_key_id="k1", batch_size=1)
                self.assertEqual(
                    (b1.rewrapped, b1.conflicts, b1.remaining_source_count, b1.target_key_id),
                    (1, 0, 1, "k2"),
                )
                alice = await store.get_by_subject_id("sid-alice")
                assert alice is not None
                self.assertEqual(alice.external_id, "alice@example.com")
                self.assertEqual(alice.stream_epochs, {"users": "sid-alice.e2"})
                self.assertEqual(parse_wrapped_dek_key_id(alice.wrapped_dek), "k2")

                # Rewrap second k1 record (skipping legacy unprefixed key).
                b2 = await rewrap_subject_deks(store, w2, source_key_id="k1", batch_size=10)
                self.assertEqual((b2.rewrapped, b2.remaining_source_count), (1, 0))
                inv2 = await get_kek_inventory(store)
                self.assertEqual(dict(inv2.counts), {"k2": 3})

                # source_key_id == target_key_id keeps remaining_source_count accurate.
                same = await rewrap_subject_deks(store, w2, source_key_id="k2", batch_size=1)
                self.assertEqual((same.rewrapped, same.remaining_source_count), (1, 3))

                # Rewrap with source_key_id=None matches any key_id != target_key_id.
                legacy_k1 = await w1.wrap(b"z" * 32)
                await store.get_or_create(
                    "z-user",
                    lambda lk=legacy_k1: _mk("sid-z", "z-user", lk),
                )
                if name == "postgres":
                    pg_pool.inject_rewrap_conflict = True
                    conf = await rewrap_subject_deks(store, w2, source_key_id="k1", batch_size=1)
                    self.assertEqual(
                        (conf.rewrapped, conf.conflicts, conf.remaining_source_count), (0, 1, 1)
                    )
                elif name == "mongo":
                    col = mongo._collection()
                    orig_u = col.update_one

                    async def _miss(*_a: Any, **_k: Any) -> Any:
                        from _fake_mongo import UpdateResult

                        return UpdateResult(0)

                    with patch.object(col, "update_one", side_effect=_miss):
                        conf = await rewrap_subject_deks(
                            store, w2, source_key_id="k1", batch_size=1
                        )
                    self.assertEqual(
                        (conf.rewrapped, conf.conflicts, conf.remaining_source_count), (0, 1, 1)
                    )
                    col.update_one = orig_u
                elif name == "dapr":
                    # Missing/corrupted/mismatched/ETag conflict cases for Dapr CAS rewrap.
                    with patch.object(
                        dapr.http_client, "state_save", side_effect=PreconditionFailedError("race")
                    ):
                        conf = await rewrap_subject_deks(
                            store, w2, source_key_id="k1", batch_size=1
                        )
                    self.assertEqual(
                        (conf.rewrapped, conf.conflicts, conf.remaining_source_count), (0, 1, 1)
                    )
                    # Corrupt wrapped_dek on disk fails closed with PrivacyError on decode.
                    zk = dapr._id_key("sid-z")
                    raw_z, ver_z = sidecar.items[zk]
                    sidecar.items[zk] = ({**raw_z, "wrapped_dek": "!!!"}, ver_z + 1)
                    with self.assertRaises(PrivacyError):
                        await list_subjects(dapr, query="missing-x")
                    sidecar.items[zk] = (raw_z, ver_z + 2)
                else:
                    # InMemory conflict when wrapped_dek mutated before lock acquired.
                    orig_unwrap = w2.unwrap

                    async def _mutate_then_unwrap(blob: bytes, orig: Any = orig_unwrap) -> bytes:
                        mem._by_sid["sid-z"] = SubjectRecord("sid-z", "z-user", b"other", {})
                        return await orig(blob)

                    with patch.object(w2, "unwrap", side_effect=_mutate_then_unwrap):
                        conf = await rewrap_subject_deks(
                            store, w2, source_key_id="k1", batch_size=1
                        )
                    self.assertEqual(
                        (conf.rewrapped, conf.conflicts, conf.remaining_source_count), (0, 1, 1)
                    )

                # Ensure empty Dapr index returns [] cleanly.
                if name == "dapr":
                    empty_sidecar = FakeDaprSidecar("statestore")
                    empty_dapr = DaprStateSubjectStore(
                        store_name="statestore", http=DaprHttpClient(client=empty_sidecar.client())
                    )
                    self.assertEqual((await list_subjects(empty_dapr)).total, 0)
                    # Deleting unregisters from index and skips dangling entries gracefully.
                    self.assertTrue(await dapr.delete_by_subject_id("sid-alice"))
                    self.assertNotIn("sid-alice", await dapr.list_subject_ids())
                    # Add a dangling entry in index.
                    idx_key = dapr.subjects_index_key()
                    cur_idx, idx_ver = sidecar.items[idx_key]
                    sidecar.items[idx_key] = ([*cur_idx, "sid-gone"], idx_ver + 1)
                    sids_now = await list_subjects(dapr, query="sid-gone")
                    self.assertEqual(sids_now.total, 0)

                    # CAS conflict wrappers raise StorageUnavailableError.
                    with patch.object(
                        dapr.http_client,
                        "state_update_cas",
                        side_effect=PreconditionFailedError("busy"),
                    ):
                        with self.assertRaises(StorageUnavailableError):
                            await dapr._register_subject_id("sid-err")
                        with self.assertRaises(StorageUnavailableError):
                            await dapr._unregister_subject_id("sid-err")
                        with self.assertRaises(StorageUnavailableError):
                            await dapr.bump_cache_epoch()

                    # Direct _cas_replace_dek edge cases.
                    from dapr_ledger.privacy_admin import _cas_replace_dek

                    self.assertFalse(await _cas_replace_dek(dapr, "sid-nope", b"a", b"b"))
                    sidecar.items[zk] = ({**raw_z, "wrapped_dek": "bad!!!"}, ver_z + 3)
                    self.assertFalse(await _cas_replace_dek(dapr, "sid-z", b"a", b"b"))
                    sidecar.items[zk] = (
                        {**raw_z, "wrapped_dek": base64.b64encode(b"different").decode("ascii")},
                        ver_z + 4,
                    )
                    self.assertFalse(await _cas_replace_dek(dapr, "sid-z", b"expected", b"new"))

    def test_role_generators(self) -> None:
        with self.assertRaises(ValueError):
            grant_mongo_producer_subjects_role_js("bad\nrole", database="db")
        with self.assertRaises(ValueError):
            grant_mongo_ops_role_js("ops", database="db", ledger_ids=[])
        with self.assertRaises(ValueError):
            grant_mongo_ops_role_js(
                "ops",
                database="db",
                ledger_ids=["orders"],
                heads_collection="same",
                cursors_collection="same",
            )

        prod_mongo = grant_mongo_producer_subjects_role_js("prod_subj", database="appdb")
        self.assertIn('"actions": [\n        "find",\n        "insert"\n      ]', prod_mongo)
        self.assertIn('"collection": "dapr_ledger_subjects_meta"', prod_mongo)

        ops_ro = grant_mongo_ops_role_js("ops_ro", database="appdb", ledger_ids=["orders"])
        self.assertNotIn('"insert"', ops_ro)
        self.assertNotIn('"update"', ops_ro)
        self.assertNotIn('"remove"', ops_ro)

        ops_rec = grant_mongo_ops_role_js(
            "ops_rec", database="appdb", ledger_ids=["orders"], enable_recovery_write=True
        )
        self.assertIn('"orders__snapshots"', ops_rec)
        self.assertIn('"insert"', ops_rec)
        self.assertIn('"update"', ops_rec)
        self.assertNotIn('"remove"', ops_rec)

        ops_priv = grant_mongo_ops_role_js(
            "ops_priv", database="appdb", ledger_ids=["orders"], enable_privacy_write=True
        )
        self.assertIn('"remove"', ops_priv)

        prod_pg = grant_postgres_producer_subjects_role_sql(
            "prod_subj", schema="audit", table_prefix="app"
        )
        self.assertIn('GRANT SELECT, INSERT ON TABLE "audit"."app_subjects"', prod_pg)
        self.assertIn('GRANT SELECT ON TABLE "audit"."app_subjects_meta"', prod_pg)

        pg_ro = grant_postgres_ops_role_sql("ops_ro", schema="audit", table_prefix="app")
        self.assertNotIn("INSERT", pg_ro)
        self.assertNotIn("UPDATE", pg_ro)
        self.assertNotIn("DELETE", pg_ro)

        pg_rec = grant_postgres_ops_role_sql(
            "ops_rec", schema="audit", table_prefix="app", enable_recovery_write=True
        )
        self.assertIn('GRANT SELECT, INSERT ON TABLE "audit"."app_entries"', pg_rec)
        self.assertIn('GRANT SELECT, UPDATE ON TABLE "audit"."app_subjects"', pg_rec)
        self.assertIn('GRANT SELECT, INSERT, UPDATE ON TABLE "audit"."app_subjects_meta"', pg_rec)
        self.assertNotIn("DELETE", pg_rec)

        pg_priv = grant_postgres_ops_role_sql(
            "ops_priv", schema="audit", table_prefix="app", enable_privacy_write=True
        )
        self.assertIn('GRANT SELECT, UPDATE, DELETE ON TABLE "audit"."app_subjects"', pg_priv)
        self.assertIn('GRANT SELECT, INSERT, UPDATE ON TABLE "audit"."app_subjects_meta"', pg_priv)
        self.assertIn('GRANT SELECT ON TABLE "audit"."app_entries"', pg_priv)


if __name__ == "__main__":
    unittest.main()
