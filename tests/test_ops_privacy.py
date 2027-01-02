from __future__ import annotations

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

from dapr_ledger.dapr_http import DaprHttpClient  # noqa: E402
from dapr_ledger.dapr_state import DaprStateLedgerStorage  # noqa: E402
from dapr_ledger.ledger import Ledger  # noqa: E402
from dapr_ledger.mongo import MongoLedgerStorage  # noqa: E402
from dapr_ledger.ops import (  # noqa: E402
    CapabilityConfig,
    CommandCenterConfig,
    ConfirmationTokenManager,
    ManagedAppConfig,
    ManagedAppRegistry,
    ManagedLedgerConfig,
    OpsAuditTrail,
    OpsTransports,
    PrivacyOpsService,
    TokenError,
)
from dapr_ledger.postgres import PostgresLedgerStorage  # noqa: E402
from dapr_ledger.privacy import (  # noqa: E402
    InMemorySubjectStore,
    LocalAesKeyWrapper,
    NoopKeyWrapper,
    PrivacyManager,
    PrivacyPolicy,
    SubjectRecord,
)
from dapr_ledger.privacy_cache import CachingSubjectStore  # noqa: E402
from dapr_ledger.privacy_stores import (  # noqa: E402
    DaprStateSubjectStore,
    MongoSubjectStore,
    PostgresSubjectStore,
)
from dapr_ledger.signing import NoopKeyResolver, NoopSigner  # noqa: E402
from dapr_ledger.testing import InMemoryEventPublisher, InMemoryLedgerStorage  # noqa: E402
from dapr_ledger.watermark import InMemoryWatermarkStore, VerificationWatermark  # noqa: E402

_SECRET = b"s" * 32
_KEK_V0 = b"0" * 32
_KEK_V1 = b"1" * 32
_KEK_V2 = b"2" * 32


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
    def __init__(self, pool: _CombinedPgPool) -> None:
        self._pool = pool
        self.autocommit = True

    def transaction(self) -> _PgTx:
        return _PgTx()

    async def execute(self, query: Any, params: tuple[Any, ...] = ()) -> _PgCursor:
        sql_text = query.as_string(None) if hasattr(query, "as_string") else str(query)
        return self._dispatch(sql_text, params)

    def _dispatch(self, sql_text: str, params: tuple[Any, ...]) -> _PgCursor:
        if sql_text.startswith("CREATE TABLE"):
            return _PgCursor([])
        if "SELECT epoch FROM" in sql_text:
            return _PgCursor([]) if self._pool.epoch is None else _PgCursor([(self._pool.epoch,)])
        if "ON CONFLICT (key) DO UPDATE SET epoch" in sql_text:
            self._pool.epoch = 1 if self._pool.epoch is None else self._pool.epoch + 1
            return _PgCursor([(self._pool.epoch,)])
        if "head_version" in sql_text:
            return _PgCursor(self._pool.heads.get(params[0], []))
        if "published_through" in sql_text:
            return _PgCursor(self._pool.cursors.get(params[0], []))
        if "MAX(version)" in sql_text:
            return _PgCursor(self._pool.snaps.get(params[0], []))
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
        if sql_text.startswith("UPDATE") and "SET external_id = %s" in sql_text:
            new_ext, old_ext = params
            sid = self._pool.by_ext.get(old_ext)
            if sid is None:
                return _PgCursor([])
            if new_ext in self._pool.by_ext:
                raise ValueError(f"external_id {new_ext!r} already exists")
            del self._pool.by_ext[old_ext]
            self._pool.by_ext[new_ext] = sid
            self._pool.by_sid[sid]["external_id"] = new_ext
            return _PgCursor([self._row(self._pool.by_sid[sid])])
        if "SET wrapped_dek = %s WHERE subject_id = %s AND wrapped_dek = %s" in sql_text:
            new_dek, sid, old_dek = params
            rec = self._pool.by_sid.get(sid)
            if rec is None or rec["wrapped_dek"] != bytes(old_dek):
                return _PgCursor([])
            rec["wrapped_dek"] = bytes(new_dek)
            return _PgCursor([(sid,)])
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
    def __init__(self, pool: _CombinedPgPool) -> None:
        self._pool = pool

    async def __aenter__(self) -> _PgConn:
        return _PgConn(self._pool)

    async def __aexit__(self, *_: Any) -> None:
        return None


class _CombinedPgPool:
    def __init__(self) -> None:
        self.by_sid: dict[str, dict[str, Any]] = {}
        self.by_ext: dict[str, str] = {}
        self.epoch: int | None = None
        self.heads: dict[str, list[tuple[Any, ...]]] = {}
        self.cursors: dict[str, list[tuple[Any, ...]]] = {}
        self.snaps: dict[str, list[tuple[Any, ...]]] = {}

    def connection(self) -> _PgConnCtx:
        return _PgConnCtx(self)


def _app_cfg(
    app_id: str = "app-a",
    *,
    privacy_enabled: bool = True,
    with_extra_ledgers: bool = True,
    watermark_backend: str = "none",
) -> ManagedAppConfig:
    ledgers: list[ManagedLedgerConfig] = [
        ManagedLedgerConfig(
            ledger_id="orders",
            stream_key_field="user_id",
            privacy_policy="user_ledger",
            encrypt_notes=True,
            encrypt_fields=("secret",),
        )
    ]
    if with_extra_ledgers:
        ledgers.extend(
            [
                ManagedLedgerConfig(
                    ledger_id="notes",
                    stream_key_field="user_id",
                    privacy_policy="user_ledger",
                    encrypt_notes=True,
                ),
                ManagedLedgerConfig(
                    ledger_id="settings",
                    stream_key_field="config_id",
                    privacy_policy="config_ledger",
                    encrypt_notes=True,
                ),
                ManagedLedgerConfig(
                    ledger_id="plain",
                    stream_key_field="id",
                    privacy_policy="none",
                ),
            ]
        )
    return ManagedAppConfig(
        app_id=app_id,
        ledgers=tuple(ledgers),
        storage_backend="memory",
        worm_source="receiver",
        receiver_url="https://receiver.example.test",
        watermark_backend=watermark_backend,  # type: ignore[arg-type]
        privacy_enabled=privacy_enabled,
    )


async def _make_env(
    *,
    storage: Any | None = None,
    subject_store: Any | None = None,
    key_wrapper: Any | None = None,
    watermark_store: Any | None = None,
    enable_privacy_write: bool = True,
    require_dual_approval: bool = False,
    with_audit: bool = True,
    privacy_enabled: bool = True,
    with_extra_ledgers: bool = True,
) -> tuple[
    ManagedAppRegistry,
    PrivacyOpsService,
    ConfirmationTokenManager,
    OpsAuditTrail | None,
    Any,
    Any,
]:
    st = storage if storage is not None else InMemoryLedgerStorage()
    sub = subject_store if subject_store is not None else InMemorySubjectStore()
    kw = (
        key_wrapper
        if key_wrapper is not None
        else LocalAesKeyWrapper(keys={"v1": _KEK_V1, "v2": _KEK_V2}, active_key_id="v2")
    )
    cfg = CommandCenterConfig(
        apps=(
            _app_cfg(
                privacy_enabled=privacy_enabled,
                with_extra_ledgers=with_extra_ledgers,
            ),
        ),
        capabilities=CapabilityConfig(
            enable_privacy_write=enable_privacy_write,
            require_dual_approval=require_dual_approval,
        ),
    )
    audit = (
        OpsAuditTrail(storage=InMemoryLedgerStorage(), publisher=InMemoryEventPublisher())
        if with_audit
        else None
    )
    wm_map = {"app-a": watermark_store} if watermark_store is not None else {}
    registry = ManagedAppRegistry(
        cfg,
        transports=OpsTransports(
            storages_by_app={"app-a": st},
            subject_stores_by_app={"app-a": sub},
            key_wrappers_by_app={"app-a": kw},
            watermarks_by_app=wm_map,
        ),
    )
    await registry.open()
    tokens = ConfirmationTokenManager(_SECRET, ttl_seconds=300.0)
    svc = PrivacyOpsService(
        registry,
        tokens,
        audit_trail=audit,
        capabilities=cfg.capabilities,
    )
    return registry, svc, tokens, audit, st, sub


def _make_ledger(
    storage: Any,
    ledger_id: str,
    privacy: PrivacyManager,
    policy: PrivacyPolicy,
    *,
    stream_key: str,
) -> Ledger[dict[str, Any]]:
    return Ledger(
        app_id="app-a",
        ledger_id=ledger_id,
        stream_key=stream_key,
        storage=storage,
        signer=NoopSigner(),
        key_resolver=NoopKeyResolver(),
        publisher=InMemoryEventPublisher(),
        privacy=privacy,
        privacy_policy=policy,
    )


async def _seed_user_epochs(
    storage: Any,
    store: Any,
    wrapper: LocalAesKeyWrapper,
) -> tuple[SubjectRecord, Ledger[dict[str, Any]], Ledger[dict[str, Any]], Ledger[dict[str, Any]]]:
    privacy = PrivacyManager(store, key_wrapper=wrapper)
    orders_pol = PrivacyPolicy.user_ledger(encrypt_notes=True, encrypt_fields=("secret",))
    notes_pol = PrivacyPolicy.user_ledger(encrypt_notes=True)
    cfg_pol = PrivacyPolicy.config_ledger(encrypt_notes=True)

    orders = _make_ledger(storage, "orders", privacy, orders_pol, stream_key="user_id")
    notes = _make_ledger(storage, "notes", privacy, notes_pol, stream_key="user_id")
    settings = _make_ledger(storage, "settings", privacy, cfg_pol, stream_key="config_id")

    await orders.append(
        {"user_id": "alice@example.com", "secret": "s1"},
        actor="alice@example.com",
        notes="order 1",
    )
    await orders.append(
        {"user_id": "alice@example.com", "secret": "s2"},
        actor="alice@example.com",
        notes="order 2",
    )
    rec = await privacy.lookup_subject("alice@example.com")
    assert rec is not None
    # Skip .e2 in storage and jump straight to .e3 so .e2 exclusion + empty active .e3 are tested
    await privacy.set_stream_epoch(rec.subject_id, "orders", f"{rec.subject_id}.e3")
    rec_updated = await privacy.lookup_subject("alice@example.com")
    assert rec_updated is not None
    await settings.append(
        {"config_id": "cfg-alice", "flag": True},
        actor="alice@example.com",
        notes="alice change",
    )
    await settings.append(
        {"config_id": "cfg-bob", "flag": False},
        actor="bob@example.com",
        notes="bob change",
    )
    return rec_updated, orders, notes, settings


class TestPrivacyOpsReadsAndValidation(unittest.IsolatedAsyncioTestCase):
    async def test_require_privacy_app_and_lookup_validation(self) -> None:
        reg, svc, _, _, _, _ = await _make_env(privacy_enabled=False)
        try:
            with self.assertRaises(KeyError):
                await svc.list_subjects("missing-app")
            with self.assertRaisesRegex(ValueError, "Privacy is not enabled"):
                await svc.list_subjects("app-a")
        finally:
            await reg.close()

        reg2, svc2, _, _, _, _ = await _make_env()
        try:
            with self.assertRaisesRegex(ValueError, "exactly one"):
                await svc2.get_subject_detail("app-a")
            with self.assertRaisesRegex(ValueError, "exactly one"):
                await svc2.get_subject_detail("app-a", external_id="a@b.test", subject_id="sid-1")
            with self.assertRaisesRegex(ValueError, "non-empty"):
                await svc2.get_subject_detail("app-a", subject_id="   ")
            with self.assertRaises(FileNotFoundError):
                await svc2.get_subject_detail("app-a", external_id="missing@example.com")
            with self.assertRaises(FileNotFoundError):
                await svc2.get_subject_detail("app-a", subject_id="missing-sid")
        finally:
            await reg2.close()

    async def test_list_subjects_detail_epochs_and_watermarks(self) -> None:
        wm = InMemoryWatermarkStore()
        wrapper = LocalAesKeyWrapper(keys={"v1": _KEK_V1, "v2": _KEK_V2}, active_key_id="v1")
        reg, svc, _, _, storage, store = await _make_env(key_wrapper=wrapper, watermark_store=wm)
        try:
            rec, orders, _, _ = await _seed_user_epochs(storage, store, wrapper)
            await storage.mark_published("orders", rec.subject_id, [1])
            await wm.put_watermark(
                VerificationWatermark(
                    app_id="app-a",
                    ledger_id="orders",
                    stream_key=rec.subject_id,
                    verified_version=1,
                    verified_entry_hash="a" * 64,
                    verified_at="2027-01-01T00:00:00Z",
                )
            )
            page = await svc.list_subjects(
                "app-a", query="alice", kek_key_id="v1", limit=1, offset=0
            )
            self.assertEqual(page["app_id"], "app-a")
            self.assertEqual(page["total"], 1)
            self.assertEqual(page["cache_epoch"], 0)
            self.assertEqual(page["items"][0]["subject_id"], rec.subject_id)
            self.assertEqual(page["items"][0]["kek_key_id"], "v1")
            self.assertNotIn("wrapped_dek", page["items"][0])

            by_ext = await svc.get_subject_detail("app-a", external_id="alice@example.com")
            by_sid = await svc.get_subject_detail("app-a", subject_id=rec.subject_id)
            self.assertEqual(by_ext.model_dump(mode="json"), by_sid.model_dump(mode="json"))
            self.assertEqual(by_ext.kek_key_id, "v1")
            self.assertEqual(by_ext.stream_epochs, {"orders": f"{rec.subject_id}.e3"})
            self.assertEqual(
                [(s.ledger_id, s.stream_key, s.epoch_label) for s in by_ext.streams],
                [
                    ("orders", rec.subject_id, "retired"),
                    ("orders", f"{rec.subject_id}.e3", "active"),
                    ("notes", rec.subject_id, "active"),
                    ("settings", "cfg-alice", "active"),
                ],
            )
            orders_e1 = by_ext.streams[0]
            self.assertEqual(orders_e1.head_version, 2)
            self.assertEqual(orders_e1.published_through, 1)
            self.assertEqual(orders_e1.unpublished_count, 1)
            self.assertEqual(orders_e1.watermark_version, 1)
            notes_active = by_ext.streams[2]
            self.assertEqual(notes_active.head_version, 0)
            self.assertIsNone(notes_active.watermark_version)
            # orders (2) + notes (0) + settings cfg-alice (1)
            self.assertEqual(by_ext.total_entries, 3)
            self.assertEqual(by_ext.total_unpublished, 2)
            _ = orders
        finally:
            await reg.close()

        # Also test detail view without a watermark store
        reg_no_wm, svc_no_wm, _, _, st2, sub2 = await _make_env(watermark_store=None)
        try:
            pm2 = PrivacyManager(sub2, key_wrapper=wrapper)
            rec2 = await pm2.resolve_subject("solo@example.com")
            detail = await svc_no_wm.get_subject_detail("app-a", subject_id=rec2.subject_id)
            self.assertTrue(all(s.watermark_version is None for s in detail.streams))
        finally:
            await reg_no_wm.close()

    async def test_kek_inventory_local_and_noop_wrapper(self) -> None:
        w0 = LocalAesKeyWrapper(keys={"v0": _KEK_V0}, active_key_id="v0")
        w2 = LocalAesKeyWrapper(keys={"v1": _KEK_V1, "v2": _KEK_V2}, active_key_id="v2")
        reg, svc, _, _, _, store = await _make_env(key_wrapper=w2)
        try:
            await PrivacyManager(store, key_wrapper=w0).resolve_subject("old@example.com")
            await PrivacyManager(store, key_wrapper=w2).resolve_subject("new1@example.com")
            await PrivacyManager(store, key_wrapper=w2).resolve_subject("new2@example.com")
            await PrivacyManager(store, key_wrapper=NoopKeyWrapper()).resolve_subject(
                "raw@example.com"
            )
            inv = await svc.get_kek_inventory("app-a")
            self.assertEqual(inv.counts, {"v0": 1, "v2": 2})
            self.assertEqual(inv.total_subjects, 4)
            self.assertEqual(inv.unprefixed_count, 1)
            self.assertEqual(inv.active_key_id, "v2")
            self.assertEqual(inv.loaded_key_ids, ("v1", "v2"))
            self.assertEqual(inv.safe_to_retire_key_ids, ("v1",))
            self.assertEqual(inv.unloaded_warning_key_ids, ("v0",))
            self.assertEqual(inv.cache_epoch, 0)
        finally:
            await reg.close()

        reg_noop, svc_noop, _, _, _, _ = await _make_env(key_wrapper=NoopKeyWrapper())
        try:
            inv_noop = await svc_noop.get_kek_inventory("app-a")
            self.assertIsNone(inv_noop.active_key_id)
            self.assertEqual(inv_noop.loaded_key_ids, ())
            self.assertEqual(inv_noop.safe_to_retire_key_ids, ())
            self.assertEqual(inv_noop.unloaded_warning_key_ids, ())
        finally:
            await reg_noop.close()


class TestPrivacyOpsMutations(unittest.IsolatedAsyncioTestCase):
    async def test_rename_plan_execute_guards_cache_eviction_and_gdpr_audit(self) -> None:
        now = 0.0
        inner = InMemorySubjectStore()
        cached_producer = CachingSubjectStore(
            inner, ttl_seconds=300.0, epoch_poll_interval_seconds=5.0, clock=lambda: now
        )
        wrapper = LocalAesKeyWrapper(keys={"v2": _KEK_V2}, active_key_id="v2")
        reg, svc, _, audit, _, _ = await _make_env(
            subject_store=inner, key_wrapper=wrapper, with_audit=True
        )
        assert audit is not None
        try:
            pm = PrivacyManager(inner, key_wrapper=wrapper)
            rec = await pm.resolve_subject("alice@example.com")
            await pm.set_stream_epoch(rec.subject_id, "orders", f"{rec.subject_id}.e2")
            await pm.resolve_subject("taken@example.com")
            # Warm producer cache
            self.assertIsNotNone(await cached_producer.get_by_external_id("alice@example.com"))

            with self.assertRaisesRegex(ValueError, "must differ"):
                await svc.plan_rename("app-a", "alice@example.com", "alice@example.com", actor="op")
            with self.assertRaises(FileNotFoundError):
                await svc.plan_rename("app-a", "ghost@example.com", "new@example.com", actor="op")
            with self.assertRaisesRegex(ValueError, "already exists"):
                await svc.plan_rename("app-a", "alice@example.com", "taken@example.com", actor="op")

            plan = await svc.plan_rename(
                "app-a", " alice@example.com ", " alice.new@example.com ", actor="op-1"
            )
            self.assertEqual(plan.action, "subject_rename")
            self.assertEqual(plan.target, rec.subject_id)
            self.assertEqual(plan.plan["affected_ledger_count"], 1)
            self.assertTrue(plan.warnings)
            self.assertNotIn("alice@example.com", json.dumps(plan.model_dump(mode="json")))
            self.assertNotIn("alice.new@example.com", json.dumps(plan.model_dump(mode="json")))

            # Guard checks before execution
            with self.assertRaisesRegex(ValueError, "non-empty"):
                await svc.execute_rename(
                    "app-a",
                    "alice@example.com",
                    "alice.new@example.com",
                    confirm_token=plan.confirm_token,
                    reason="   ",
                    actor="op-1",
                )
            with self.assertRaisesRegex(ValueError, "must differ"):
                await svc.execute_rename(
                    "app-a",
                    "alice@example.com",
                    "alice@example.com",
                    confirm_token=plan.confirm_token,
                    reason="TICKET-1",
                    actor="op-1",
                )
            with self.assertRaises(FileNotFoundError):
                await svc.execute_rename(
                    "app-a",
                    "ghost@example.com",
                    "alice.new@example.com",
                    confirm_token=plan.confirm_token,
                    reason="TICKET-1",
                    actor="op-1",
                )
            with self.assertRaises(TokenError):
                await svc.execute_rename(
                    "app-a",
                    "alice@example.com",
                    "alice.new@example.com",
                    confirm_token=plan.confirm_token,
                    reason="TICKET-1",
                    actor="other-op",
                )

            # Wrong digest (changed new_external_id) consumes token and fails
            with self.assertRaises(TokenError):
                await svc.execute_rename(
                    "app-a",
                    "alice@example.com",
                    "different@example.com",
                    confirm_token=plan.confirm_token,
                    reason="TICKET-1",
                    actor="op-1",
                )
            # Replaying the spent token fails
            with self.assertRaises(TokenError):
                await svc.execute_rename(
                    "app-a",
                    "alice@example.com",
                    "alice.new@example.com",
                    confirm_token=plan.confirm_token,
                    reason="TICKET-1",
                    actor="op-1",
                )

            # Execute valid rename
            plan2 = await svc.plan_rename(
                "app-a", "alice@example.com", "alice.new@example.com", actor="op-1"
            )
            res = await svc.execute_rename(
                "app-a",
                "alice@example.com",
                "alice.new@example.com",
                confirm_token=plan2.confirm_token,
                reason="TICKET-101",
                actor="op-1",
                roles=("privacy",),
            )
            self.assertEqual(res.target_ref, rec.subject_id)
            self.assertEqual(res.cache_epoch, 1)
            self.assertIsNotNone(res.audit_entry_hash)

            # Replay fails after success
            with self.assertRaises(FileNotFoundError):
                await svc.execute_rename(
                    "app-a",
                    "alice@example.com",
                    "alice.new@example.com",
                    confirm_token=plan2.confirm_token,
                    reason="TICKET-101",
                    actor="op-1",
                )

            # Producer cache evicts old email after epoch poll interval
            now = 6.0
            self.assertIsNone(await cached_producer.get_by_external_id("alice@example.com"))
            reloaded = await cached_producer.get_by_external_id("alice.new@example.com")
            self.assertIsNotNone(reloaded)
            assert reloaded is not None
            self.assertEqual(reloaded.subject_id, rec.subject_id)

            # GDPR-safe audit trail contains zero plaintext emails
            entries = await audit.list_entries(app_id="app-a", action="subject_rename")
            serialized = json.dumps(entries)
            self.assertEqual(entries["total"], 1)
            self.assertNotIn("alice@example.com", serialized)
            self.assertNotIn("alice.new@example.com", serialized)
            self.assertEqual(entries["items"][0]["payload"]["target_ref"], rec.subject_id)

            # Concurrent disappearance branch
            plan3 = await svc.plan_rename(
                "app-a", "alice.new@example.com", "alice.v3@example.com", actor="op-1"
            )
            app_privacy = reg.app("app-a").privacy
            assert app_privacy is not None
            with patch.object(app_privacy, "rename_subject", return_value=None):
                with self.assertRaises(FileNotFoundError):
                    await svc.execute_rename(
                        "app-a",
                        "alice.new@example.com",
                        "alice.v3@example.com",
                        confirm_token=plan3.confirm_token,
                        reason="TICKET-102",
                        actor="op-1",
                    )
        finally:
            await reg.close()

        # Capability disabled + audit_trail=None coverage
        reg_ro, svc_ro, _, _, _, sub_ro = await _make_env(
            enable_privacy_write=False, with_audit=False
        )
        try:
            await PrivacyManager(sub_ro, key_wrapper=wrapper).resolve_subject("ro@example.com")
            plan_ro = await svc_ro.plan_rename(
                "app-a", "ro@example.com", "r2@example.com", actor="x"
            )
            with self.assertRaises(PermissionError):
                await svc_ro.execute_rename(
                    "app-a",
                    "ro@example.com",
                    "r2@example.com",
                    confirm_token=plan_ro.confirm_token,
                    reason="TICKET-RO",
                    actor="x",
                )
        finally:
            await reg_ro.close()

        reg_no_aud, svc_no_aud, _, _, _, sub_na = await _make_env(
            enable_privacy_write=True, with_audit=False
        )
        try:
            await PrivacyManager(sub_na, key_wrapper=wrapper).resolve_subject("na@example.com")
            plan_na = await svc_no_aud.plan_rename(
                "app-a", "na@example.com", "na2@example.com", actor="x"
            )
            res_na = await svc_no_aud.execute_rename(
                "app-a",
                "na@example.com",
                "na2@example.com",
                confirm_token=plan_na.confirm_token,
                reason="TICKET-NA",
                actor="x",
            )
            self.assertIsNone(res_na.audit_entry_hash)
        finally:
            await reg_no_aud.close()

    async def test_erase_blast_radius_warnings_cache_eviction_and_gdpr_audit(self) -> None:
        now = 0.0
        inner = InMemorySubjectStore()
        cached_producer = CachingSubjectStore(
            inner, ttl_seconds=300.0, epoch_poll_interval_seconds=5.0, clock=lambda: now
        )
        wrapper = LocalAesKeyWrapper(keys={"v2": _KEK_V2}, active_key_id="v2")
        reg, svc, _, audit, storage, _ = await _make_env(
            subject_store=inner, key_wrapper=wrapper, with_audit=True
        )
        assert audit is not None
        try:
            rec, orders, _, _ = await _seed_user_epochs(storage, inner, wrapper)
            # Warm producer cache
            self.assertIsNotNone(await cached_producer.get_by_subject_id(rec.subject_id))
            self.assertIsNotNone(await cached_producer.get_by_external_id("alice@example.com"))

            plan_lag = await svc.plan_erase(
                "app-a", external_id="alice@example.com", actor="privacy-op"
            )
            self.assertEqual(plan_lag.action, "subject_erase")
            self.assertEqual(plan_lag.target, rec.subject_id)
            self.assertEqual(plan_lag.plan["total_entries"], 3)
            self.assertEqual(plan_lag.plan["total_unpublished"], 3)
            self.assertEqual(plan_lag.plan["ledger_count"], 3)
            self.assertEqual(plan_lag.plan["stream_count"], 4)
            joined_warnings = " ".join(plan_lag.warnings).lower()
            self.assertIn("irreversible", joined_warnings)
            self.assertIn("pitr", joined_warnings)
            self.assertIn("cache_epoch", joined_warnings)
            self.assertIn("outbox lag", joined_warnings)

            # Mutating storage invalidates erase plan digest
            await orders.append(
                {"user_id": "alice@example.com", "secret": "s3"},
                actor="alice@example.com",
                notes="order 3",
            )
            with self.assertRaisesRegex(ValueError, "non-empty"):
                await svc.execute_erase(
                    "app-a",
                    subject_id="   ",
                    confirm_token=plan_lag.confirm_token,
                    reason="GDPR-1",
                    actor="privacy-op",
                )
            with self.assertRaises(TokenError):
                await svc.execute_erase(
                    "app-a",
                    subject_id=rec.subject_id,
                    confirm_token=plan_lag.confirm_token,
                    reason="GDPR-1",
                    actor="privacy-op",
                )

            # Flush all outbox entries so outbox lag warning is absent
            await storage.mark_published("orders", rec.subject_id, [1, 2])
            await storage.mark_published("orders", f"{rec.subject_id}.e3", [1])
            await storage.mark_published("settings", "cfg-alice", [1])
            plan_clean = await svc.plan_erase(
                "app-a", subject_id=rec.subject_id, actor="privacy-op"
            )
            self.assertEqual(plan_clean.plan["total_unpublished"], 0)
            self.assertNotIn("outbox lag", " ".join(plan_clean.warnings).lower())

            res = await svc.execute_erase(
                "app-a",
                subject_id=rec.subject_id,
                confirm_token=plan_clean.confirm_token,
                reason="GDPR-ERASE-42",
                actor="privacy-op",
                roles=("privacy",),
            )
            self.assertEqual(res.target_ref, rec.subject_id)
            self.assertTrue(res.result["erased"])
            self.assertEqual(res.cache_epoch, 1)
            self.assertIsNotNone(res.audit_entry_hash)

            # Already erased handling with a fresh valid token
            spent_after = svc._tokens.issue(
                actor="privacy-op",
                action="subject_erase",
                app_id="app-a",
                target=rec.subject_id,
                plan_digest="0" * 64,
            )
            with self.assertRaises(FileNotFoundError):
                await svc.execute_erase(
                    "app-a",
                    subject_id=rec.subject_id,
                    confirm_token=spent_after.token,
                    reason="GDPR-ERASE-42",
                    actor="privacy-op",
                )

            # Producer CachingSubjectStore auto-evicts after cache_epoch poll
            now = 6.0
            self.assertIsNone(await cached_producer.get_by_subject_id(rec.subject_id))
            self.assertIsNone(await cached_producer.get_by_external_id("alice@example.com"))

            # Encrypted history is now crypto-shredded / redacted
            history = await orders.get_history(rec.subject_id, by_subject_id=True)
            self.assertEqual(history[0].notes, "[REDACTED]")
            self.assertEqual(history[0].payload["secret"], "[REDACTED]")

            # GDPR-safe audit trail has zero plaintext email
            entries = await audit.list_entries(app_id="app-a", action="subject_erase")
            self.assertEqual(entries["total"], 1)
            self.assertNotIn("alice@example.com", json.dumps(entries))
            self.assertEqual(entries["items"][0]["payload"]["target_ref"], rec.subject_id)
        finally:
            await reg.close()

    async def test_rewrap_resumable_batches_and_retire_v1(self) -> None:
        w0 = LocalAesKeyWrapper(keys={"v0": _KEK_V0}, active_key_id="v0")
        w1 = LocalAesKeyWrapper(keys={"v1": _KEK_V1}, active_key_id="v1")
        w12 = LocalAesKeyWrapper(keys={"v1": _KEK_V1, "v2": _KEK_V2}, active_key_id="v2")
        reg, svc, _, audit, storage, store = await _make_env(key_wrapper=w12, with_audit=True)
        assert audit is not None
        try:
            pm1 = PrivacyManager(store, key_wrapper=w1)
            pol = PrivacyPolicy.user_ledger(encrypt_notes=True, encrypt_fields=("secret",))
            orders = _make_ledger(storage, "orders", pm1, pol, stream_key="user_id")
            for name in ("u1@example.com", "u2@example.com", "u3@example.com"):
                await orders.append(
                    {"user_id": name, "secret": f"sec-{name}"}, actor=name, notes="n"
                )
            await PrivacyManager(store, key_wrapper=w0).resolve_subject("legacy@example.com")

            with self.assertRaisesRegex(ValueError, "batch_size"):
                await svc.plan_rewrap("app-a", source_key_id="v1", batch_size=0, actor="op")

            # Batch 1: 3 -> 1 remaining
            p1 = await svc.plan_rewrap("app-a", source_key_id="v1", batch_size=2, actor="op")
            self.assertEqual(p1.target, "kek:v1->v2")
            self.assertEqual(p1.plan["remaining_source_count"], 3)
            self.assertEqual(p1.plan["would_rewrap"], 2)
            self.assertEqual(p1.plan["unloaded_warning_key_ids"], ["v0"])
            self.assertTrue(any("Unloaded KEK" in w for w in p1.warnings))
            self.assertTrue(any("1 matching subject(s)" in w for w in p1.warnings))

            # Digest mismatch check (batch_size changed)
            with self.assertRaises(TokenError):
                await svc.execute_rewrap(
                    "app-a",
                    source_key_id="v1",
                    batch_size=1,
                    confirm_token=p1.confirm_token,
                    reason="ROT-1",
                    actor="op",
                )

            p1b = await svc.plan_rewrap("app-a", source_key_id="v1", batch_size=2, actor="op")
            r1 = await svc.execute_rewrap(
                "app-a",
                source_key_id="v1",
                batch_size=2,
                confirm_token=p1b.confirm_token,
                reason="ROT-1",
                actor="op",
                roles=("privacy",),
            )
            self.assertEqual(r1.target_ref, "kek:v1->v2")
            self.assertEqual(r1.result["rewrapped"], 2)
            self.assertEqual(r1.result["remaining_source_count"], 1)
            self.assertFalse(r1.result["safe_to_retire_source"])
            self.assertEqual(r1.cache_epoch, 1)

            # Batch 2: 1 -> 0 remaining, safe_to_retire_source=True
            p2 = await svc.plan_rewrap("app-a", source_key_id="v1", batch_size=2, actor="op")
            self.assertEqual(p2.plan["remaining_source_count"], 1)
            self.assertEqual(p2.plan["would_rewrap"], 1)
            self.assertFalse(any("matching subject(s)" in w for w in p2.warnings))
            r2 = await svc.execute_rewrap(
                "app-a",
                source_key_id="v1",
                batch_size=2,
                confirm_token=p2.confirm_token,
                reason="ROT-2",
                actor="op",
            )
            self.assertEqual(r2.result["rewrapped"], 1)
            self.assertEqual(r2.result["remaining_source_count"], 0)
            self.assertTrue(r2.result["safe_to_retire_source"])
            self.assertEqual(r2.cache_epoch, 2)

            # Batch 3: 0 rewrapped -> cache_epoch NOT bumped
            p3 = await svc.plan_rewrap("app-a", source_key_id="v1", batch_size=2, actor="op")
            r3 = await svc.execute_rewrap(
                "app-a",
                source_key_id="v1",
                batch_size=2,
                confirm_token=p3.confirm_token,
                reason="ROT-3",
                actor="op",
            )
            self.assertEqual(r3.result["rewrapped"], 0)
            self.assertEqual(r3.cache_epoch, 2)

            # source_key_id=None targets "kek:any->v2" and leaves safe_to_retire_source=False
            p_any = await svc.plan_rewrap("app-a", source_key_id=None, batch_size=10, actor="op")
            self.assertEqual(p_any.target, "kek:any->v2")

            # Remove v0 subject so any->v2 cleanly succeeds with 0 unloaded warnings
            await PrivacyManager(store, key_wrapper=w0).erase("legacy@example.com")
            p_any2 = await svc.plan_rewrap("app-a", source_key_id=None, batch_size=10, actor="op")
            self.assertEqual(p_any2.warnings, ())
            r_any = await svc.execute_rewrap(
                "app-a",
                source_key_id=None,
                batch_size=10,
                confirm_token=p_any2.confirm_token,
                reason="ROT-ANY",
                actor="op",
            )
            self.assertFalse(r_any.result["safe_to_retire_source"])

            # Verify reads decrypt cleanly using ONLY v2 after retiring v1!
            w2_only = LocalAesKeyWrapper(keys={"v2": _KEK_V2}, active_key_id="v2")
            orders_v2 = _make_ledger(
                storage,
                "orders",
                PrivacyManager(store, key_wrapper=w2_only),
                pol,
                stream_key="user_id",
            )
            for name in ("u1@example.com", "u2@example.com", "u3@example.com"):
                hist = await orders_v2.get_history(name)
                self.assertEqual(hist[0].payload["secret"], f"sec-{name}")

            entries = await audit.list_entries(app_id="app-a", action="kek_rewrap")
            serialized = json.dumps(entries)
            for name in (
                "u1@example.com",
                "u2@example.com",
                "u3@example.com",
                "legacy@example.com",
            ):
                self.assertNotIn(name, serialized)
        finally:
            await reg.close()

        # Non-LocalAesKeyWrapper rejected for rewrap
        reg_noop, svc_noop, _, _, _, _ = await _make_env(key_wrapper=NoopKeyWrapper())
        try:
            with self.assertRaisesRegex(ValueError, "LocalAesKeyWrapper"):
                await svc_noop.plan_rewrap("app-a", source_key_id="v1", actor="op")
            with self.assertRaisesRegex(ValueError, "LocalAesKeyWrapper"):
                await svc_noop.execute_rewrap(
                    "app-a",
                    source_key_id="v1",
                    confirm_token="tok",
                    reason="ROT",
                    actor="op",
                )
        finally:
            await reg_noop.close()

    async def test_dual_approval_blocks_inline_executes_and_approved_guards(self) -> None:
        wrapper = LocalAesKeyWrapper(keys={"v1": _KEK_V1, "v2": _KEK_V2}, active_key_id="v2")
        reg, svc, _, _, _, store = await _make_env(
            key_wrapper=wrapper,
            enable_privacy_write=True,
            require_dual_approval=True,
        )
        try:
            pm = PrivacyManager(store, key_wrapper=wrapper)
            rec = await pm.resolve_subject("alice@example.com")
            await pm.resolve_subject("taken@example.com")
            for coro in (
                svc.execute_rename(
                    "app-a",
                    "alice@example.com",
                    "alice2@example.com",
                    confirm_token="tok",
                    reason="r",
                    actor="a",
                ),
                svc.execute_erase(
                    "app-a",
                    subject_id=rec.subject_id,
                    confirm_token="tok",
                    reason="r",
                    actor="a",
                ),
                svc.execute_rewrap(
                    "app-a",
                    source_key_id="v1",
                    confirm_token="tok",
                    reason="r",
                    actor="a",
                ),
            ):
                with self.assertRaisesRegex(PermissionError, "OPS_REQUIRE_DUAL_APPROVAL"):
                    await coro

            with self.assertRaisesRegex(ValueError, "must differ"):
                await svc.apply_approved_rename(
                    "app-a",
                    rec.subject_id,
                    "alice@example.com",
                    reason="r",
                    requested_by="a",
                    approved_by="b",
                    request_id="rq-1",
                    scheduled_for=None,
                    executed_by="b",
                )
            with self.assertRaisesRegex(ValueError, "already exists"):
                await svc.apply_approved_rename(
                    "app-a",
                    rec.subject_id,
                    "taken@example.com",
                    reason="r",
                    requested_by="a",
                    approved_by="b",
                    request_id="rq-2",
                    scheduled_for=None,
                    executed_by="b",
                )
        finally:
            await reg.close()


class TestPrivacyOpsBackendParity(unittest.IsolatedAsyncioTestCase):
    async def test_backend_parity_memory_mongo_postgres_dapr(self) -> None:
        pg_pool = _CombinedPgPool()
        mongo_storage = MongoLedgerStorage(FakeAsyncDatabase())
        dapr_sidecar = FakeDaprSidecar("statestore")
        dapr_storage = DaprStateLedgerStorage(
            store_name="statestore",
            http=DaprHttpClient(client=dapr_sidecar.client()),
        )
        pg_storage = PostgresLedgerStorage(pool=pg_pool)

        backends = [
            ("memory", InMemoryLedgerStorage(), InMemorySubjectStore()),
            ("mongo", mongo_storage, MongoSubjectStore(mongo_storage)),
            ("postgres", pg_storage, PostgresSubjectStore(pg_storage)),
            ("dapr", dapr_storage, DaprStateSubjectStore(dapr_storage)),
        ]
        for name, storage, store in backends:
            with self.subTest(backend=name):
                w1 = LocalAesKeyWrapper(keys={"v1": _KEK_V1}, active_key_id="v1")
                w12 = LocalAesKeyWrapper(keys={"v1": _KEK_V1, "v2": _KEK_V2}, active_key_id="v2")
                reg, svc, _, audit, _, _ = await _make_env(
                    storage=storage,
                    subject_store=store,
                    key_wrapper=w12,
                    with_extra_ledgers=False,
                    with_audit=True,
                )
                assert audit is not None
                try:
                    pm1 = PrivacyManager(store, key_wrapper=w1)
                    rec = await pm1.resolve_subject("parity@example.com")
                    if name == "postgres":
                        pg_pool.heads["orders"] = [(rec.subject_id, 2, "h" * 64)]
                        pg_pool.cursors["orders"] = [(rec.subject_id, 1, [], None, None)]
                    else:
                        pol = PrivacyPolicy.user_ledger(
                            encrypt_notes=True, encrypt_fields=("secret",)
                        )
                        orders = _make_ledger(storage, "orders", pm1, pol, stream_key="user_id")
                        await orders.append(
                            {"user_id": "parity@example.com", "secret": "s1"},
                            actor="parity@example.com",
                            notes="n1",
                        )
                        await orders.append(
                            {"user_id": "parity@example.com", "secret": "s2"},
                            actor="parity@example.com",
                            notes="n2",
                        )
                        await storage.mark_published("orders", rec.subject_id, [1])

                    page = await svc.list_subjects("app-a", query="parity")
                    self.assertEqual(page["total"], 1)

                    detail = await svc.get_subject_detail("app-a", external_id="parity@example.com")
                    self.assertEqual(detail.subject_id, rec.subject_id)
                    self.assertEqual(detail.total_entries, 2)
                    self.assertEqual(detail.total_unpublished, 1)

                    inv = await svc.get_kek_inventory("app-a")
                    self.assertEqual(inv.counts, {"v1": 1})

                    # Rename
                    pr = await svc.plan_rename(
                        "app-a", "parity@example.com", "parity2@example.com", actor="op"
                    )
                    rr = await svc.execute_rename(
                        "app-a",
                        "parity@example.com",
                        "parity2@example.com",
                        confirm_token=pr.confirm_token,
                        reason="T1",
                        actor="op",
                    )
                    self.assertEqual(rr.cache_epoch, 1)

                    # Rewrap v1 -> v2
                    pw = await svc.plan_rewrap(
                        "app-a", source_key_id="v1", batch_size=5, actor="op"
                    )
                    rw = await svc.execute_rewrap(
                        "app-a",
                        source_key_id="v1",
                        batch_size=5,
                        confirm_token=pw.confirm_token,
                        reason="T2",
                        actor="op",
                    )
                    self.assertEqual(rw.result["rewrapped"], 1)
                    self.assertTrue(rw.result["safe_to_retire_source"])
                    self.assertEqual(rw.cache_epoch, 2)

                    # Erase
                    pe = await svc.plan_erase(
                        "app-a", external_id="parity2@example.com", actor="op"
                    )
                    re_ = await svc.execute_erase(
                        "app-a",
                        subject_id=rec.subject_id,
                        confirm_token=pe.confirm_token,
                        reason="T3",
                        actor="op",
                    )
                    self.assertTrue(re_.result["erased"])
                    self.assertEqual(re_.cache_epoch, 3)

                    all_audit = await audit.list_entries(app_id="app-a")
                    self.assertEqual(all_audit["total"], 3)
                    serialized = json.dumps(all_audit)
                    self.assertNotIn("parity@example.com", serialized)
                    self.assertNotIn("parity2@example.com", serialized)
                finally:
                    await reg.close()


if __name__ == "__main__":
    unittest.main()
