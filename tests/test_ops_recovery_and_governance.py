from __future__ import annotations

import asyncio
import base64
import tempfile
import time
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from dapr_ledger.azure_blob import AzureBlobClient
from dapr_ledger.ledger import Ledger
from dapr_ledger.models import (
    AllowlistConfig,
)
from dapr_ledger.ops import (
    AppHealthSummary,
    CapabilityConfig,
    CommandCenterConfig,
    ConfirmationTokenManager,
    FleetOverview,
    GovernanceOpsService,
    ManagedAppConfig,
    ManagedAppRegistry,
    ManagedLedgerConfig,
    OpsAuditTrail,
    OpsScheduler,
    OpsTransports,
    RecoveryOpsService,
    SchedulerStats,
    TokenError,
    format_ops_prometheus_metrics,
)
from dapr_ledger.privacy import (
    InMemorySubjectStore,
    LocalAesKeyWrapper,
    PrivacyManager,
    PrivacyPolicy,
)
from dapr_ledger.privacy_admin import get_cache_epoch
from dapr_ledger.publisher import NullPublisher
from dapr_ledger.reconcile_reports import InMemoryReportStore
from dapr_ledger.signing import LocalPemKeyResolver, LocalSigner, NoopKeyResolver, NoopSigner
from dapr_ledger.storage import checkpoint_blob_name
from dapr_ledger.storage_ops import QuiescenceReport
from dapr_ledger.testing import InMemoryLedgerStorage
from dapr_ledger.watermark import InMemoryWatermarkStore, VerificationWatermark
from dapr_ledger.worm_publisher import AzureBlobWormPublisher
from dapr_ledger.worm_readers import AzureBlobWormReader
from tests._fake_azure import FakeBlobServiceClient

_SECRET = b"test-secret-key-for-phase5-ops!!"
_KEK_RAW = b"\x11" * 32
_KEK_B64 = base64.b64encode(_KEK_RAW).decode("ascii")
_T0 = datetime(2027, 1, 2, 10, 0, 0, tzinfo=UTC)


class _FakeClock:
    def __init__(self, start: datetime = _T0) -> None:
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


def _write_p256_pem(path: Path) -> Path:
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    path.write_bytes(pem)
    return path


def _make_signed_ledger(
    *,
    app_id: str,
    ledger_id: str,
    storage: InMemoryLedgerStorage,
    publisher: AzureBlobWormPublisher,
    signer: LocalSigner | NoopSigner,
    resolver: LocalPemKeyResolver | NoopKeyResolver,
    stream_key: str = "id",
    schema_version: int = 0,
    on_tamper: str = "halt",
    privacy: PrivacyManager | None = None,
    privacy_policy: PrivacyPolicy | None = None,
) -> Ledger[Any]:
    return Ledger(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        storage=storage,
        signer=signer,
        publisher=publisher,
        key_resolver=resolver,
        schema_version=schema_version,
        on_tamper=on_tamper,  # type: ignore[arg-type]
        privacy=privacy,
        privacy_policy=privacy_policy,
    )


async def _build_env(
    tmp: Path,
    *,
    app_id: str = "app-a",
    signed: bool = False,
    ledgers: tuple[ManagedLedgerConfig, ...] = (ManagedLedgerConfig(ledger_id="orders"),),
    privacy_enabled: bool = False,
    enable_recovery_write: bool = True,
    with_audit: bool = True,
    with_reports: bool = True,
    with_watermark: bool = True,
    with_publisher: bool = True,
    allowlist_json: str | None = None,
    verify_interval: float | None = None,
    full_verify_interval: float | None = None,
    watermark_backend: str = "file",
    blob_service: FakeBlobServiceClient | None = None,
) -> dict[str, Any]:
    worm_svc = FakeBlobServiceClient()
    worm_blobs = AzureBlobClient(blob_service_client=worm_svc)
    storage = InMemoryLedgerStorage()
    reader = AzureBlobWormReader(
        blobs=worm_blobs, checkpoints_container="checkpoints", incidents_container="incidents"
    )
    publisher: Any = (
        AzureBlobWormPublisher(blobs=worm_blobs, container_name="checkpoints")
        if with_publisher
        else NullPublisher()
    )
    eff_wm_backend = watermark_backend if with_watermark else "none"
    wm_store = InMemoryWatermarkStore() if with_watermark else None
    signer: LocalSigner | NoopSigner
    resolver: LocalPemKeyResolver | NoopKeyResolver
    if signed:
        pem = _write_p256_pem(tmp / f"{app_id}.pem")
        signer = LocalSigner(pem)
        resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
    else:
        signer = NoopSigner()
        resolver = NoopKeyResolver()

    subj_store = InMemorySubjectStore() if privacy_enabled else None
    wrapper = (
        LocalAesKeyWrapper(keys={"k1": _KEK_RAW}, active_key_id="k1") if privacy_enabled else None
    )
    privacy = PrivacyManager(subj_store, key_wrapper=wrapper) if (subj_store and wrapper) else None

    blob_clients: dict[str, AzureBlobClient] = {}
    wm_url: str | None = None
    if eff_wm_backend == "azure" and blob_service is not None:
        wm_url = "https://acct.blob.core.windows.net"
        blob_clients[wm_url] = AzureBlobClient(blob_service_client=blob_service)

    app_cfg = ManagedAppConfig(
        app_id=app_id,
        ledgers=ledgers,
        storage_backend="memory",
        worm_source="azure",
        azure_account_url="https://worm.blob.core.windows.net",
        checkpoints_container="checkpoints",
        incidents_container="incidents",
        watermark_backend=eff_wm_backend,  # type: ignore[arg-type]
        watermark_file=(tmp / f"{app_id}.wm.json") if eff_wm_backend == "file" else None,
        watermark_account_url=wm_url,
        watermark_container="wm-state",
        privacy_enabled=privacy_enabled,
        kek_env_vars={"k1": "TEST_KEK"} if privacy_enabled else {},
        active_kek_id="k1" if privacy_enabled else None,
        allowlist_json=allowlist_json,
        verify_interval_seconds=verify_interval,
        full_verify_interval_seconds=full_verify_interval,
    )
    caps = CapabilityConfig(enable_recovery_write=enable_recovery_write)
    cfg = CommandCenterConfig(apps=(app_cfg,), capabilities=caps)
    transports = OpsTransports(
        storages_by_app={app_id: storage},
        worm_readers_by_app={app_id: reader},
        publishers_by_app={app_id: publisher},
        watermarks_by_app={app_id: wm_store}
        if wm_store is not None and eff_wm_backend != "azure"
        else {},
        subject_stores_by_app={app_id: subj_store} if subj_store is not None else {},
        key_resolvers_by_app={app_id: resolver},
        signers_by_app={app_id: signer},
        key_wrappers_by_app={app_id: wrapper} if wrapper is not None else {},
        blob_clients_by_url=blob_clients,
    )
    registry = ManagedAppRegistry(cfg, transports=transports, environ={"TEST_KEK": _KEK_B64})
    await registry.open()
    audit_trail = (
        OpsAuditTrail(storage=InMemoryLedgerStorage(), publisher=NullPublisher())
        if with_audit
        else None
    )
    reports = InMemoryReportStore() if with_reports else None
    clock = _FakeClock()
    tokens = ConfirmationTokenManager(_SECRET, clock=lambda: clock.now.timestamp())
    recovery = RecoveryOpsService(
        registry,
        tokens,
        audit_trail=audit_trail,
        report_store=reports,
        capabilities=caps,
        clock=clock,
    )
    governance = GovernanceOpsService(registry, audit_trail=audit_trail, capabilities=caps)
    return {
        "registry": registry,
        "storage": storage,
        "worm_svc": worm_svc,
        "reader": reader,
        "publisher": publisher,
        "wm_store": wm_store,
        "signer": signer,
        "resolver": resolver,
        "subject_store": subj_store,
        "privacy": privacy,
        "audit": audit_trail,
        "reports": reports,
        "tokens": tokens,
        "clock": clock,
        "recovery": recovery,
        "governance": governance,
        "caps": caps,
        "blob_clients": blob_clients,
    }


def _drop_latest_version(storage: InMemoryLedgerStorage, ledger_id: str, stream_key: str) -> None:
    docs = storage.docs[ledger_id]
    idxs = [i for i, d in enumerate(docs) if d.get("stream_key") == stream_key]
    docs.pop(idxs[-1])


def _tamper_latest_payload(
    storage: InMemoryLedgerStorage, ledger_id: str, stream_key: str, field: str, value: Any
) -> None:
    docs = [d for d in storage.docs[ledger_id] if d.get("stream_key") == stream_key]
    docs[-1]["payload"][field] = value


class TestRecoveryOpsService(unittest.IsolatedAsyncioTestCase):
    async def test_run_verify_incremental_full_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = await _build_env(Path(td), signed=True)
            ldg = _make_signed_ledger(
                app_id="app-a",
                ledger_id="orders",
                storage=env["storage"],
                publisher=env["publisher"],
                signer=env["signer"],
                resolver=env["resolver"],
            )
            await ldg.append({"id": "s1", "val": 1}, actor="u", notes="n1")
            await ldg.flush()

            rec: RecoveryOpsService = env["recovery"]
            out1 = await rec.run_verify("app-a", full_verify=False, actor="alice")
            self.assertTrue(out1["ok"])
            self.assertEqual(out1["exit_code"], 0)
            self.assertIsNotNone(out1["run_id"])

            env["clock"].advance(1)
            out2 = await rec.run_verify(
                "app-a", ledger_ids=["orders"], full_verify=True, max_ahead_age_seconds=5.0
            )
            self.assertTrue(out2["ok"])
            runs = await env["reports"].list_runs("app-a")
            self.assertEqual(len(runs), 2)
            self.assertTrue(runs[0].full_verify)

            # Empty ledger_ids and unknown ledger_id
            with self.assertRaises(ValueError):
                await rec.run_verify("app-a", ledger_ids=[])
            with self.assertRaises(KeyError):
                await rec.run_verify("app-a", ledger_ids=["missing"])

            # Rollback yields exit_code=2
            await ldg.append({"id": "s1", "val": 2}, actor="u", notes="n2")
            await ldg.flush()
            _drop_latest_version(env["storage"], "orders", "s1")
            out3 = await rec.run_verify("app-a", full_verify=True)
            self.assertFalse(out3["ok"])
            self.assertEqual(out3["exit_code"], 2)

            # Missing report store returns run_id=None
            rec_no_store = RecoveryOpsService(env["registry"], env["tokens"])
            out4 = await rec_no_store.run_verify("app-a")
            self.assertIsNone(out4["run_id"])

            # Missing worm_reader raises ValueError
            fake_app = SimpleNamespace(
                config=env["registry"].app("app-a").config,
                worm_reader=None,
                key_resolver=None,
            )
            with patch.object(env["registry"], "app", return_value=fake_app):
                with self.assertRaises(ValueError):
                    await rec.run_verify("app-a")
            await env["registry"].close()

    async def test_restore_happy_path_leases_drift_blockers_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = await _build_env(Path(td), signed=True)
            ldg = _make_signed_ledger(
                app_id="app-a",
                ledger_id="orders",
                storage=env["storage"],
                publisher=env["publisher"],
                signer=env["signer"],
                resolver=env["resolver"],
            )
            await ldg.append({"id": "s1", "val": 1}, actor="u", notes="n1")
            await ldg.append({"id": "s1", "val": 2}, actor="u", notes="n2")
            await ldg.flush()
            _drop_latest_version(env["storage"], "orders", "s1")

            rec: RecoveryOpsService = env["recovery"]
            plan = await rec.plan_restore("app-a", stream_keys=["s1"], actor="ops1")
            self.assertEqual(plan.blockers, ())
            self.assertIsNotNone(plan.confirm_token)
            self.assertEqual(plan.plan["planned_restores"]["orders"]["s1"], [2])

            # Capability disabled
            rec_ro = RecoveryOpsService(
                env["registry"], env["tokens"], capabilities=CapabilityConfig()
            )
            with self.assertRaises(PermissionError):
                await rec_ro.execute_restore(
                    "app-a",
                    stream_keys=["s1"],
                    confirm_token=plan.confirm_token or "",
                    reason="r",
                    actor="ops1",
                )

            # Blank reason
            with self.assertRaises(ValueError):
                await rec.execute_restore(
                    "app-a",
                    stream_keys=["s1"],
                    confirm_token=plan.confirm_token or "",
                    reason="   ",
                    actor="ops1",
                )

            # Execute succeeds, persists report and audit
            res = await rec.execute_restore(
                "app-a",
                stream_keys=["s1"],
                confirm_token=plan.confirm_token or "",
                reason="restore after rollback",
                actor="ops1",
                roles=["admin"],
            )
            self.assertTrue(res.result["ok"])
            self.assertEqual(res.result["restored"]["orders"]["s1"], [2])
            self.assertIsNotNone(res.run_id)
            self.assertIsNotNone(res.audit_entry_hash)

            # Token replay fails
            with self.assertRaises(TokenError):
                await rec.execute_restore(
                    "app-a",
                    stream_keys=["s1"],
                    confirm_token=plan.confirm_token or "",
                    reason="replay",
                    actor="ops1",
                )

            # Active lease warns and blocks execute unless force_ignore_leases=True
            await ldg.append({"id": "s1", "val": 3}, actor="u", notes="n3")
            await ldg.flush()
            _drop_latest_version(env["storage"], "orders", "s1")
            env["storage"].leases[("orders", "s1")] = ("worker-1", time.time() + 300)
            p_lease = await rec.plan_restore("app-a", actor="ops1")
            self.assertFalse(p_lease.plan["quiescent"])
            self.assertTrue(any("lease" in w.lower() for w in p_lease.warnings))
            with self.assertRaises(ValueError):
                await rec.execute_restore(
                    "app-a",
                    confirm_token=p_lease.confirm_token or "",
                    reason="try without override",
                    actor="ops1",
                )
            p_lease2 = await rec.plan_restore("app-a", actor="ops1")
            r_lease = await rec.execute_restore(
                "app-a",
                confirm_token=p_lease2.confirm_token or "",
                reason="override active lease",
                actor="ops1",
                force_ignore_leases=True,
            )
            self.assertTrue(r_lease.result["ok"])
            env["storage"].leases.clear()

            # Head drift between plan and execute fails closed
            p_drift = await rec.plan_restore("app-a", actor="ops1")
            await ldg.append({"id": "s1", "val": 4}, actor="u", notes="n4")
            await ldg.flush()
            with self.assertRaises(TokenError):
                await rec.execute_restore(
                    "app-a",
                    confirm_token=p_drift.confirm_token or "",
                    reason="stale plan",
                    actor="ops1",
                )

            # Drifted streams warning & unconditional rejection on execute
            p_probe = await rec.plan_restore("app-a", actor="ops1")
            drifted_q = QuiescenceReport(
                quiescent=False,
                checked_at=_T0.isoformat(),
                active_leases=(),
                head_snapshot={"orders": {"s1": 4}},
                drifted_streams=("orders:s1",),
            )
            with patch(
                "dapr_ledger.ops.recovery_ops.check_producer_quiescence", return_value=drifted_q
            ):
                pw = await rec.plan_restore("app-a", actor="ops1")
                self.assertTrue(any("drifted" in w.lower() for w in pw.warnings))
                with self.assertRaises(ValueError):
                    await rec.execute_restore(
                        "app-a",
                        confirm_token=p_probe.confirm_token or "",
                        reason="drift check",
                        actor="ops1",
                        force_ignore_leases=True,
                    )

            # Fork blocker yields confirm_token=None
            _drop_latest_version(env["storage"], "orders", "s1")
            p_before_fork = await rec.plan_restore("app-a", actor="ops1")
            fork_ldg = _make_signed_ledger(
                app_id="app-a",
                ledger_id="orders",
                storage=env["storage"],
                publisher=env["publisher"],
                signer=env["signer"],
                resolver=env["resolver"],
            )
            await fork_ldg.append({"id": "s1", "val": 999}, actor="evil", notes="fork")
            p_fork = await rec.plan_restore("app-a", actor="ops1")
            self.assertTrue(p_fork.blockers)
            self.assertIsNone(p_fork.confirm_token)
            self.assertIsNone(p_fork.expires_at)
            # Blocker appearing after plan blocks execute
            with self.assertRaises(ValueError):
                await rec.execute_restore(
                    "app-a",
                    confirm_token=p_before_fork.confirm_token or "",
                    reason="post-fork",
                    actor="ops1",
                )
            await env["registry"].close()

    async def test_restore_without_audit_and_long_target(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = await _build_env(
                Path(td),
                ledgers=(ManagedLedgerConfig(ledger_id="l1"), ManagedLedgerConfig(ledger_id="l2")),
                with_audit=False,
            )
            rec: RecoveryOpsService = env["recovery"]
            many_keys = [f"stream-{i:04d}" for i in range(40)]
            plan = await rec.plan_restore("app-a", stream_keys=many_keys, actor="ops1")
            self.assertLessEqual(len(plan.target), 256)
            self.assertIn("...", plan.target)
            res = await rec.execute_restore(
                "app-a",
                stream_keys=many_keys,
                confirm_token=plan.confirm_token or "",
                reason="noop multi",
                actor="ops1",
            )
            self.assertIsNone(res.audit_entry_hash)
            await env["registry"].close()

    async def test_replay_ahead_and_missing_publisher_and_blocker(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_np = await _build_env(Path(td), app_id="np", with_publisher=False)
            with self.assertRaises(ValueError):
                await env_np["recovery"].plan_replay_ahead("np", actor="ops1")
            await env_np["registry"].close()

            env = await _build_env(Path(td), signed=True)
            ldg = _make_signed_ledger(
                app_id="app-a",
                ledger_id="orders",
                storage=env["storage"],
                publisher=env["publisher"],
                signer=env["signer"],
                resolver=env["resolver"],
            )
            await ldg.append({"id": "s1", "val": 1}, actor="u", notes="n1")
            await ldg.flush()
            await ldg.append({"id": "s1", "val": 2}, actor="u", notes="n2")
            await ldg.append({"id": "s1", "val": 3}, actor="u", notes="n3")

            rec: RecoveryOpsService = env["recovery"]
            plan = await rec.plan_replay_ahead("app-a", full_verify=True, actor="ops1")
            self.assertEqual(plan.plan["planned_replays"]["orders"]["s1"], [2, 3])
            self.assertIsNotNone(plan.confirm_token)
            res = await rec.execute_replay_ahead(
                "app-a",
                full_verify=True,
                confirm_token=plan.confirm_token or "",
                reason="replay ahead",
                actor="ops1",
            )
            self.assertTrue(res.result["ok"])
            self.assertEqual(res.result["replayed"]["orders"]["s1"], [2, 3])
            loaded = await env["reader"].load_stream("app-a", "orders", "s1")
            self.assertEqual([r.entry.version for r in loaded.records], [1, 2, 3])

            # Tamper causes blocker on plan and execute
            await ldg.append({"id": "s1", "val": 4}, actor="u", notes="n4")
            p_ok = await rec.plan_replay_ahead("app-a", actor="ops1")
            _tamper_latest_payload(env["storage"], "orders", "s1", "val", 999)
            p_bad = await rec.plan_replay_ahead("app-a", actor="ops1")
            self.assertTrue(p_bad.blockers)
            self.assertIsNone(p_bad.confirm_token)
            with self.assertRaises(ValueError):
                await rec.execute_replay_ahead(
                    "app-a",
                    confirm_token=p_ok.confirm_token or "",
                    reason="blocked",
                    actor="ops1",
                )
            await env["registry"].close()

    async def test_cutover_plaintext_and_pseudonymized_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Plaintext (unsigned Mode B) with schema_version=3 preservation
            env_pt = await _build_env(Path(td), app_id="pt", signed=False)
            ldg_pt = _make_signed_ledger(
                app_id="pt",
                ledger_id="orders",
                storage=env_pt["storage"],
                publisher=env_pt["publisher"],
                signer=env_pt["signer"],
                resolver=env_pt["resolver"],
                schema_version=3,
            )
            await ldg_pt.append(
                {"id": "ord-1", "amount": 50, "epoch_cutover": {"old": True}},
                actor="u",
                notes="v1",
            )
            await ldg_pt.flush()
            rec_pt: RecoveryOpsService = env_pt["recovery"]

            # Empty WORM stream blocker
            p_empty = await rec_pt.plan_cutover(
                "pt", "orders", "missing", new_stream_key="m2", actor="ops1"
            )
            self.assertIn("worm_checkpoints_empty", p_empty.blockers)
            self.assertIsNone(p_empty.confirm_token)

            p_pt = await rec_pt.plan_cutover(
                "pt", "orders", "ord-1", new_stream_key="ord-1-e2", actor="ops1"
            )
            self.assertEqual(p_pt.plan["anchor_schema_version"], 3)
            self.assertNotIn("epoch_cutover", p_pt.plan["payload_keys"])
            r_pt = await rec_pt.execute_cutover(
                "pt",
                "orders",
                "ord-1",
                new_stream_key="ord-1-e2",
                confirm_token=p_pt.confirm_token or "",
                reason="cutover pt",
                actor="ops1",
            )
            self.assertIsNone(r_pt.cache_epoch)
            self.assertEqual(r_pt.target_ref, "ord-1")
            loaded_pt = await env_pt["reader"].load_stream("pt", "orders", "ord-1-e2")
            self.assertEqual(len(loaded_pt.records), 1)
            self.assertEqual(loaded_pt.records[0].entry.schema_version, 3)
            self.assertEqual(loaded_pt.records[0].entry.payload["amount"], 50)
            self.assertEqual(
                loaded_pt.records[0].entry.payload["epoch_cutover"]["previous_stream_key"], "ord-1"
            )

            # Explicit extra_payload + anchor drift rejection
            p_exp = await rec_pt.plan_cutover(
                "pt",
                "orders",
                "ord-1-e2",
                new_stream_key="ord-1-e3",
                extra_payload={"id": "ord-1-e3", "amount": 75, "epoch_cutover": {"ignore": 1}},
                actor="ops1",
            )
            with self.assertRaises(TokenError):
                await rec_pt.execute_cutover(
                    "pt",
                    "orders",
                    "ord-1-e2",
                    new_stream_key="ord-1-e3",
                    extra_payload={"id": "ord-1-e3", "amount": 80},
                    confirm_token=p_exp.confirm_token or "",
                    reason="mismatch",
                    actor="ops1",
                )
            await env_pt["registry"].close()

            # Pseudonymized user_ledger with encrypt_payload=True (signed Mode B)
            lcfg = ManagedLedgerConfig(
                ledger_id="users",
                stream_key_field="user_id",
                privacy_policy="user_ledger",
                encrypt_payload=True,
                schema_version=2,
            )
            env = await _build_env(
                Path(td), app_id="priv", signed=True, ledgers=(lcfg,), privacy_enabled=True
            )
            policy = lcfg.build_privacy_policy()
            ldg = _make_signed_ledger(
                app_id="priv",
                ledger_id="users",
                storage=env["storage"],
                publisher=env["publisher"],
                signer=env["signer"],
                resolver=env["resolver"],
                stream_key="user_id",
                schema_version=2,
                privacy=env["privacy"],
                privacy_policy=policy,
            )
            email = "alice@example.com"
            await ldg.append({"user_id": email, "tier": "gold"}, actor=email, notes="signup")
            await ldg.flush()
            sid = await env["privacy"].lookup_subject_id(email)
            self.assertIsNotNone(sid)
            assert sid is not None
            before_epoch = await get_cache_epoch(env["subject_store"])

            rec: RecoveryOpsService = env["recovery"]
            p_priv = await rec.plan_cutover("priv", "users", sid, actor="ops1")
            self.assertEqual(p_priv.plan["new_stream_key"], f"{sid}.e2")
            self.assertEqual(p_priv.plan["anchor_schema_version"], 2)
            self.assertNotIn(email, str(p_priv.model_dump(mode="json")))
            self.assertTrue(any("cache_epoch" in w for w in p_priv.warnings))

            # Execute cutover
            r_priv = await rec.execute_cutover(
                "priv",
                "users",
                sid,
                confirm_token=p_priv.confirm_token or "",
                reason="recover user stream",
                actor="ops1",
            )
            self.assertEqual(r_priv.target_ref, sid)
            self.assertEqual(r_priv.cache_epoch, before_epoch + 1)
            self.assertEqual(await get_cache_epoch(env["subject_store"]), before_epoch + 1)
            subj = await env["subject_store"].get_by_subject_id(sid)
            self.assertEqual(subj.active_stream_key("users"), f"{sid}.e2")
            audit_items = (await env["audit"].list_entries(app_id="priv"))["items"]
            self.assertEqual(len(audit_items), 1)
            self.assertEqual(audit_items[0]["payload"]["target_ref"], sid)
            self.assertNotIn(email, str(audit_items[0]))

            # Verify new WORM entry is decrypted properly & preserves schema_version=2
            loaded_e2 = await env["reader"].load_stream("priv", "users", f"{sid}.e2")
            self.assertEqual(loaded_e2.records[0].entry.schema_version, 2)
            unprot = await env["privacy"].unprotect_entries(
                policy,
                app_id="priv",
                ledger_id="users",
                stream_key_field="user_id",
                docs=[loaded_e2.records[0].entry.model_dump(mode="json")],
                tolerant=False,
            )
            self.assertEqual(unprot[0].doc["payload"]["tier"], "gold")
            self.assertEqual(unprot[0].doc["payload"]["user_id"], email)

            # Tampered WORM blocker on plan & execute
            p_pre_tamper = await rec.plan_cutover("priv", "users", f"{sid}.e2", actor="ops1")
            bname = checkpoint_blob_name("priv", "users", f"{sid}.e2", 1)
            raw_blob, etag = env["worm_svc"].containers["checkpoints"][bname]
            env["worm_svc"].containers["checkpoints"][bname] = (
                raw_blob.replace(b'"schema_version":2', b'"schema_version":9'),
                etag,
            )
            p_tampered = await rec.plan_cutover("priv", "users", f"{sid}.e2", actor="ops1")
            self.assertTrue(p_tampered.blockers)
            self.assertIsNone(p_tampered.confirm_token)
            with self.assertRaises(ValueError):
                await rec.execute_cutover(
                    "priv",
                    "users",
                    f"{sid}.e2",
                    confirm_token=p_pre_tamper.confirm_token or "",
                    reason="tampered",
                    actor="ops1",
                )
            await env["registry"].close()

    async def test_watermark_reset_scopes_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_nw = await _build_env(Path(td), app_id="nw", with_watermark=False)
            with self.assertRaises(ValueError):
                await env_nw["recovery"].plan_watermark_reset("nw", actor="ops1")
            await env_nw["registry"].close()

            env = await _build_env(
                Path(td),
                ledgers=(ManagedLedgerConfig(ledger_id="l1"), ManagedLedgerConfig(ledger_id="l2")),
            )
            wm = env["wm_store"]
            for lid, sk in (("l1", "a"), ("l1", "b"), ("l2", "c")):
                await wm.put_watermark(
                    VerificationWatermark(
                        app_id="app-a",
                        ledger_id=lid,
                        stream_key=sk,
                        verified_version=1,
                        verified_entry_hash="a" * 64,
                        verified_at=_T0.isoformat(),
                    )
                )
            rec: RecoveryOpsService = env["recovery"]
            with self.assertRaises(ValueError):
                await rec.plan_watermark_reset("app-a", stream_key="a", actor="ops1")

            # Single stream (existing & missing)
            p_miss = await rec.plan_watermark_reset(
                "app-a", ledger_id="l1", stream_key="none", actor="ops1"
            )
            self.assertEqual(p_miss.plan["delete_count"], 0)
            p_one = await rec.plan_watermark_reset(
                "app-a", ledger_id="l1", stream_key="a", actor="ops1"
            )
            self.assertEqual(p_one.plan["delete_count"], 1)
            r_one = await rec.execute_watermark_reset(
                "app-a",
                ledger_id="l1",
                stream_key="a",
                confirm_token=p_one.confirm_token or "",
                reason="reset one",
                actor="ops1",
            )
            self.assertEqual(r_one.result["deleted_count"], 1)
            self.assertIsNone(await wm.get_watermark("app-a", "l1", "a"))

            # Reset missing returns deleted_count=0
            p_miss2 = await rec.plan_watermark_reset(
                "app-a", ledger_id="l1", stream_key="a", actor="ops1"
            )
            r_miss = await rec.execute_watermark_reset(
                "app-a",
                ledger_id="l1",
                stream_key="a",
                confirm_token=p_miss2.confirm_token or "",
                reason="already gone",
                actor="ops1",
            )
            self.assertEqual(r_miss.result["deleted_count"], 0)

            # Reset entire ledger & entire app
            p_ldg = await rec.plan_watermark_reset("app-a", ledger_id="l1", actor="ops1")
            self.assertEqual(p_ldg.plan["delete_count"], 1)
            r_ldg = await rec.execute_watermark_reset(
                "app-a",
                ledger_id="l1",
                confirm_token=p_ldg.confirm_token or "",
                reason="reset ledger",
                actor="ops1",
            )
            self.assertEqual(r_ldg.result["deleted_count"], 1)

            p_all = await rec.plan_watermark_reset("app-a", actor="ops1")
            self.assertEqual(p_all.plan["delete_count"], 1)
            r_all = await rec.execute_watermark_reset(
                "app-a",
                confirm_token=p_all.confirm_token or "",
                reason="reset all",
                actor="ops1",
            )
            self.assertEqual(r_all.result["deleted_count"], 1)
            await env["registry"].close()


class TestGovernanceAndScheduler(unittest.IsolatedAsyncioTestCase):
    async def test_chain_reset_policy_and_allowlist_snippet(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lcfg = ManagedLedgerConfig(ledger_id="events", on_tamper="continue")
            env = await _build_env(Path(td), signed=True, ledgers=(lcfg,))
            ldg = _make_signed_ledger(
                app_id="app-a",
                ledger_id="events",
                storage=env["storage"],
                publisher=env["publisher"],
                signer=env["signer"],
                resolver=env["resolver"],
                on_tamper="continue",
            )
            await ldg.append({"id": "s1", "n": 1}, actor="u", notes="1")
            await ldg.flush()
            # Trigger chain reset by tampering latest in producer
            _tamper_latest_payload(env["storage"], "events", "s1", "n", 999)
            reset_entry = await ldg.append({"id": "s1", "n": 2}, actor="u", notes="reset")
            await ldg.flush()

            gov: GovernanceOpsService = env["governance"]
            view = await gov.inspect_chain_reset_policy("app-a", "events")
            self.assertEqual(view.policy_state, "opt_in")
            self.assertTrue(view.allows_chain_reset)
            self.assertEqual(view.historical_reset_hashes, (reset_entry.entry_hash,))
            self.assertEqual(len(view.reset_events), 1)
            parsed = AllowlistConfig.model_validate(view.allowlist_snippet)
            self.assertIn(reset_entry.entry_hash, parsed.apps["app-a"].historical_reset_hashes)

            with self.assertRaises(KeyError):
                await gov.inspect_chain_reset_policy("app-a", "unknown")

            # App with worm_reader=None still returns policy view cleanly
            fake_app = SimpleNamespace(
                config=env["registry"].app("app-a").config,
                storage=env["storage"],
                key_resolver=env["resolver"],
                allowlist=None,
                worm_reader=None,
            )
            with patch.object(env["registry"], "app", return_value=fake_app):
                view_no_worm = await gov.inspect_chain_reset_policy("app-a", "events")
                self.assertEqual(view_no_worm.historical_reset_hashes, ())
            await env["registry"].close()

    async def test_snapshots_list_and_create_including_pseudonymized(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lcfg = ManagedLedgerConfig(
                ledger_id="users", stream_key_field="user_id", privacy_policy="user_ledger"
            )
            env = await _build_env(
                Path(td), signed=True, ledgers=(lcfg,), privacy_enabled=True, with_audit=True
            )
            ldg = _make_signed_ledger(
                app_id="app-a",
                ledger_id="users",
                storage=env["storage"],
                publisher=env["publisher"],
                signer=env["signer"],
                resolver=env["resolver"],
                stream_key="user_id",
                privacy=env["privacy"],
                privacy_policy=lcfg.build_privacy_policy(),
            )
            for i in range(4):
                await ldg.append(
                    {"user_id": "bob@example.com", "n": i}, actor="bob@example.com", notes="n"
                )
            sid = await env["privacy"].lookup_subject_id("bob@example.com")
            assert sid is not None
            await ldg.append(
                {"user_id": "small@example.com", "n": 0}, actor="small@example.com", notes="n"
            )

            gov: GovernanceOpsService = env["governance"]
            rows = await gov.list_snapshots("app-a", "users")
            by_sk = {r.stream_key: r for r in rows}
            self.assertEqual(by_sk[sid].head_version, 4)
            self.assertEqual(by_sk[sid].snapshot_gap, 4)

            # Capability disabled & invalid min_gap
            gov_ro = GovernanceOpsService(env["registry"], capabilities=CapabilityConfig())
            with self.assertRaises(PermissionError):
                await gov_ro.create_snapshots("app-a", "users", actor="ops1")
            with self.assertRaises(ValueError):
                await gov.create_snapshots("app-a", "users", min_gap=-1, actor="ops1")
            with self.assertRaises(ValueError):
                await gov.create_snapshots("app-a", "users", min_gap=True, actor="ops1")  # type: ignore[arg-type]

            # min_gap=3 snapshots only bob (4 >= 3) using by_subject_id=True
            res = await gov.create_snapshots(
                "app-a", "users", min_gap=3, actor="ops1", roles=["admin"]
            )
            self.assertEqual([c["stream_key"] for c in res["created"]], [sid])
            self.assertEqual(res["created"][0]["version"], 4)
            self.assertIsNotNone(res["audit_entry_hash"])
            rows_after = {r.stream_key: r for r in await gov.list_snapshots("app-a", "users")}
            self.assertEqual(rows_after[sid].snapshot_gap, 0)

            # Explicit stream_keys with missing stream & no audit trail
            gov_no_audit = GovernanceOpsService(env["registry"], capabilities=env["caps"])
            res2 = await gov_no_audit.create_snapshots(
                "app-a", "users", stream_keys=[sid, "nonexistent"], actor="ops1"
            )
            self.assertEqual(res2["skipped"], ["nonexistent"])
            self.assertIsNone(res2["audit_entry_hash"])
            await env["registry"].close()

    async def test_scheduler_cadence_azure_locks_errors_and_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            blob_svc = FakeBlobServiceClient()
            env = await _build_env(
                Path(td),
                verify_interval=60.0,
                full_verify_interval=300.0,
                watermark_backend="azure",
                blob_service=blob_svc,
            )
            clock: _FakeClock = env["clock"]
            sched = OpsScheduler(
                env["registry"],
                env["recovery"],
                env["reports"],
                poll_interval_seconds=0.05,
                lock_ttl_seconds=120.0,
                clock=clock,
                owner_id="sched-1",
            )
            with self.assertRaises(ValueError):
                OpsScheduler(env["registry"], env["recovery"], poll_interval_seconds=0)
            with self.assertRaises(ValueError):
                OpsScheduler(env["registry"], env["recovery"], lock_ttl_seconds=True)  # type: ignore[arg-type]

            # Tick 1: full verify due first
            await sched.run_once()
            self.assertEqual(sched.stats.runs_completed, 1)
            runs = await env["reports"].list_runs("app-a")
            self.assertTrue(runs[0].full_verify)
            self.assertEqual(runs[0].trigger, "scheduler")

            # Tick 2 (+10s): nothing due
            clock.advance(10)
            await sched.run_once()
            self.assertEqual(sched.stats.runs_completed, 1)

            # Tick 3 (+60s): incremental due
            clock.advance(60)
            await sched.run_once()
            self.assertEqual(sched.stats.runs_completed, 2)
            runs = await env["reports"].list_runs("app-a")
            self.assertFalse(runs[0].full_verify)

            # Fresh scheduler seeds last_run_at & last_full_verify_at from report_store
            sched2 = OpsScheduler(env["registry"], env["recovery"], env["reports"], clock=clock)
            await sched2.run_once()
            self.assertEqual(sched2.stats.runs_completed, 0)

            # Azure blob lock contention skips cleanly
            blob_client = env["blob_clients"]["https://acct.blob.core.windows.net"]
            await blob_client.try_acquire_lock_blob(
                "wm-state",
                "locks/scheduler/app-a.lock",
                "other-replica",
                ttl_seconds=120.0,
                now=clock.now.timestamp(),
            )
            clock.advance(65)
            await sched.run_once()
            self.assertEqual(sched.stats.lock_skipped, 1)
            await blob_client.release_lock_blob(
                "wm-state", "locks/scheduler/app-a.lock", "other-replica"
            )

            # Local lock contention skips cleanly
            local_lock = sched._app_locks["app-a"]
            await local_lock.acquire()
            try:
                await sched.run_once()
                self.assertEqual(sched.stats.lock_skipped, 2)
            finally:
                local_lock.release()

            # Error recording
            with patch.object(env["recovery"], "run_verify", side_effect=RuntimeError("boom")):
                await sched.run_once()
            self.assertEqual(sched.stats.runs_failed, 1)
            self.assertFalse(sched.stats.last_ok["app-a"])

            # start/stop idempotency (including stop before start)
            await sched.stop()
            await sched.start()
            await sched.start()
            await asyncio.sleep(0.02)
            await sched.stop()
            await env["registry"].close()

        # App with no schedule intervals is skipped; incremental-only file-backed app
        with tempfile.TemporaryDirectory() as td:
            env_none = await _build_env(Path(td))
            sched_n = OpsScheduler(env_none["registry"], env_none["recovery"])
            await sched_n.run_once()
            self.assertEqual(sched_n.stats.runs_completed, 0)
            await env_none["registry"].close()

            env_file = await _build_env(
                Path(td), app_id="file-app", verify_interval=60.0, watermark_backend="file"
            )
            sched_f = OpsScheduler(
                env_file["registry"],
                env_file["recovery"],
                env_file["reports"],
                clock=env_file["clock"],
            )
            await sched_f.run_once()
            self.assertEqual(sched_f.stats.runs_completed, 1)
            sched_f2 = OpsScheduler(
                env_file["registry"],
                env_file["recovery"],
                env_file["reports"],
                clock=env_file["clock"],
            )
            await sched_f2.run_once()
            self.assertEqual(sched_f2.stats.runs_completed, 0)
            await env_file["registry"].close()

    def test_prometheus_metrics_formatting_and_escaping(self) -> None:
        overview = FleetOverview(
            generated_at=_T0.isoformat(),
            healthy_apps=1,
            degraded_apps=1,
            total_unpublished=7,
            apps=(
                AppHealthSummary(
                    app_id='app-"a"\\1\n',
                    display_name=None,
                    storage_backend="mongo",
                    worm_source="azure",
                    privacy_enabled=True,
                    ledger_count=1,
                    total_streams=3,
                    total_unpublished=5,
                    active_leases=0,
                    latest_run=None,
                    verify_age_seconds=12.5,
                    verify_overdue=False,
                    ok=True,
                ),
                AppHealthSummary(
                    app_id="app-b",
                    display_name="B",
                    storage_backend="postgres",
                    worm_source="jsonl",
                    privacy_enabled=False,
                    ledger_count=1,
                    total_streams=1,
                    total_unpublished=2,
                    active_leases=1,
                    latest_run=None,
                    verify_age_seconds=None,
                    verify_overdue=True,
                    ok=False,
                ),
            ),
            audit_enabled=True,
            audit_stream_count=2,
        )
        no_stats = format_ops_prometheus_metrics(overview)
        self.assertIn("dapr_ledger_ops_apps_total 2", no_stats)
        self.assertIn('app_id="app-\\"a\\"\\\\1\\n"', no_stats)
        self.assertIn("dapr_ledger_ops_verify_age_seconds{", no_stats)
        self.assertNotIn("scheduler_ticks_total", no_stats)

        stats = SchedulerStats(
            ticks=4,
            runs_completed=3,
            runs_failed=1,
            lock_skipped=2,
            requests_executed=5,
            requests_failed=1,
        )
        with_stats = format_ops_prometheus_metrics(overview, stats)
        self.assertIn("dapr_ledger_ops_scheduler_ticks_total 4", with_stats)
        self.assertIn("dapr_ledger_ops_scheduler_runs_completed_total 3", with_stats)
        self.assertIn("dapr_ledger_ops_scheduler_runs_failed_total 1", with_stats)
        self.assertIn("dapr_ledger_ops_scheduler_lock_skipped_total 2", with_stats)
        self.assertIn("dapr_ledger_ops_scheduler_requests_executed_total 5", with_stats)
        self.assertIn("dapr_ledger_ops_scheduler_requests_failed_total 1", with_stats)
        self.assertTrue(with_stats.endswith("\n"))
