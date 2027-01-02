from __future__ import annotations

import asyncio
import base64
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient

from dapr_ledger.azure_blob import AzureBlobClient
from dapr_ledger.errors import (
    LedgerTamperedError,
    PreconditionFailedError,
    PrivacyError,
    StorageUnavailableError,
)
from dapr_ledger.ledger import Ledger
from dapr_ledger.ops import (
    CapabilityConfig,
    ChangeRequestStoreConfig,
    CommandCenterConfig,
    InMemoryChangeRequestStore,
    ManagedAppConfig,
    ManagedAppRegistry,
    ManagedLedgerConfig,
    OpsAuditConfig,
    OpsScheduler,
    OpsTransports,
    RecoveryOpsService,
    ReportStoreConfig,
    RoleConfig,
    TokenError,
    create_ops_app,
    load_ui_template,
    ops_main,
)
from dapr_ledger.ops.tokens import ConfirmationTokenManager
from dapr_ledger.privacy import (
    InMemorySubjectStore,
    LocalAesKeyWrapper,
    PrivacyManager,
    PrivacyPolicy,
)
from dapr_ledger.reconcile_reports import AzureBlobReportStore, FileReportStore, InMemoryReportStore
from dapr_ledger.reference.auth import Authenticator
from dapr_ledger.signing import NoopKeyResolver, NoopSigner
from dapr_ledger.storage import checkpoint_blob_name
from dapr_ledger.testing import InMemoryLedgerStorage
from dapr_ledger.watermark import InMemoryWatermarkStore
from dapr_ledger.worm_publisher import FileWormPublisher
from dapr_ledger.worm_readers import FileWormReader
from tests._fake_azure import FakeBlobServiceClient

_SECRET = b"p7-confirm-secret-32-bytes-long!"
_KEK_V1 = b"1" * 32
_KEK_V2 = b"2" * 32
_READ = "ops.read"
_PRIV = "ops.privacy"
_APPR = "ops.approver"
_ADMIN = "ops.admin"


def _headers(actor: str, *roles: str) -> dict[str, str]:
    return {"X-Actor": actor, "X-Roles": ",".join(roles)}


def _build_fixture(
    tmp_path: Path,
    *,
    caps: CapabilityConfig | None = None,
    roles: RoleConfig | None = None,
    with_audit: bool = True,
    with_reports: bool = True,
    with_cr: bool = True,
    privacy_enabled: bool = True,
    app_id: str = "app-a",
) -> dict[str, Any]:
    worm_path = tmp_path / f"{app_id}.jsonl"
    storage = InMemoryLedgerStorage()
    sub_store = InMemorySubjectStore()
    wm_store = InMemoryWatermarkStore()
    kw = LocalAesKeyWrapper(keys={"v1": _KEK_V1, "v2": _KEK_V2}, active_key_id="v2")
    publisher = FileWormPublisher(worm_path)
    reader = FileWormReader(worm_path)
    privacy = PrivacyManager(sub_store, key_wrapper=kw) if privacy_enabled else None

    ledger_policy = (
        PrivacyPolicy.user_ledger(encrypt_notes=True, encrypt_fields=("secret",))
        if privacy_enabled
        else None
    )
    led = Ledger(
        app_id=app_id,
        ledger_id="orders",
        stream_key="user_id",
        storage=storage,
        signer=NoopSigner(),
        publisher=publisher,
        key_resolver=NoopKeyResolver(),
        privacy=privacy,
        privacy_policy=ledger_policy,
    )

    async def _seed() -> tuple[str, str, int]:
        if privacy_enabled and privacy is not None:
            e1 = await led.append(
                {"user_id": "alice@example.com", "secret": "s1", "item": "book"},
                actor="svc",
                notes="private note",
            )
            e2 = await led.append(
                {"user_id": "alice@example.com", "secret": "s2", "item": "pen"},
                actor="svc",
                notes="second note",
            )
            rec = await sub_store.get_by_external_id("alice@example.com")
            assert rec is not None
            stored_sk = rec.active_stream_key("orders")
            await led.flush()
            return stored_sk, rec.subject_id, e2.version
        e1 = await led.append({"user_id": "s1", "item": "book"}, actor="svc", notes="plain note")
        await led.flush()
        return e1.stream_key, "s1", e1.version

    stream_key, subject_id, version = asyncio.run(_seed())

    app_cfg = ManagedAppConfig(
        app_id=app_id,
        display_name="App Alpha",
        ledgers=(
            ManagedLedgerConfig(
                ledger_id="orders",
                stream_key_field="user_id",
                privacy_policy="user_ledger" if privacy_enabled else "none",
                encrypt_notes=True,
                encrypt_fields=("secret",) if privacy_enabled else (),
            ),
        ),
        storage_backend="memory",
        worm_source="jsonl",
        worm_jsonl=worm_path,
        watermark_backend="none",
        privacy_enabled=privacy_enabled,
    )
    cfg = CommandCenterConfig(
        apps=(app_cfg,),
        capabilities=caps
        or CapabilityConfig(
            enable_privacy_write=True,
            enable_recovery_write=True,
            enable_decrypt_view=True,
            enable_on_demand_verify=True,
            enable_scheduler=False,
            require_dual_approval=True,
        ),
        roles=roles
        or RoleConfig(
            read_role=_READ,
            privacy_role=_PRIV,
            approver_role=_APPR,
            admin_role=_ADMIN,
        ),
        audit=OpsAuditConfig(enabled=with_audit, storage_backend="memory", worm_backend="memory"),
        reports=ReportStoreConfig(backend="memory" if with_reports else "none"),
        change_requests=ChangeRequestStoreConfig(backend="memory" if with_cr else "none"),
        insecure_dev=True,
    )
    report_store = InMemoryReportStore() if with_reports else None
    cr_store = InMemoryChangeRequestStore() if with_cr else None
    transports = OpsTransports(
        storages_by_app={app_id: storage},
        subject_stores_by_app={app_id: sub_store} if privacy_enabled else {},
        worm_readers_by_app={app_id: reader},
        publishers_by_app={app_id: publisher},
        watermarks_by_app={app_id: wm_store},
        key_resolvers_by_app={app_id: NoopKeyResolver()},
        signers_by_app={app_id: NoopSigner()},
        key_wrappers_by_app={app_id: kw} if privacy_enabled else {},
        report_store=report_store,
        change_request_store=cr_store,
    )
    auth = Authenticator(mode="insecure-headers")
    return {
        "cfg": cfg,
        "transports": transports,
        "auth": auth,
        "storage": storage,
        "sub_store": sub_store,
        "wm_store": wm_store,
        "publisher": publisher,
        "ledger": led,
        "worm_path": worm_path,
        "stream_key": stream_key,
        "subject_id": subject_id,
        "version": version,
        "blob_rel": checkpoint_blob_name(app_id, "orders", stream_key, 1).split("/", 1)[1],
        "blob_full": checkpoint_blob_name(app_id, "orders", stream_key, 1),
    }


class TestOpsServerStartupAndUi(unittest.TestCase):
    def test_ui_template_csp_headers_and_redirect(self) -> None:
        tpl = load_ui_template()
        self.assertIn("__CSP_NONCE__", tpl)
        self.assertNotIn("https://", tpl)
        self.assertNotIn("http://", tpl)
        with tempfile.TemporaryDirectory() as tmp:
            fx = _build_fixture(Path(tmp))
            app = create_ops_app(
                config=fx["cfg"],
                authenticator=fx["auth"],
                transports=fx["transports"],
                token_secret=_SECRET,
            )
            with TestClient(app) as client:
                redir = client.get("/", follow_redirects=False)
                self.assertEqual(redir.status_code, 307)
                self.assertEqual(redir.headers["location"], "/ui")

                r1 = client.get("/ui")
                r2 = client.get("/ui/")
                self.assertEqual(r1.status_code, 200)
                self.assertEqual(r2.status_code, 200)
                self.assertEqual(r1.headers["x-frame-options"], "DENY")
                self.assertEqual(r1.headers["x-content-type-options"], "nosniff")
                self.assertEqual(r1.headers["referrer-policy"], "no-referrer")
                self.assertEqual(r1.headers["cache-control"], "no-store")
                csp1 = r1.headers["content-security-policy"]
                csp2 = r2.headers["content-security-policy"]
                m1 = re.search(r"script-src 'nonce-([^']+)'", csp1)
                m2 = re.search(r"script-src 'nonce-([^']+)'", csp2)
                assert m1 and m2
                self.assertNotEqual(m1.group(1), m2.group(1))
                self.assertIn(f'nonce="{m1.group(1)}"', r1.text)
                self.assertNotIn("__CSP_NONCE__", r1.text)

    def test_health_and_readyz_healthy_and_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fx = _build_fixture(Path(tmp))
            app = create_ops_app(
                config=fx["cfg"],
                authenticator=fx["auth"],
                transports=fx["transports"],
                token_secret=_SECRET,
            )
            with TestClient(app) as client:
                h = client.get("/health")
                self.assertEqual(h.status_code, 200)
                self.assertEqual(h.json()["service"], "dapr-ledger-ops")

                rz = client.get("/readyz")
                self.assertEqual(rz.status_code, 200)
                self.assertEqual(rz.json()["status"], "ready")

                with patch.object(
                    app.state.diagnostics,
                    "get_fleet_overview",
                    side_effect=RuntimeError("boom"),
                ):
                    rz_fail = client.get("/readyz")
                self.assertEqual(rz_fail.status_code, 503)
                self.assertEqual(rz_fail.json()["status"], "not_ready")

    def test_fail_closed_startup_and_token_secret_resolution(self) -> None:
        unsafe = CommandCenterConfig(insecure_dev=False)
        with self.assertRaises(ValueError):
            create_ops_app(config=unsafe)

        # Dev mode logs warning for insecure settings and uses ephemeral secret fallback
        dev_cfg = CommandCenterConfig(insecure_dev=True)
        with self.assertLogs("dapr_ledger.ops.server", level="WARNING") as logs:
            app = create_ops_app(config=dev_cfg)
        self.assertIsNotNone(app)
        self.assertTrue(any("ephemeral" in msg for msg in logs.output))

        # Short explicit secret
        with self.assertRaises(ValueError):
            create_ops_app(config=dev_cfg, token_secret=b"short")

        # Missing env var
        cfg_env = CommandCenterConfig(confirm_token_secret_env="OPS_TOK_SEC", insecure_dev=True)
        with self.assertRaises(ValueError):
            create_ops_app(config=cfg_env, environ={})

        # Short env var
        with self.assertRaises(ValueError):
            create_ops_app(config=cfg_env, environ={"OPS_TOK_SEC": "too-short"})

        # Invalid base64 but >= 32 UTF-8 bytes
        raw_utf8 = "not-base64!?" * 4
        create_ops_app(config=cfg_env, environ={"OPS_TOK_SEC": raw_utf8})

        # Plain >= 32 UTF-8 bytes (strict base64 yields < 32 bytes)
        plain32 = "a" * 32
        create_ops_app(config=cfg_env, environ={"OPS_TOK_SEC": plain32})

        # Valid base64 encoding of 32 random bytes
        b64_32 = base64.b64encode(b"z" * 32).decode("ascii")
        create_ops_app(config=cfg_env, environ={"OPS_TOK_SEC": b64_32})

    def test_main_entrypoint_text_and_json_logging(self) -> None:
        cfg_text = CommandCenterConfig(insecure_dev=True, log_format="text", port=9001)
        cfg_json = CommandCenterConfig(insecure_dev=True, log_format="json", port=9002)
        with (
            patch("dapr_ledger.ops.config.CommandCenterConfig.from_env", return_value=cfg_text),
            patch("uvicorn.run") as run_mock,
        ):
            ops_main()
        self.assertEqual(run_mock.call_args.kwargs["port"], 9001)
        self.assertNotIn("log_config", run_mock.call_args.kwargs)

        with (
            patch("dapr_ledger.ops.config.CommandCenterConfig.from_env", return_value=cfg_json),
            patch("logging.config.dictConfig") as dict_cfg_mock,
            patch("uvicorn.run") as run_mock,
        ):
            ops_main()
        dict_cfg_mock.assert_called_once()
        self.assertIn("log_config", run_mock.call_args.kwargs)

    def test_server_imports_lazily_without_pymongo_or_psycopg(self) -> None:
        code = (
            "import sys; "
            "import dapr_ledger.ops.server; "
            "assert 'pymongo' not in sys.modules; "
            "assert 'psycopg' not in sys.modules; "
            "print('OK')"
        )
        proc = subprocess.run(  # noqa: S603
            [sys.executable, "-c", code], capture_output=True, text=True
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "OK")


class TestOpsRegistryReportStoreAndSchedulerFlag(unittest.TestCase):
    def test_build_report_store_all_backends(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # none
            reg_none = ManagedAppRegistry(
                CommandCenterConfig(reports=ReportStoreConfig(backend="none"))
            )
            self.assertIsNone(reg_none.build_report_store())

            # injected
            injected = InMemoryReportStore()
            reg_inj = ManagedAppRegistry(
                CommandCenterConfig(reports=ReportStoreConfig(backend="none")),
                transports=OpsTransports(report_store=injected),
            )
            self.assertIs(reg_inj.build_report_store(), injected)

            # memory + cache hit
            reg_mem = ManagedAppRegistry(
                CommandCenterConfig(reports=ReportStoreConfig(backend="memory"))
            )
            s1 = reg_mem.build_report_store()
            self.assertIsInstance(s1, InMemoryReportStore)
            self.assertIs(reg_mem.build_report_store(), s1)

            # file missing dir
            reg_fbad = ManagedAppRegistry(
                CommandCenterConfig(reports=ReportStoreConfig(backend="file"))
            )
            with self.assertRaises(ValueError):
                reg_fbad.build_report_store()

            # file valid
            reg_file = ManagedAppRegistry(
                CommandCenterConfig(
                    reports=ReportStoreConfig(backend="file", report_dir=Path(tmp) / "reps")
                )
            )
            self.assertIsInstance(reg_file.build_report_store(), FileReportStore)

            # azure pooled
            fake_blobs = AzureBlobClient(blob_service_client=FakeBlobServiceClient())
            url = "https://ops.blob.core.windows.net"
            reg_az = ManagedAppRegistry(
                CommandCenterConfig(
                    reports=ReportStoreConfig(backend="azure", azure_account_url=url)
                ),
                transports=OpsTransports(blob_clients_by_url={url: fake_blobs}),
            )
            self.assertIsInstance(reg_az.build_report_store(), AzureBlobReportStore)
            asyncio.run(reg_az.close())

    def test_scheduler_verify_enabled_false_skips_app_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fx = _build_fixture(Path(tmp))
            cfg = fx["cfg"].model_copy(
                update={
                    "apps": (fx["cfg"].apps[0].model_copy(update={"verify_interval_seconds": 1.0}),)
                }
            )
            reg = ManagedAppRegistry(cfg, transports=fx["transports"])
            asyncio.run(reg.open())
            rec = RecoveryOpsService(reg, ConfirmationTokenManager(_SECRET))
            sched = OpsScheduler(reg, rec, verify_enabled=False)
            stats = asyncio.run(sched.run_once())
            self.assertEqual(stats.ticks, 1)
            self.assertEqual(stats.runs_completed, 0)
            asyncio.run(reg.close())

    def test_lifespan_starts_scheduler_when_privacy_cr_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fx = _build_fixture(Path(tmp))
            app = create_ops_app(
                config=fx["cfg"],
                authenticator=fx["auth"],
                transports=fx["transports"],
                token_secret=_SECRET,
            )
            with TestClient(app):
                self.assertIsNotNone(app.state.scheduler._task)
            self.assertIsNone(app.state.scheduler._task)


class TestOpsRoutesEndToEnd(unittest.TestCase):
    def test_diagnostics_worm_audit_and_prometheus_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fx = _build_fixture(Path(tmp))
            app = create_ops_app(
                config=fx["cfg"],
                authenticator=fx["auth"],
                transports=fx["transports"],
                token_secret=_SECRET,
            )
            with TestClient(app) as client:
                # 401 without auth
                self.assertEqual(client.get("/api/me").status_code, 401)
                # 403 wrong role
                self.assertEqual(
                    client.get("/api/me", headers=_headers("u1", "other")).status_code, 403
                )
                rh = _headers("reader@example.com", _READ)
                ph = _headers("priv@example.com", _READ, _PRIV)

                me = client.get("/api/me", headers=rh)
                self.assertEqual(me.status_code, 200)
                self.assertTrue(me.json()["dual_approval_required"])
                self.assertEqual(me.json()["apps"][0]["app_id"], "app-a")

                ov = client.get("/api/overview", headers=rh)
                self.assertEqual(ov.status_code, 200)
                self.assertEqual(ov.json()["healthy_apps"], 1)

                streams = client.get("/api/apps/app-a/ledgers/orders/streams", headers=rh)
                self.assertEqual(streams.status_code, 200)
                self.assertEqual(streams.json()["total"], 1)

                insp = client.get(
                    f"/api/apps/app-a/ledgers/orders/streams/{fx['stream_key']}/inspect",
                    headers=rh,
                )
                self.assertEqual(insp.status_code, 200)

                browse = client.get("/api/apps/app-a/worm/browse", headers=rh)
                self.assertEqual(browse.status_code, 200)
                self.assertEqual(browse.json()["folders"], ["orders/"])

                blob = client.get(
                    "/api/apps/app-a/worm/blob",
                    params={"path": fx["blob_rel"]},
                    headers=rh,
                )
                self.assertEqual(blob.status_code, 200)
                self.assertIsNone(blob.json()["decrypted_entry"])

                # decrypt requires privacy_role
                dec_forbidden = client.get(
                    "/api/apps/app-a/worm/blob",
                    params={"path": fx["blob_rel"], "decrypt": "true"},
                    headers=rh,
                )
                self.assertEqual(dec_forbidden.status_code, 403)

                dec_ok = client.get(
                    "/api/apps/app-a/worm/blob",
                    params={"path": fx["blob_rel"], "decrypt": "true"},
                    headers=ph,
                )
                self.assertEqual(dec_ok.status_code, 200)
                self.assertEqual(dec_ok.json()["decrypted_entry"]["notes"], "private note")

                # chain-reset & snapshots
                cr = client.get("/api/apps/app-a/ledgers/orders/chain-reset", headers=rh)
                self.assertEqual(cr.status_code, 200)
                snaps = client.get("/api/apps/app-a/ledgers/orders/snapshots", headers=rh)
                self.assertEqual(snaps.status_code, 200)

                # runs & missing run 404
                runs = client.get("/api/apps/app-a/runs", headers=rh)
                self.assertEqual(runs.status_code, 200)
                self.assertTrue(runs.json()["enabled"])
                self.assertEqual(
                    client.get("/api/apps/app-a/runs/missing-run", headers=rh).status_code, 404
                )

                # audit list + verify
                audit = client.get("/api/audit", headers=rh)
                self.assertEqual(audit.status_code, 200)
                self.assertTrue(audit.json()["enabled"])
                self.assertEqual(audit.json()["total"], 1)
                aver = client.post("/api/audit/verify", headers=rh)
                self.assertEqual(aver.status_code, 200)
                self.assertTrue(aver.json()["ok"])

                # prometheus metrics
                prom = client.get("/metrics/prometheus", headers=rh)
                self.assertEqual(prom.status_code, 200)
                self.assertIn("dapr_ledger_ops_apps_total 1", prom.text)

    def test_optional_stores_disabled_and_decrypt_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fx = _build_fixture(
                Path(tmp),
                caps=CapabilityConfig(
                    enable_decrypt_view=False,
                    enable_privacy_write=False,
                    enable_recovery_write=False,
                    enable_on_demand_verify=False,
                ),
                with_audit=False,
                with_reports=False,
                with_cr=False,
            )
            app = create_ops_app(
                config=fx["cfg"],
                authenticator=fx["auth"],
                transports=fx["transports"],
                token_secret=_SECRET,
            )
            with TestClient(app) as client:
                rh = _headers("r", _READ)
                ph = _headers("p", _READ, _PRIV)
                ah = _headers("a", _ADMIN)

                self.assertEqual(
                    client.get(
                        "/api/apps/app-a/worm/blob",
                        params={"path": fx["blob_rel"], "decrypt": "true"},
                        headers=ph,
                    ).status_code,
                    403,
                )
                self.assertFalse(client.get("/api/apps/app-a/runs", headers=rh).json()["enabled"])
                self.assertEqual(client.get("/api/apps/app-a/runs/r1", headers=rh).status_code, 404)
                self.assertFalse(client.get("/api/audit", headers=rh).json()["enabled"])
                self.assertFalse(client.post("/api/audit/verify", headers=rh).json()["enabled"])
                self.assertEqual(
                    client.get("/api/apps/app-a/subject-requests", headers=rh).status_code, 503
                )
                self.assertEqual(
                    client.post("/api/apps/app-a/verify", json={}, headers=rh).status_code, 403
                )
                self.assertEqual(
                    client.post("/api/apps/app-a/verify", json={}, headers=ah).status_code, 403
                )
                self.assertEqual(
                    client.post(
                        "/api/apps/app-a/subjects/erase/plan",
                        json={"subject_id": fx["subject_id"]},
                        headers=ph,
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.post(
                        "/api/apps/app-a/restore/plan",
                        json={},
                        headers=ah,
                    ).status_code,
                    403,
                )

    def test_privacy_dual_approval_and_inline_flows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fx = _build_fixture(Path(tmp))
            app = create_ops_app(
                config=fx["cfg"],
                authenticator=fx["auth"],
                transports=fx["transports"],
                token_secret=_SECRET,
            )
            rh = _headers("reader", _READ)
            p1 = _headers("admin1", _PRIV)
            p2 = _headers("admin2", _APPR)
            with TestClient(app) as client:
                subs = client.get("/api/apps/app-a/subjects", headers=rh)
                self.assertEqual(subs.status_code, 200)
                self.assertEqual(subs.json()["total"], 2)

                det_sid = client.get(f"/api/apps/app-a/subjects/{fx['subject_id']}", headers=rh)
                self.assertEqual(det_sid.status_code, 200)
                det_ext = client.get(
                    "/api/apps/app-a/subjects/alice@example.com",
                    params={"by": "external_id"},
                    headers=rh,
                )
                self.assertEqual(det_ext.status_code, 200)
                self.assertEqual(
                    client.get("/api/apps/app-a/subjects/nope", headers=rh).status_code, 404
                )
                inv = client.get("/api/apps/app-a/kek-inventory", headers=rh)
                self.assertEqual(inv.status_code, 200)

                # Inline execute blocked while require_dual_approval=True
                plan_r = client.post(
                    "/api/apps/app-a/subjects/rename/plan",
                    json={
                        "old_external_id": "alice@example.com",
                        "new_external_id": "alice2@example.com",
                    },
                    headers=p1,
                )
                self.assertEqual(plan_r.status_code, 200)
                exec_blocked = client.post(
                    "/api/apps/app-a/subjects/rename/execute",
                    json={
                        "old_external_id": "alice@example.com",
                        "new_external_id": "alice2@example.com",
                        "confirm_token": plan_r.json()["confirm_token"],
                        "reason": "TICKET-1",
                    },
                    headers=p1,
                )
                self.assertEqual(exec_blocked.status_code, 403)

                # Dual-approval rename (immediate on approve)
                cr_ren = client.post(
                    "/api/apps/app-a/subject-requests/rename",
                    json={
                        "old_external_id": "alice@example.com",
                        "new_external_id": "alice2@example.com",
                        "reason": "TICKET-2",
                    },
                    headers=p1,
                )
                self.assertEqual(cr_ren.status_code, 200)
                self.assertNotIn("encrypted_new_external_id", cr_ren.json())
                rid = cr_ren.json()["request_id"]
                self.assertEqual(
                    client.get(f"/api/apps/app-a/subject-requests/{rid}", headers=rh).status_code,
                    200,
                )
                self.assertEqual(
                    client.get("/api/apps/app-a/subject-requests", headers=rh).status_code, 200
                )
                # Self-approve forbidden
                self.assertEqual(
                    client.post(
                        f"/api/apps/app-a/subject-requests/{rid}/approve",
                        json={},
                        headers=_headers("admin1", _APPR),
                    ).status_code,
                    403,
                )
                # 2nd admin approves -> executes immediately
                app_ren = client.post(
                    f"/api/apps/app-a/subject-requests/{rid}/approve",
                    json={"comment": "ok"},
                    headers=p2,
                )
                self.assertEqual(app_ren.status_code, 200)
                self.assertEqual(app_ren.json()["status"], "executed")

                # Scheduled rewrap -> approve -> cancel
                future = (datetime.now(UTC) + timedelta(days=2)).isoformat()
                cr_rw = client.post(
                    "/api/apps/app-a/subject-requests/rewrap",
                    json={"batch_size": 10, "reason": "ROTATE-1", "scheduled_for": future},
                    headers=p1,
                )
                self.assertEqual(cr_rw.status_code, 200)
                rw_id = cr_rw.json()["request_id"]
                app_rw = client.post(
                    f"/api/apps/app-a/subject-requests/{rw_id}/approve", json={}, headers=p2
                )
                self.assertEqual(app_rw.status_code, 200)
                self.assertEqual(app_rw.json()["status"], "approved")
                # Executing early fails 422
                self.assertEqual(
                    client.post(
                        f"/api/apps/app-a/subject-requests/{rw_id}/execute", headers=p2
                    ).status_code,
                    422,
                )
                # Once due, approver can execute on demand (200)
                with patch.object(
                    app.state.change_requests,
                    "_now",
                    return_value=datetime.now(UTC) + timedelta(days=3),
                ):
                    exec_due = client.post(
                        f"/api/apps/app-a/subject-requests/{rw_id}/execute", headers=p2
                    )
                self.assertEqual(exec_due.status_code, 200)
                self.assertEqual(exec_due.json()["status"], "executed")

                # Second scheduled rewrap -> approve -> cancel
                cr_rw2 = client.post(
                    "/api/apps/app-a/subject-requests/rewrap",
                    json={"batch_size": 10, "reason": "ROTATE-2", "scheduled_for": future},
                    headers=p1,
                )
                rw2_id = cr_rw2.json()["request_id"]
                client.post(
                    f"/api/apps/app-a/subject-requests/{rw2_id}/approve", json={}, headers=p2
                )
                can_rw = client.post(
                    f"/api/apps/app-a/subject-requests/{rw2_id}/cancel",
                    json={"reason": "abort"},
                    headers=p1,
                )
                self.assertEqual(can_rw.status_code, 200)
                self.assertEqual(can_rw.json()["status"], "cancelled")

                # Erase request -> reject (self-reject 403, 2nd admin 200)
                cr_er = client.post(
                    "/api/apps/app-a/subject-requests/erase",
                    json={"subject_id": fx["subject_id"], "reason": "GDPR-1"},
                    headers=p1,
                )
                self.assertEqual(cr_er.status_code, 200)
                er_id = cr_er.json()["request_id"]
                self.assertEqual(
                    client.post(
                        f"/api/apps/app-a/subject-requests/{er_id}/reject",
                        json={"reason": "self"},
                        headers=_headers("admin1", _APPR),
                    ).status_code,
                    403,
                )
                rej_er = client.post(
                    f"/api/apps/app-a/subject-requests/{er_id}/reject",
                    json={"reason": "hold"},
                    headers=p2,
                )
                self.assertEqual(rej_er.status_code, 200)
                self.assertEqual(rej_er.json()["status"], "rejected")

                # Role fallback: approver_role=None falls back to privacy_role
                self.assertEqual(
                    client.get("/api/apps/app-a/subject-requests/missing", headers=rh).status_code,
                    404,
                )

        # Inline 2-step flows when require_dual_approval=False
        with tempfile.TemporaryDirectory() as tmp:
            fx = _build_fixture(
                Path(tmp),
                caps=CapabilityConfig(enable_privacy_write=True, require_dual_approval=False),
                roles=RoleConfig(read_role=_READ, privacy_role=_PRIV, admin_role=_ADMIN),
            )
            app = create_ops_app(
                config=fx["cfg"],
                authenticator=fx["auth"],
                transports=fx["transports"],
                token_secret=_SECRET,
            )
            ph = _headers("priv1", _PRIV)
            with TestClient(app) as client:
                pr = client.post(
                    "/api/apps/app-a/subjects/rename/plan",
                    json={
                        "old_external_id": "alice@example.com",
                        "new_external_id": "alice3@example.com",
                    },
                    headers=ph,
                )
                self.assertEqual(
                    client.post(
                        "/api/apps/app-a/subjects/rename/execute",
                        json={
                            "old_external_id": "alice@example.com",
                            "new_external_id": "alice3@example.com",
                            "confirm_token": pr.json()["confirm_token"],
                            "reason": "OK",
                        },
                        headers=ph,
                    ).status_code,
                    200,
                )
                pw = client.post("/api/apps/app-a/kek/rewrap/plan", json={}, headers=ph)
                self.assertEqual(
                    client.post(
                        "/api/apps/app-a/kek/rewrap/execute",
                        json={"confirm_token": pw.json()["confirm_token"], "reason": "OK"},
                        headers=ph,
                    ).status_code,
                    200,
                )
                pe = client.post(
                    "/api/apps/app-a/subjects/erase/plan",
                    json={"subject_id": fx["subject_id"]},
                    headers=ph,
                )
                self.assertEqual(
                    client.post(
                        "/api/apps/app-a/subjects/erase/execute",
                        json={
                            "subject_id": fx["subject_id"],
                            "confirm_token": pe.json()["confirm_token"],
                            "reason": "GDPR",
                        },
                        headers=ph,
                    ).status_code,
                    200,
                )

    def test_recovery_workflows_and_verify_rbac(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fx = _build_fixture(Path(tmp))
            app = create_ops_app(
                config=fx["cfg"],
                authenticator=fx["auth"],
                transports=fx["transports"],
                token_secret=_SECRET,
            )
            rh = _headers("reader", _READ)
            ah = _headers("admin", _ADMIN)
            with TestClient(app) as client:
                # Verify allowed for both read_role (enable_on_demand_verify) and admin_role
                vr = client.post("/api/apps/app-a/verify", json={}, headers=rh)
                self.assertEqual(vr.status_code, 200)
                run_id = vr.json()["run_id"]
                self.assertEqual(
                    client.get(f"/api/apps/app-a/runs/{run_id}", headers=rh).status_code, 200
                )
                va = client.post("/api/apps/app-a/verify", json={"full_verify": True}, headers=ah)
                self.assertEqual(va.status_code, 200)

                # Recovery endpoints forbid non-admin
                self.assertEqual(
                    client.post("/api/apps/app-a/restore/plan", json={}, headers=rh).status_code,
                    403,
                )

                # Restore plan & execute
                rp = client.post("/api/apps/app-a/restore/plan", json={}, headers=ah)
                self.assertEqual(rp.status_code, 200)
                re_res = client.post(
                    "/api/apps/app-a/restore/execute",
                    json={"confirm_token": rp.json()["confirm_token"], "reason": "CHECK"},
                    headers=ah,
                )
                self.assertEqual(re_res.status_code, 200)

                # Replay-ahead plan & execute
                ap = client.post("/api/apps/app-a/replay-ahead/plan", json={}, headers=ah)
                self.assertEqual(ap.status_code, 200)
                ae = client.post(
                    "/api/apps/app-a/replay-ahead/execute",
                    json={"confirm_token": ap.json()["confirm_token"], "reason": "REPLAY"},
                    headers=ah,
                )
                self.assertEqual(ae.status_code, 200)

                # Cutover plan & execute
                cp = client.post(
                    "/api/apps/app-a/cutover/plan",
                    json={"ledger_id": "orders", "stream_key": fx["stream_key"]},
                    headers=ah,
                )
                self.assertEqual(cp.status_code, 200)
                ce = client.post(
                    "/api/apps/app-a/cutover/execute",
                    json={
                        "ledger_id": "orders",
                        "stream_key": fx["stream_key"],
                        "confirm_token": cp.json()["confirm_token"],
                        "reason": "CUTOVER",
                    },
                    headers=ah,
                )
                self.assertEqual(ce.status_code, 200)

                # Watermark reset plan & execute
                wp = client.post(
                    "/api/apps/app-a/watermarks/reset/plan",
                    json={"ledger_id": "orders"},
                    headers=ah,
                )
                self.assertEqual(wp.status_code, 200)
                we = client.post(
                    "/api/apps/app-a/watermarks/reset/execute",
                    json={
                        "ledger_id": "orders",
                        "confirm_token": wp.json()["confirm_token"],
                        "reason": "RESET",
                    },
                    headers=ah,
                )
                self.assertEqual(we.status_code, 200)

                # Snapshots create
                sc = client.post(
                    "/api/apps/app-a/snapshots/create",
                    json={"ledger_id": "orders", "min_gap": 0},
                    headers=ah,
                )
                self.assertEqual(sc.status_code, 200)
                self.assertGreaterEqual(len(sc.json()["created"]), 1)

    def test_exception_handler_status_mappings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fx = _build_fixture(Path(tmp))
            app = create_ops_app(
                config=fx["cfg"],
                authenticator=fx["auth"],
                transports=fx["transports"],
                token_secret=_SECRET,
            )
            rh = _headers("reader", _READ)
            cases: list[tuple[Exception, int]] = [
                (PermissionError("nope"), 403),
                (FileNotFoundError("missing"), 404),
                (KeyError("missing-key"), 404),
                (PreconditionFailedError("etag"), 409),
                (LedgerTamperedError("sk-1", ["hash_mismatch"]), 409),
                (TokenError("bad token"), 400),
                (PrivacyError("privacy err"), 422),
                (ValueError("bad val"), 422),
                (StorageUnavailableError("down"), 503),
            ]
            with TestClient(app) as client:
                for exc, expected in cases:
                    with patch.object(app.state.diagnostics, "get_fleet_overview", side_effect=exc):
                        res = client.get("/api/overview", headers=rh)
                    self.assertEqual(res.status_code, expected, repr(exc))
                    if isinstance(exc, LedgerTamperedError):
                        self.assertEqual(res.json()["stream_key"], "sk-1")
                        self.assertEqual(res.json()["reasons"], ["hash_mismatch"])


if __name__ == "__main__":
    unittest.main()
