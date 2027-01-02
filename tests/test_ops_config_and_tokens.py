from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import httpx2

from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.azure_blob import AzureBlobClient
from dapr_ledger.dapr_state import DaprStateLedgerStorage
from dapr_ledger.errors import StorageUnavailableError
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.ops import (
    AppResources,
    AzureBlobChangeRequestStore,
    CapabilityConfig,
    ChangeRequestStoreConfig,
    CommandCenterConfig,
    ConfirmationTokenManager,
    FileChangeRequestStore,
    InMemoryChangeRequestStore,
    ManagedAppConfig,
    ManagedAppRegistry,
    ManagedLedgerConfig,
    OpsAuditConfig,
    OpsAuditPayload,
    OpsAuditTrail,
    OpsTransports,
    ReportStoreConfig,
    RoleConfig,
    TokenError,
    compute_plan_digest,
    insecure_ops_settings,
    resolve_kek_wrapper,
)
from dapr_ledger.postgres import PostgresLedgerStorage
from dapr_ledger.privacy import InMemorySubjectStore, LocalAesKeyWrapper, PrivacyManager
from dapr_ledger.privacy_stores import (
    DaprStateSubjectStore,
    MongoSubjectStore,
    PostgresSubjectStore,
)
from dapr_ledger.publisher import NullPublisher
from dapr_ledger.receiver_client import CheckpointReceiverClient
from dapr_ledger.reference.auth import AuthConfig
from dapr_ledger.signing import LocalPemKeyResolver, LocalSigner, NoopKeyResolver, NoopSigner
from dapr_ledger.testing import InMemoryLedgerStorage
from dapr_ledger.watermark import (
    AzureBlobWatermarkStore,
    DaprStateWatermarkStore,
    FileWatermarkStore,
)
from dapr_ledger.worm_publisher import (
    AzureBlobWormPublisher,
    DaprStateWormPublisher,
    FileWormPublisher,
    InMemoryWormPublisher,
)
from dapr_ledger.worm_readers import AzureBlobWormReader, DaprStateWormReader, FileWormReader
from tests._fake_azure import FakeBlobServiceClient
from tests._fake_dapr import FakeDaprSidecar
from tests._fake_mongo import FakeAsyncDatabase


def _b64_key(seed: int) -> str:
    return base64.b64encode(bytes([seed]) * 32).decode("ascii")


def _sample_ledger(ledger_id: str = "orders", **overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {"ledger_id": ledger_id}
    data.update(overrides)
    return data


def _sample_app(
    app_id: str = "app-one",
    storage_backend: str = "memory",
    **overrides: Any,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "app_id": app_id,
        "ledgers": [_sample_ledger()],
        "storage_backend": storage_backend,
        "worm_source": "jsonl",
        "watermark_backend": "none",
    }
    data.update(overrides)
    return data


class _FakePool:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        self.closed = False

    async def close(self) -> None:
        self.closed = True


class _FakeMongoClient:
    def __init__(self, uri: str, **kwargs: Any) -> None:
        self.uri = uri
        self.kwargs = kwargs
        self.dbs: dict[str, FakeAsyncDatabase] = {}
        self.closed = False

    def __getitem__(self, name: str) -> FakeAsyncDatabase:
        return self.dbs.setdefault(name, FakeAsyncDatabase())

    async def close(self) -> None:
        self.closed = True


class _FailingClose:
    def __init__(self, label: str, log: list[str], error: Exception | None = None) -> None:
        self._label = label
        self._log = log
        self._error = error

    async def close(self) -> None:
        self._log.append(self._label)
        if self._error is not None:
            raise self._error


class _FailingPublisher:
    async def publish(self, topic: str, event: Any) -> None:
        raise RuntimeError(f"worm down for {topic}")


class _FakeClock:
    def __init__(self, now: float = 1_700_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class _FakeCloseable:
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.args = args
        self.kwargs = kwargs
        self.concurrency = 16
        self.closed = False

    async def close(self) -> None:
        self.closed = True


class TestOpsConfig(unittest.TestCase):
    def test_managed_ledger_config_privacy_policies(self) -> None:
        none_cfg = ManagedLedgerConfig(ledger_id="cfg", stream_key_field=" event_id ")
        self.assertEqual(none_cfg.stream_key_field, "event_id")
        self.assertIsNone(none_cfg.build_privacy_policy())

        cfg_pol = ManagedLedgerConfig(
            ledger_id="cfg", privacy_policy="config_ledger", redacted_text="[HIDDEN]"
        ).build_privacy_policy()
        self.assertIsNotNone(cfg_pol)
        assert cfg_pol is not None
        self.assertFalse(cfg_pol.pseudonymize_stream_key)
        self.assertEqual(cfg_pol.redacted_text, "[HIDDEN]")

        usr_pol = ManagedLedgerConfig(
            ledger_id="usr",
            privacy_policy="user_ledger",
            encrypt_fields=("email",),
        ).build_privacy_policy()
        self.assertIsNotNone(usr_pol)
        assert usr_pol is not None
        self.assertTrue(usr_pol.pseudonymize_stream_key)
        self.assertEqual(usr_pol.encrypt_fields, ("email",))

        with self.assertRaisesRegex(ValueError, "stream_key_field"):
            ManagedLedgerConfig(ledger_id="cfg", stream_key_field="   ")
        with self.assertRaisesRegex(ValueError, "mutually exclusive"):
            ManagedLedgerConfig(
                ledger_id="usr",
                privacy_policy="user_ledger",
                encrypt_fields=("a",),
                encrypt_payload=True,
            )
        with self.assertRaisesRegex(ValueError, "require privacy_policy='user_ledger'"):
            ManagedLedgerConfig(ledger_id="cfg", privacy_policy="none", encrypt_payload=True)
        with self.assertRaisesRegex(ValueError, "require privacy_policy='user_ledger'"):
            ManagedLedgerConfig(
                ledger_id="cfg", privacy_policy="config_ledger", encrypt_fields=("a",)
            )
        with self.assertRaises(ValueError):
            ManagedLedgerConfig(ledger_id="system.bad")

    def test_managed_app_config_validations_and_secret_rejection(self) -> None:
        app = ManagedAppConfig.model_validate(
            _sample_app(
                azure_account_url="https://acct.blob.core.windows.net",
                azure_connection_string_env="AZ_CONN",
                kek_env_vars={"k1": "KEK_1"},
                active_kek_id="k1",
                verify_interval_seconds=60.0,
            )
        )
        self.assertEqual(app.effective_watermark_account_url, "https://acct.blob.core.windows.net")
        self.assertEqual(app.effective_watermark_connection_string_env, "AZ_CONN")

        override_app = ManagedAppConfig.model_validate(
            _sample_app(
                azure_account_url="https://worm.blob.core.windows.net",
                watermark_account_url="https://wm.blob.core.windows.net",
                azure_connection_string_env="WORM_CONN",
                watermark_connection_string_env="WM_CONN",
            )
        )
        self.assertEqual(
            override_app.effective_watermark_account_url, "https://wm.blob.core.windows.net"
        )
        self.assertEqual(override_app.effective_watermark_connection_string_env, "WM_CONN")

        for bad_env in ("mongodb://user:pass@host", "AccountKey=abc;Endpoint=x", "HAS SPACE", ""):
            with self.subTest(bad_env=bad_env):
                with self.assertRaisesRegex(ValueError, "environment variable name"):
                    ManagedAppConfig.model_validate(_sample_app(mongo_uri_env=bad_env))

        with self.assertRaisesRegex(ValueError, "kek_env_vars keys"):
            ManagedAppConfig.model_validate(_sample_app(kek_env_vars={"  ": "KEK_1"}))
        with self.assertRaisesRegex(ValueError, "environment variable name"):
            ManagedAppConfig.model_validate(_sample_app(kek_env_vars={"k1": "bad=secret"}))
        with self.assertRaisesRegex(ValueError, "finite and > 0"):
            ManagedAppConfig.model_validate(_sample_app(verify_interval_seconds=0))
        with self.assertRaisesRegex(ValueError, "finite and > 0"):
            ManagedAppConfig.model_validate(_sample_app(max_ahead_age_seconds=True))
        with self.assertRaisesRegex(ValueError, "at least one ledger"):
            ManagedAppConfig.model_validate(_sample_app(ledgers=[]))
        with self.assertRaisesRegex(ValueError, "Duplicate ledger_id"):
            ManagedAppConfig.model_validate(
                _sample_app(ledgers=[_sample_ledger("dup"), _sample_ledger("dup")])
            )
        with self.assertRaisesRegex(ValueError, "active_kek_id"):
            ManagedAppConfig.model_validate(
                _sample_app(kek_env_vars={"k1": "KEK_1"}, active_kek_id="missing")
            )
        with self.assertRaisesRegex(ValueError, "mongo_db is required"):
            ManagedAppConfig.model_validate(_sample_app(storage_backend="mongo", mongo_db="  "))
        with self.assertRaisesRegex(ValueError, "postgres_dsn_env is required"):
            ManagedAppConfig.model_validate(_sample_app(storage_backend="postgres"))
        with self.assertRaisesRegex(ValueError, "mongo_oidc_token_resource is required"):
            ManagedAppConfig.model_validate(
                _sample_app(
                    storage_backend="mongo",
                    mongo_db="ledger",
                    mongo_auth_mode="azure-oidc",
                    mongo_oidc_token_resource="  ",
                )
            )

    def test_audit_and_report_config_validations(self) -> None:
        with self.assertRaisesRegex(ValueError, "audit.mongo_db"):
            OpsAuditConfig(storage_backend="mongo")
        with self.assertRaisesRegex(ValueError, "audit.postgres_dsn_env"):
            OpsAuditConfig(storage_backend="postgres")
        with self.assertRaisesRegex(ValueError, "mongo_oidc_token_resource"):
            OpsAuditConfig(storage_backend="memory", mongo_auth_mode="azure-imds")
        with self.assertRaisesRegex(ValueError, "environment variable name"):
            ReportStoreConfig(azure_connection_string_env="AccountKey=secret;")
        with self.assertRaises(ValueError):
            OpsAuditConfig(ledger_id="system.audit")
        with self.assertRaises(ValueError):
            OpsAuditConfig(app_id="bad/id")
        self.assertEqual(ReportStoreConfig(backend="memory").max_runs_per_app, 200)
        with self.assertRaisesRegex(ValueError, "environment variable name"):
            ChangeRequestStoreConfig(azure_connection_string_env="AccountKey=secret;")
        with self.assertRaisesRegex(ValueError, "approval_ttl_seconds"):
            ChangeRequestStoreConfig(approval_ttl_seconds=0)
        with self.assertRaisesRegex(ValueError, "poll_interval_seconds"):
            ChangeRequestStoreConfig(poll_interval_seconds=True)
        cr_defaults = ChangeRequestStoreConfig()
        self.assertEqual(cr_defaults.backend, "none")
        self.assertEqual(cr_defaults.approval_ttl_seconds, 7 * 86400.0)
        self.assertEqual(cr_defaults.poll_interval_seconds, 30.0)

    def test_command_center_config_from_env_and_helpers(self) -> None:
        empty = CommandCenterConfig.from_env({})
        self.assertEqual(empty.apps, ())
        self.assertTrue(empty.capabilities.require_dual_approval)
        self.assertIsNone(empty.roles.effective_approver_role)
        with self.assertRaises(KeyError):
            empty.app_config("missing")

        payload = {"apps": [_sample_app("svc-a")]}
        env = {
            "OPS_CONFIG_JSON": json.dumps(payload),
            "AUTH_MODE": "oidc",
            "OIDC_JWKS_URL": "https://idp.example.com/jwks",
            "OIDC_ISSUER": "https://idp.example.com",
            "OIDC_AUDIENCE": "ops",
            "READ_ROLE": "ledger.read",
            "PRIVACY_ROLE": "ledger.privacy",
            "APPROVER_ROLE": "ledger.approver",
            "ADMIN_ROLE": "ledger.admin",
            "OPS_ENABLE_PRIVACY_WRITE": "true",
            "OPS_ENABLE_RECOVERY_WRITE": "yes",
            "OPS_ENABLE_DECRYPT_VIEW": "1",
            "OPS_ENABLE_ON_DEMAND_VERIFY": "true",
            "OPS_ENABLE_SCHEDULER": "false",
            "OPS_REQUIRE_DUAL_APPROVAL": "false",
            "OPS_CONFIRM_TOKEN_SECRET_ENV": "CONFIRM_SECRET",
            "HOST": "127.0.0.1",
            "PORT": "9090",
            "LOG_FORMAT": "json",
            "DAPR_LEDGER_INSECURE_DEV": "true",
        }
        cfg = CommandCenterConfig.from_env(env)
        self.assertEqual(cfg.app_config("svc-a").app_id, "svc-a")
        self.assertEqual(cfg.auth.mode, "oidc")
        self.assertEqual(cfg.roles.privacy_role, "ledger.privacy")
        self.assertEqual(cfg.roles.approver_role, "ledger.approver")
        self.assertEqual(cfg.roles.effective_approver_role, "ledger.approver")
        self.assertEqual(RoleConfig(privacy_role="priv").effective_approver_role, "priv")
        self.assertTrue(cfg.capabilities.enable_privacy_write)
        self.assertTrue(cfg.capabilities.enable_recovery_write)
        self.assertFalse(cfg.capabilities.enable_scheduler)
        self.assertFalse(cfg.capabilities.require_dual_approval)
        self.assertEqual(cfg.confirm_token_secret_env, "CONFIRM_SECRET")
        self.assertEqual((cfg.host, cfg.port, cfg.log_format), ("127.0.0.1", 9090, "json"))
        self.assertTrue(cfg.insecure_dev)

        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "ops.json"
            cfg_path.write_text(json.dumps(payload), encoding="utf-8")
            loaded = CommandCenterConfig.from_env({"OPS_CONFIG_PATH": str(cfg_path)})
            self.assertEqual(loaded.apps[0].app_id, "svc-a")

            with self.assertRaisesRegex(ValueError, "not both"):
                CommandCenterConfig.from_env(
                    {"OPS_CONFIG_JSON": "{}", "OPS_CONFIG_PATH": str(cfg_path)}
                )

        with self.assertRaisesRegex(ValueError, "JSON object"):
            CommandCenterConfig.from_env({"OPS_CONFIG_JSON": "[]"})
        with self.assertRaisesRegex(ValueError, "Duplicate app_id"):
            CommandCenterConfig(
                apps=(
                    ManagedAppConfig.model_validate(_sample_app("dup")),
                    ManagedAppConfig.model_validate(_sample_app("dup")),
                )
            )
        with self.assertRaisesRegex(ValueError, "confirm_token_ttl_seconds"):
            CommandCenterConfig(confirm_token_ttl_seconds=-1.0)
        with self.assertRaisesRegex(ValueError, "confirm_token_ttl_seconds"):
            CommandCenterConfig(confirm_token_ttl_seconds=None)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "environment variable name"):
            CommandCenterConfig(confirm_token_secret_env="bad secret")
        multi = CommandCenterConfig(
            confirm_token_ttl_seconds=120.0,
            apps=(
                ManagedAppConfig.model_validate(
                    _sample_app("svc-a", mongo_uri_env=None, verify_interval_seconds=None)
                ),
                ManagedAppConfig.model_validate(_sample_app("svc-b")),
            ),
        )
        self.assertEqual(multi.app_config("svc-b").app_id, "svc-b")

    def test_resolve_kek_wrapper(self) -> None:
        app_none = ManagedAppConfig.model_validate(_sample_app())
        self.assertIsNone(resolve_kek_wrapper(app_none, {}))

        app_kek = ManagedAppConfig.model_validate(
            _sample_app(kek_env_vars={"k1": "KEK_1", "k2": "KEK_2"}, active_kek_id="k2")
        )
        wrapper = resolve_kek_wrapper(app_kek, {"KEK_1": _b64_key(1), "KEK_2": _b64_key(2)})
        self.assertIsInstance(wrapper, LocalAesKeyWrapper)
        assert wrapper is not None
        self.assertEqual(wrapper.active_key_id, "k2")
        self.assertEqual(wrapper.key_ids, ("k1", "k2"))

        with self.assertRaisesRegex(ValueError, "Missing KEK env var"):
            resolve_kek_wrapper(app_kek, {"KEK_1": _b64_key(1)})
        with self.assertRaisesRegex(ValueError, "Invalid base64 KEK"):
            resolve_kek_wrapper(app_kek, {"KEK_1": "!!!not-b64!!!", "KEK_2": _b64_key(2)})
        with self.assertRaisesRegex(ValueError, "must decode to 32 bytes"):
            resolve_kek_wrapper(
                app_kek,
                {"KEK_1": base64.b64encode(b"short").decode("ascii"), "KEK_2": _b64_key(2)},
            )

    def test_insecure_ops_settings(self) -> None:
        unsafe = CommandCenterConfig(
            apps=(
                ManagedAppConfig.model_validate(
                    _sample_app("mem-app", storage_backend="memory", key_resolver_backend="azure")
                ),
            ),
            capabilities=CapabilityConfig(
                enable_privacy_write=True,
                enable_recovery_write=True,
                enable_decrypt_view=True,
            ),
            roles=RoleConfig(),
            audit=OpsAuditConfig(enabled=True, storage_backend="memory"),
            auth=AuthConfig(mode="local"),
        )
        problems = insecure_ops_settings(unsafe)
        self.assertEqual(len(problems), 7)
        joined = "\n".join(problems)
        self.assertIn("AUTH_MODE=local", joined)
        self.assertIn("privacy_role", joined)
        self.assertIn("admin_role", joined)
        self.assertIn("persistent ops audit trail", joined)
        self.assertIn("durable change_requests store", joined)
        self.assertIn("in-memory storage", joined)
        self.assertIn("key_vault_allowed_hosts", joined)

        safe = CommandCenterConfig(
            apps=(
                ManagedAppConfig.model_validate(
                    _sample_app(
                        "prod-app",
                        storage_backend="mongo",
                        mongo_db="ledger",
                        mongo_uri_env="MONGO_URI",
                        key_resolver_backend="azure",
                        key_vault_allowed_hosts=("myvault.vault.azure.net",),
                    )
                ),
            ),
            capabilities=CapabilityConfig(enable_privacy_write=True, enable_recovery_write=True),
            roles=RoleConfig(privacy_role="priv", admin_role="adm"),
            audit=OpsAuditConfig(
                enabled=True,
                storage_backend="mongo",
                mongo_db="ops",
                mongo_uri_env="OPS_MONGO_URI",
            ),
            change_requests=ChangeRequestStoreConfig(backend="azure"),
            auth=AuthConfig(mode="entra"),
        )
        self.assertEqual(insecure_ops_settings(safe), [])
        self.assertEqual(
            insecure_ops_settings(
                safe.model_copy(
                    update={
                        "capabilities": CapabilityConfig(
                            enable_privacy_write=True,
                            enable_recovery_write=True,
                            require_dual_approval=False,
                        ),
                        "change_requests": ChangeRequestStoreConfig(backend="none"),
                    }
                )
            ),
            [],
        )


class TestConfirmationTokens(unittest.TestCase):
    def test_digest_issue_consume_and_error_cases(self) -> None:
        d1 = compute_plan_digest({"b": 2, "a": 1})
        d2 = compute_plan_digest({"a": 1, "b": 2})
        self.assertEqual(d1, d2)

        with self.assertRaisesRegex(ValueError, "at least 32 bytes"):
            ConfirmationTokenManager(b"short")
        with self.assertRaisesRegex(ValueError, "ttl_seconds"):
            ConfirmationTokenManager(b"k" * 32, ttl_seconds=0)

        clock = _FakeClock()
        mgr = ConfirmationTokenManager(b"s" * 32, ttl_seconds=60.0, max_spent=2, clock=clock)
        issued = mgr.issue(
            actor="alice",
            action="subject_erase",
            app_id="app-1",
            target="subj-1",
            plan_digest=d1,
        )
        self.assertEqual(issued.plan_digest, d1)
        verified = mgr.consume(
            issued.token,
            actor="alice",
            action="subject_erase",
            app_id="app-1",
            target="subj-1",
        )
        self.assertEqual(verified.plan_digest, d1)

        with self.assertRaisesRegex(TokenError, "already been used"):
            mgr.consume(
                issued.token,
                actor="alice",
                action="subject_erase",
                app_id="app-1",
                target="subj-1",
            )

        # LRU eviction drops the oldest nonce when max_spent=2 is exceeded.
        t2 = mgr.issue(actor="a", action="x", app_id="p", target="t2", plan_digest=d1)
        t3 = mgr.issue(actor="a", action="x", app_id="p", target="t3", plan_digest=d1)
        mgr.consume(t2.token, actor="a", action="x", app_id="p", target="t2")
        mgr.consume(t3.token, actor="a", action="x", app_id="p", target="t3")
        re_consumed = mgr.consume(
            issued.token,
            actor="alice",
            action="subject_erase",
            app_id="app-1",
            target="subj-1",
        )
        self.assertEqual(re_consumed.nonce, verified.nonce)

        # Wrong secret and tampered tokens.
        other_mgr = ConfirmationTokenManager(b"z" * 32, clock=clock)
        with self.assertRaisesRegex(TokenError, "signature"):
            other_mgr.consume(t2.token, actor="a", action="x", app_id="p", target="t2")
        for bad_tok in ("no-dot", "a.b.c", ".sig", "body."):
            with self.assertRaisesRegex(TokenError, "format"):
                mgr.consume(bad_tok, actor="a", action="x", app_id="p", target="t")

        # Expired token.
        exp_tok = mgr.issue(actor="a", action="x", app_id="p", target="t", plan_digest=d1)
        clock.now += 61.0
        with self.assertRaisesRegex(TokenError, "expired"):
            mgr.consume(exp_tok.token, actor="a", action="x", app_id="p", target="t")

        # Binding mismatch.
        clock.now -= 61.0
        bind_tok = mgr.issue(actor="a", action="x", app_id="p", target="t", plan_digest=d1)
        with self.assertRaisesRegex(TokenError, "binding mismatch"):
            mgr.consume(bind_tok.token, actor="b", action="x", app_id="p", target="t")

        # Signed malformed payloads exercise _b64url_decode and _parse_token_payload branches.
        def _sign_body(raw_body: str) -> str:
            return f"{raw_body}.{mgr._sign(raw_body)}"

        with self.assertRaisesRegex(TokenError, "encoding"):
            mgr.consume(_sign_body("!!!"), actor="a", action="x", app_id="p", target="t")

        def _enc(obj: Any) -> str:
            return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode("ascii")

        not_json = base64.urlsafe_b64encode(b"not-json").rstrip(b"=").decode("ascii")
        with self.assertRaisesRegex(TokenError, "payload"):
            mgr.consume(_sign_body(not_json), actor="a", action="x", app_id="p", target="t")
        with self.assertRaisesRegex(TokenError, "JSON object"):
            mgr.consume(_sign_body(_enc([1, 2])), actor="a", action="x", app_id="p", target="t")
        with self.assertRaisesRegex(TokenError, "missing field"):
            mgr.consume(
                _sign_body(_enc({"actor": "a"})), actor="a", action="x", app_id="p", target="t"
            )

        base_obj = {
            "actor": "a",
            "action": "x",
            "app_id": "p",
            "target": "t",
            "plan_digest": d1,
            "nonce": "n1",
            "issued_at": clock.now,
            "expires_at": clock.now + 60,
        }
        with self.assertRaisesRegex(TokenError, "non-empty string"):
            mgr.consume(
                _sign_body(_enc({**base_obj, "target": ""})),
                actor="a",
                action="x",
                app_id="p",
                target="t",
            )
        with self.assertRaisesRegex(TokenError, "finite number"):
            mgr.consume(
                _sign_body(_enc({**base_obj, "expires_at": True})),
                actor="a",
                action="x",
                app_id="p",
                target="t",
            )


class TestOpsAuditTrail(unittest.IsolatedAsyncioTestCase):
    async def test_payload_gdpr_safety_and_audit_trail(self) -> None:
        with self.assertRaisesRegex(ValueError, "must not contain '@'"):
            OpsAuditPayload(
                action="subject_erase",
                operator_actor="op-1",
                target_app_id="app-1",
                target_ref="user@example.com",
                reason="erasure request",
                outcome="succeeded",
            )
        with self.assertRaisesRegex(ValueError, "Forbidden key 'EMAIL'"):
            OpsAuditPayload(
                action="subject_rename",
                operator_actor="op-1",
                target_app_id="app-1",
                target_ref="subj-123",
                reason="rename",
                outcome="succeeded",
                summary={"nested": [{"EMAIL": "x@y.com"}]},
            )
        with self.assertRaisesRegex(ValueError, "Forbidden key 'dek'"):
            OpsAuditPayload(
                action="kek_rewrap",
                operator_actor="op-1",
                target_app_id="app-1",
                target_ref="subj-123",
                reason="rotate",
                outcome="succeeded",
                summary={"dek": "raw"},
            )
        with self.assertRaises(ValueError):
            OpsAuditPayload(
                action="bad/action",
                operator_actor="op-1",
                target_app_id="app-1",
                target_ref="ref",
                reason="reason",
                outcome="succeeded",
            )

        storage = InMemoryLedgerStorage()
        worm = InMemoryWormPublisher()
        trail = OpsAuditTrail(storage=storage, publisher=worm)

        p1 = OpsAuditPayload(
            action="subject_erase",
            operator_actor="alice",
            operator_roles=("privacy",),
            target_app_id="app-1",
            target_ref="subj-abc",
            reason="GDPR Art 17",
            outcome="succeeded",
            summary={"epochs": 2, "tags": ["a", "b"]},
        )
        p2 = OpsAuditPayload(
            action="verify_run",
            operator_actor="bob",
            target_app_id="app-2",
            target_ref="email-allowed-for-non-privacy@example.com",
            reason="manual check",
            outcome="partial",
        )
        long_app = "a" * 80
        long_act = "b" * 55
        p3 = OpsAuditPayload(
            action=long_act,
            operator_actor="carol",
            target_app_id=long_app,
            target_ref="ref-3",
            reason="long key test",
            outcome="succeeded",
        )
        e1 = await trail.record(p1)
        await trail.record(p2)
        e3 = await trail.record(p3)
        self.assertEqual(e1.stream_key, "app-1__subject_erase")
        self.assertLessEqual(len(e3.stream_key), 128)
        self.assertEqual(len(worm.events), 3)

        page = await trail.list_entries(limit=2, offset=0)
        self.assertEqual(page["total"], 3)
        self.assertTrue(page["has_more"])
        self.assertEqual(len(page["items"]), 2)

        filtered = await trail.list_entries(app_id="app-1", action="subject_erase")
        self.assertEqual(filtered["total"], 1)
        self.assertFalse(filtered["has_more"])
        self.assertEqual(filtered["items"][0]["payload"]["target_ref"], "subj-abc")

        by_app = await trail.list_entries(app_id="app-2")
        self.assertEqual(by_app["total"], 1)
        by_action = await trail.list_entries(action=long_act)
        self.assertEqual(by_action["total"], 1)

        with self.assertRaisesRegex(ValueError, "offset"):
            await trail.list_entries(offset=-1)

        summaries = await trail.verify_all()
        self.assertEqual(len(summaries), 3)
        self.assertTrue(all(s["status"] == "valid" for s in summaries))

        failing = OpsAuditTrail(storage=InMemoryLedgerStorage(), publisher=_FailingPublisher())
        with self.assertRaisesRegex(StorageUnavailableError, "failed to flush"):
            await failing.record(p1)


class TestManagedAppRegistry(unittest.IsolatedAsyncioTestCase):
    async def test_shared_azure_blob_pooling_and_watermark_override(self) -> None:
        svc = FakeBlobServiceClient()
        shared_blob = AzureBlobClient(blob_service_client=svc)
        wm_svc = FakeBlobServiceClient()
        wm_blob = AzureBlobClient(blob_service_client=wm_svc)

        created_clients: list[_FakeCloseable] = []

        def _fake_blob_client(**kwargs: Any) -> Any:
            if kwargs.get("account_url") == "https://pooled.blob.core.windows.net":
                inst = _FakeCloseable(**kwargs)
                created_clients.append(inst)
                return inst
            raise AssertionError(f"unexpected kwargs: {kwargs}")

        cfg = CommandCenterConfig(
            apps=(
                ManagedAppConfig.model_validate(
                    _sample_app(
                        "app-a",
                        worm_source="azure",
                        watermark_backend="azure",
                        azure_account_url="https://pooled.blob.core.windows.net/",
                    )
                ),
                ManagedAppConfig.model_validate(
                    _sample_app(
                        "app-b",
                        worm_source="azure",
                        watermark_backend="azure",
                        azure_account_url="https://pooled.blob.core.windows.net",
                    )
                ),
                ManagedAppConfig.model_validate(
                    _sample_app(
                        "app-c",
                        worm_source="azure",
                        watermark_backend="azure",
                        azure_account_url="https://injected.blob.core.windows.net/",
                        watermark_account_url="https://override.blob.core.windows.net",
                    )
                ),
            ),
            audit=OpsAuditConfig(
                enabled=True,
                storage_backend="memory",
                worm_backend="azure",
                azure_account_url="https://pooled.blob.core.windows.net",
            ),
        )
        transports = OpsTransports(
            blob_clients_by_url={
                "https://injected.blob.core.windows.net": shared_blob,
                "https://override.blob.core.windows.net": wm_blob,
            }
        )
        with patch("dapr_ledger.ops.registry.AzureBlobClient", side_effect=_fake_blob_client):
            async with ManagedAppRegistry(cfg, transports=transports) as reg:
                self.assertEqual(reg.app_ids, ("app-a", "app-b", "app-c"))
                self.assertIs(await reg.open(), reg)
                self.assertEqual(len(reg.apps), 3)
                a = reg.app("app-a")
                b = reg.app("app-b")
                c = reg.app("app-c")
                self.assertIsInstance(a, AppResources)
                self.assertIs(a.worm_blobs, b.worm_blobs)
                self.assertIs(a.worm_blobs, a.watermark_blobs)
                self.assertIsInstance(a.worm_reader, AzureBlobWormReader)
                self.assertIsInstance(a.publisher, AzureBlobWormPublisher)
                self.assertIsInstance(a.watermark_store, AzureBlobWatermarkStore)
                self.assertIs(c.worm_blobs, shared_blob)
                self.assertIs(c.watermark_blobs, wm_blob)
                trail = reg.build_audit_trail()
                self.assertIsNotNone(trail)
                self.assertIs(reg.build_audit_trail(), trail)
                self.assertEqual(len(created_clients), 1)
                self.assertFalse(created_clients[0].closed)
        self.assertTrue(created_clients[0].closed)

    async def test_mongo_postgres_dapr_memory_and_privacy_backends(self) -> None:
        mongo_clients: list[_FakeMongoClient] = []

        def _mongo_factory(uri: str, **kwargs: Any) -> _FakeMongoClient:
            c = _FakeMongoClient(uri, **kwargs)
            mongo_clients.append(c)
            return c

        fake_cred = SimpleNamespace(get_token=lambda scope: SimpleNamespace(token="tok"))
        pg_pools: list[_FakePool] = []

        def _pg_factory(dsn: str) -> _FakePool:
            p = _FakePool(dsn)
            pg_pools.append(p)
            return p

        sidecar = FakeDaprSidecar()
        fake_oidc_mod = SimpleNamespace(
            OIDCCallback=type("OIDCCallback", (), {}),
            OIDCCallbackContext=object,
            OIDCCallbackResult=lambda access_token: SimpleNamespace(access_token=access_token),
        )
        with tempfile.TemporaryDirectory() as tmp:
            worm_file = Path(tmp) / "worm.jsonl"
            wm_file = Path(tmp) / "wm.json"
            priv_pem = Path(tmp) / "priv.pem"
            pub_pem = Path(tmp) / "pub.pem"
            LocalSigner(priv_pem, public_key_export_path=pub_pem)
            allow_json = json.dumps({"apps": {}})

            cfg = CommandCenterConfig(
                apps=(
                    ManagedAppConfig.model_validate(
                        _sample_app(
                            "mongo-app",
                            storage_backend="mongo",
                            mongo_uri_env="MONGO_URI",
                            mongo_db="ledger_db",
                            mongo_auth_mode="azure-oidc",
                            mongo_oidc_token_resource="https://ossrdbms-aad.database.windows.net",
                            worm_source="jsonl",
                            worm_jsonl=worm_file,
                            watermark_backend="file",
                            watermark_file=wm_file,
                            key_resolver_backend="local",
                            local_public_key_path=pub_pem,
                            signer_mode="local",
                            local_signing_key_path=priv_pem,
                            allowlist_json=allow_json,
                            privacy_enabled=True,
                            kek_env_vars={"k1": "KEK_1"},
                            active_kek_id="k1",
                        )
                    ),
                    ManagedAppConfig.model_validate(
                        _sample_app(
                            "pg-app",
                            storage_backend="postgres",
                            postgres_dsn_env="PG_DSN",
                            worm_source="receiver",
                            receiver_url="https://receiver.example.com",
                            receiver_bearer_token_env="RCV_TOKEN",
                            watermark_backend="dapr",
                            key_resolver_backend="local",
                            local_signing_key_path=priv_pem,
                            privacy_enabled=True,
                        )
                    ),
                    ManagedAppConfig.model_validate(
                        _sample_app(
                            "dapr-app",
                            storage_backend="dapr",
                            dapr_api_token_env="DAPR_TOK",
                            worm_source="dapr",
                            watermark_backend="dapr",
                            privacy_enabled=True,
                            kek_env_vars={"k1": "KEK_1"},
                            active_kek_id="k1",
                        )
                    ),
                    ManagedAppConfig.model_validate(
                        _sample_app(
                            "mem-app",
                            storage_backend="memory",
                            worm_source="receiver",
                            receiver_url="https://receiver.example.com",
                            watermark_backend="none",
                            privacy_enabled=True,
                        )
                    ),
                ),
                audit=OpsAuditConfig(enabled=False),
            )
            env = {
                "MONGO_URI": "mongodb+srv://cluster.example.com",
                "PG_DSN": "postgresql://user@host/db",
                "KEK_1": _b64_key(7),
                "RCV_TOKEN": "tok",
                "DAPR_TOK": "dapr-tok",
            }
            transports = OpsTransports(
                mongo_client_factory=_mongo_factory,
                postgres_pool_factory=_pg_factory,
                azure_credential=fake_cred,
                dapr_transport=sidecar.transport(),
                receiver_transport=httpx2.MockTransport(lambda req: httpx2.Response(200, json={})),
                key_wrappers_by_app={"mem-app": LocalAesKeyWrapper(key=bytes([9]) * 32)},
            )
            with patch.dict(sys.modules, {"pymongo.auth_oidc": fake_oidc_mod}):
                async with ManagedAppRegistry(cfg, transports=transports, environ=env) as reg:
                    self.assertIsNone(reg.build_audit_trail())

                    m = reg.app("mongo-app")
                    self.assertIsInstance(m.storage, MongoLedgerStorage)
                    self.assertIsInstance(m.subject_store, MongoSubjectStore)
                    self.assertIsInstance(m.privacy, PrivacyManager)
                    self.assertIsInstance(m.worm_reader, FileWormReader)
                    self.assertIsInstance(m.publisher, FileWormPublisher)
                    self.assertIsInstance(m.watermark_store, FileWatermarkStore)
                    self.assertIsInstance(m.key_resolver, LocalPemKeyResolver)
                    self.assertIsInstance(m.signer, LocalSigner)
                    self.assertIsInstance(m.allowlist, AllowlistPolicy)
                    self.assertEqual(mongo_clients[0].kwargs["authMechanism"], "MONGODB-OIDC")

                    p = reg.app("pg-app")
                    self.assertIsInstance(p.storage, PostgresLedgerStorage)
                    self.assertIsInstance(p.subject_store, PostgresSubjectStore)
                    self.assertIsNone(p.privacy)
                    self.assertIsInstance(p.worm_reader, CheckpointReceiverClient)
                    self.assertIsInstance(p.publisher, NullPublisher)
                    self.assertIsInstance(p.watermark_store, DaprStateWatermarkStore)
                    self.assertIsInstance(p.key_resolver, LocalPemKeyResolver)
                    self.assertIsInstance(p.signer, NoopSigner)

                    d = reg.app("dapr-app")
                    self.assertIsInstance(d.storage, DaprStateLedgerStorage)
                    self.assertIsInstance(d.subject_store, DaprStateSubjectStore)
                    self.assertIsInstance(d.worm_reader, DaprStateWormReader)
                    self.assertIsInstance(d.publisher, DaprStateWormPublisher)
                    self.assertIsInstance(d.watermark_store, DaprStateWatermarkStore)

                    mem = reg.app("mem-app")
                    self.assertIsInstance(mem.storage, InMemoryLedgerStorage)
                    self.assertIsInstance(mem.subject_store, InMemorySubjectStore)
                    self.assertIsInstance(mem.privacy, PrivacyManager)
                    self.assertIsInstance(mem.key_resolver, NoopKeyResolver)

            self.assertTrue(mongo_clients[0].closed)
            self.assertTrue(pg_pools[0].closed)

    async def test_audit_backends_and_injected_resources(self) -> None:
        mongo_clients: list[_FakeMongoClient] = []
        pg_pools: list[_FakePool] = []
        sidecar = FakeDaprSidecar()
        env = {"M_URI": "mongodb://localhost", "P_DSN": "postgresql://localhost/ops"}
        transports = OpsTransports(
            mongo_client_factory=lambda uri, **kw: (
                mongo_clients.append(_FakeMongoClient(uri, **kw)) or mongo_clients[-1]
            ),
            postgres_pool_factory=lambda dsn: pg_pools.append(_FakePool(dsn)) or pg_pools[-1],
            dapr_transport=sidecar.transport(),
        )
        with tempfile.TemporaryDirectory() as tmp:
            worm_file = Path(tmp) / "audit.jsonl"
            for audit_cfg, expected_store, expected_pub in (
                (
                    OpsAuditConfig(
                        storage_backend="mongo",
                        mongo_uri_env="M_URI",
                        mongo_db="ops",
                        worm_backend="memory",
                    ),
                    MongoLedgerStorage,
                    InMemoryWormPublisher,
                ),
                (
                    OpsAuditConfig(
                        storage_backend="postgres",
                        postgres_dsn_env="P_DSN",
                        worm_backend="file",
                        worm_jsonl=worm_file,
                    ),
                    PostgresLedgerStorage,
                    FileWormPublisher,
                ),
                (
                    OpsAuditConfig(storage_backend="dapr", worm_backend="dapr"),
                    DaprStateLedgerStorage,
                    DaprStateWormPublisher,
                ),
                (
                    OpsAuditConfig(storage_backend="memory", worm_backend="none"),
                    InMemoryLedgerStorage,
                    NullPublisher,
                ),
                (
                    OpsAuditConfig(storage_backend="memory", worm_backend="dapr"),
                    InMemoryLedgerStorage,
                    DaprStateWormPublisher,
                ),
            ):
                async with ManagedAppRegistry(
                    CommandCenterConfig(audit=audit_cfg), transports=transports, environ=env
                ) as reg:
                    trail = reg.build_audit_trail()
                    assert trail is not None
                    self.assertIsInstance(trail._ledger._storage, expected_store)
                    self.assertIsInstance(trail._ledger._publisher, expected_pub)

            # Injected audit storage & publisher, plus file worm_jsonl missing error.
            async with ManagedAppRegistry(
                CommandCenterConfig(
                    audit=OpsAuditConfig(storage_backend="memory", worm_backend="file")
                )
            ) as reg_missing:
                with self.assertRaisesRegex(ValueError, "audit.worm_jsonl"):
                    reg_missing.build_audit_trail()

            inj_store = InMemoryLedgerStorage()
            inj_pub = InMemoryWormPublisher()
            async with ManagedAppRegistry(
                CommandCenterConfig(audit=OpsAuditConfig(enabled=True)),
                transports=OpsTransports(audit_storage=inj_store, audit_publisher=inj_pub),
            ) as reg_inj:
                trail = reg_inj.build_audit_trail()
                assert trail is not None
                self.assertIs(trail._ledger._storage, inj_store)
                self.assertIs(trail._ledger._publisher, inj_pub)

    async def test_errors_lazy_azure_and_close_order(self) -> None:
        # Injected overrides bypass backend construction.
        injected_storage = InMemoryLedgerStorage()
        injected_reader = InMemoryWormPublisher()
        injected_pub = InMemoryWormPublisher()
        injected_kr = NoopKeyResolver()
        injected_signer = NoopSigner()
        cfg = CommandCenterConfig(
            apps=(ManagedAppConfig.model_validate(_sample_app("inj", worm_source="azure")),),
            audit=OpsAuditConfig(enabled=False),
        )
        t = OpsTransports(
            storages_by_app={"inj": injected_storage},
            worm_readers_by_app={"inj": injected_reader},
            publishers_by_app={"inj": injected_pub},
            watermarks_by_app={"inj": None},  # type: ignore[dict-item]
            key_resolvers_by_app={"inj": injected_kr},
            signers_by_app={"inj": injected_signer},
        )
        async with ManagedAppRegistry(cfg, transports=t) as reg:
            app = reg.app("inj")
            self.assertIs(app.storage, injected_storage)
            self.assertIs(app.worm_reader, injected_reader)
            self.assertIs(app.publisher, injected_pub)
            self.assertIsNone(app.worm_blobs)
            self.assertIsNone(app.watermark_store)

        # Missing required fields raise clear ValueErrors and roll back.
        with tempfile.TemporaryDirectory() as tmp:
            ok_worm = Path(tmp) / "w.jsonl"
            bad_cases = [
                _sample_app("b1", worm_source="azure"),
                _sample_app("b2", worm_source="jsonl", worm_jsonl=None),
                _sample_app("b3", worm_source="receiver", receiver_url=None),
                _sample_app(
                    "b4",
                    worm_source="jsonl",
                    worm_jsonl=ok_worm,
                    watermark_backend="file",
                    watermark_file=None,
                ),
                _sample_app(
                    "b5", worm_source="jsonl", worm_jsonl=ok_worm, key_resolver_backend="local"
                ),
                _sample_app(
                    "b6", worm_source="jsonl", worm_jsonl=ok_worm, key_resolver_backend="azure"
                ),
                _sample_app("b7", worm_source="jsonl", worm_jsonl=ok_worm, signer_mode="local"),
                _sample_app("b8", worm_source="jsonl", worm_jsonl=ok_worm, signer_mode="azure"),
                _sample_app("b9", storage_backend="mongo", mongo_db="d", mongo_uri_env="UNSET_M"),
                _sample_app("b10", storage_backend="mongo", mongo_db="d", mongo_uri_env=None),
            ]
            for app_dict in bad_cases:
                with self.subTest(app_id=app_dict["app_id"]):
                    reg = ManagedAppRegistry(
                        CommandCenterConfig(apps=(ManagedAppConfig.model_validate(app_dict),)),
                        environ={},
                    )
                    with self.assertRaises(ValueError):
                        await reg.open()

        # Injected subject store skips backend store creation.
        inj_subj = InMemorySubjectStore()
        async with ManagedAppRegistry(
            CommandCenterConfig(
                apps=(
                    ManagedAppConfig.model_validate(_sample_app("subj-inj", privacy_enabled=True)),
                ),
                audit=OpsAuditConfig(enabled=False),
            ),
            transports=OpsTransports(
                subject_stores_by_app={"subj-inj": inj_subj},
                worm_readers_by_app={"subj-inj": injected_reader},
                publishers_by_app={"subj-inj": injected_pub},
            ),
        ) as reg_subj:
            self.assertIs(reg_subj.app("subj-inj").subject_store, inj_subj)

        # Lazy Azure Key Vault resolver & signer + direct Postgres conninfo path.
        fake_azure_mod = SimpleNamespace(
            AzureKeyVaultKeyResolver=_FakeCloseable,
            AzureKeyVaultSigner=_FakeCloseable,
        )
        kv_cfg = CommandCenterConfig(
            apps=(
                ManagedAppConfig.model_validate(
                    _sample_app(
                        "kv",
                        storage_backend="postgres",
                        postgres_dsn_env="PG_DSN",
                        worm_source="dapr",
                        watermark_backend="none",
                        key_resolver_backend="azure",
                        key_vault_allowed_hosts=("kv.vault.azure.net",),
                        signer_mode="azure",
                        key_vault_url="https://kv.vault.azure.net",
                        key_vault_key_name="ledger-key",
                    )
                ),
            ),
            audit=OpsAuditConfig(enabled=False),
        )
        with patch.dict(sys.modules, {"dapr_ledger.azure": fake_azure_mod}):
            async with ManagedAppRegistry(
                kv_cfg,
                environ={"PG_DSN": "postgresql://localhost/db"},
                transports=OpsTransports(dapr_transport=FakeDaprSidecar().transport()),
            ) as reg:
                kv = reg.app("kv")
                self.assertIsInstance(kv.storage, PostgresLedgerStorage)
                self.assertIsInstance(kv.key_resolver, _FakeCloseable)
                self.assertIsInstance(kv.signer, _FakeCloseable)
            self.assertTrue(kv.key_resolver.closed)  # type: ignore[attr-defined]
            self.assertTrue(kv.signer.closed)  # type: ignore[attr-defined]

        # Close runs in reverse order and re-raises the first exception.
        log: list[str] = []
        reg = ManagedAppRegistry(CommandCenterConfig())
        reg._close_fns.extend(
            [
                _FailingClose("first", log, RuntimeError("second-boom")).close,
                _FailingClose("second", log, RuntimeError("boom")).close,
                _FailingClose("third", log).close,
            ]
        )
        with self.assertRaisesRegex(RuntimeError, "boom"):
            await reg.close()
        self.assertEqual(log, ["third", "second", "first"])

    def test_ops_imports_without_optional_extras(self) -> None:
        code = (
            "import sys, dapr_ledger.ops; "
            "bad = [m for m in sys.modules if m.split('.')[0] in ('pymongo', 'psycopg', 'azure')]; "
            "assert not bad, f'eagerly imported: {bad}'"
        )
        proc = subprocess.run(  # noqa: S603
            [sys.executable, "-c", code],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    async def test_build_change_request_store_backends(self) -> None:
        # none
        async with ManagedAppRegistry(CommandCenterConfig()) as reg_none:
            self.assertIsNone(reg_none.build_change_request_store())

        # injected
        inj = InMemoryChangeRequestStore()
        async with ManagedAppRegistry(
            CommandCenterConfig(change_requests=ChangeRequestStoreConfig(backend="memory")),
            transports=OpsTransports(change_request_store=inj),
        ) as reg_inj:
            self.assertIs(reg_inj.build_change_request_store(), inj)

        # memory (cached)
        async with ManagedAppRegistry(
            CommandCenterConfig(change_requests=ChangeRequestStoreConfig(backend="memory"))
        ) as reg_mem:
            s1 = reg_mem.build_change_request_store()
            self.assertIsInstance(s1, InMemoryChangeRequestStore)
            self.assertIs(reg_mem.build_change_request_store(), s1)

        # file (missing dir raises, valid dir works)
        async with ManagedAppRegistry(
            CommandCenterConfig(change_requests=ChangeRequestStoreConfig(backend="file"))
        ) as reg_file_err:
            with self.assertRaisesRegex(ValueError, "request_dir"):
                reg_file_err.build_change_request_store()

        with tempfile.TemporaryDirectory() as tmp:
            async with ManagedAppRegistry(
                CommandCenterConfig(
                    change_requests=ChangeRequestStoreConfig(
                        backend="file", request_dir=Path(tmp) / "reqs"
                    )
                )
            ) as reg_file:
                self.assertIsInstance(reg_file.build_change_request_store(), FileChangeRequestStore)

        # azure (reuses pooled blob client)
        az_client = AzureBlobClient(blob_service_client=FakeBlobServiceClient())
        async with ManagedAppRegistry(
            CommandCenterConfig(
                change_requests=ChangeRequestStoreConfig(
                    backend="azure",
                    azure_account_url="https://cr.blob.core.windows.net",
                    container="ops-state",
                )
            ),
            transports=OpsTransports(
                blob_clients_by_url={"https://cr.blob.core.windows.net": az_client}
            ),
        ) as reg_az:
            store = reg_az.build_change_request_store()
            self.assertIsInstance(store, AzureBlobChangeRequestStore)
            assert isinstance(store, AzureBlobChangeRequestStore)
            self.assertIs(store._blobs, az_client)


if __name__ == "__main__":
    unittest.main()
