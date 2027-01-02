from __future__ import annotations

import base64
import importlib.util
import json
import sys
import unittest
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]
CC_DIR = ROOT / "playground" / "command-center"
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from dapr_ledger.ops.config import (  # noqa: E402
    CommandCenterConfig,
    insecure_ops_settings,
    resolve_kek_wrapper,
)
from dapr_ledger.reference.auth import Authenticator  # noqa: E402

_KEK_V1 = base64.b64encode(b"local-dev-kek-alpha-v1-32-bytes!").decode("ascii")
_KEK_V2 = base64.b64encode(b"local-dev-kek-alpha-v2-32-bytes!").decode("ascii")
_BETA_V1 = base64.b64encode(b"local-dev-kek-beta--v1-32-bytes!").decode("ascii")
_BETA_V2 = base64.b64encode(b"local-dev-kek-beta--v2-32-bytes!").decode("ascii")


def _load_cc_module(module_name: str, filename: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(module_name, CC_DIR / filename)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


cc_demo = _load_cc_module("command_center_demo", "demo.py")
cc_producer = _load_cc_module("command_center_producer", "producer.py")


class TestPlaygroundCommandCenterLayoutAndConfig(unittest.TestCase):
    def test_files_compose_and_dockerfile_hardening(self) -> None:
        config_path = CC_DIR / "ops-config.json"
        compose_path = CC_DIR / "docker-compose.yml"
        dockerfile = CC_DIR / "Dockerfile"
        readme = CC_DIR / "README.md"

        self.assertTrue(config_path.is_file())
        self.assertTrue(compose_path.is_file())
        self.assertTrue(dockerfile.is_file())
        self.assertTrue(readme.is_file())

        compose_text = compose_path.read_text(encoding="utf-8")
        self.assertIn("name: dapr-ledger-command-center", compose_text)
        self.assertIn("mongo:8.0", compose_text)
        self.assertIn("8150}:8000", compose_text)
        self.assertIn("read_only: true", compose_text)
        self.assertIn("no-new-privileges:true", compose_text)
        self.assertIn("cap_drop:", compose_text)
        self.assertIn("ProxyHandler({})", compose_text)
        self.assertIn("AUTH_MODE: local", compose_text)
        self.assertIn("DAPR_LEDGER_INSECURE_DEV:", compose_text)
        self.assertIn("OPS_REQUIRE_DUAL_APPROVAL:", compose_text)
        for service in ("mongo:", "azurite:", "producer:", "ops:", "demo:"):
            self.assertIn(service, compose_text)
        for b64_kek in (_KEK_V1, _KEK_V2, _BETA_V1, _BETA_V2):
            self.assertIn(b64_kek, compose_text)
            self.assertEqual(len(base64.b64decode(b64_kek, validate=True)), 32)

        df_text = dockerfile.read_text(encoding="utf-8")
        self.assertIn("USER 65532:65532", df_text)
        self.assertIn("[azure,fastapi,mongo]", df_text)
        self.assertIn('CMD ["dapr-ledger-ops"]', df_text)

    def test_ops_config_parses_and_has_no_inline_secrets(self) -> None:
        config_path = CC_DIR / "ops-config.json"
        env = {
            "OPS_CONFIG_PATH": str(config_path),
            "AUTH_MODE": "entra",
            "ENTRA_TENANT_ID": "00000000-0000-0000-0000-000000000001",
            "ENTRA_CLIENT_ID": "00000000-0000-0000-0000-000000000002",
            "APP_ALPHA_KEK_V1": _KEK_V1,
            "APP_ALPHA_KEK_V2": _KEK_V2,
            "APP_BETA_KEK_V1": _BETA_V1,
            "APP_BETA_KEK_V2": _BETA_V2,
        }
        cfg = CommandCenterConfig.from_env(env)
        self.assertEqual([a.app_id for a in cfg.apps], ["app-alpha", "app-beta"])
        self.assertEqual(insecure_ops_settings(cfg), [])
        self.assertTrue(cfg.capabilities.require_dual_approval)
        self.assertEqual(cfg.audit.storage_backend, "mongo")
        self.assertEqual(cfg.audit.worm_backend, "azure")
        self.assertEqual(cfg.audit.worm_container, "ops-audit")
        self.assertEqual(cfg.reports.backend, "azure")
        self.assertEqual(cfg.reports.container, "reconcile-state")
        self.assertEqual(cfg.change_requests.backend, "azure")
        self.assertEqual(cfg.change_requests.container, "reconcile-state")

        alpha = cfg.app_config("app-alpha")
        beta = cfg.app_config("app-beta")
        self.assertEqual(alpha.checkpoints_container, "checkpoints-app-alpha")
        self.assertEqual(beta.checkpoints_container, "checkpoints-app-beta")
        self.assertEqual(alpha.watermark_container, "reconcile-state")
        self.assertEqual(beta.watermark_container, "reconcile-state")
        self.assertEqual(alpha.mongo_uri_env, "APP_ALPHA_MONGO_URI")
        self.assertEqual(beta.mongo_uri_env, "APP_BETA_MONGO_URI")
        self.assertEqual(alpha.azure_connection_string_env, "AZURE_STORAGE_CONNECTION_STRING")
        self.assertEqual(beta.azure_connection_string_env, "AZURE_STORAGE_CONNECTION_STRING")
        self.assertEqual(alpha.signer_mode, "none")
        self.assertEqual(alpha.key_resolver_backend, "none")
        self.assertTrue(alpha.privacy_enabled)
        self.assertTrue(beta.privacy_enabled)

        alpha_allow = json.loads(alpha.allowlist_json or "{}")
        self.assertTrue(alpha_allow["apps"]["app-alpha"]["allow_unsigned"])
        beta_allow = json.loads(beta.allowlist_json or "{}")
        self.assertTrue(beta_allow["apps"]["app-beta"]["allow_unsigned"])

        alpha_wrapper = resolve_kek_wrapper(alpha, env)
        beta_wrapper = resolve_kek_wrapper(beta, env)
        self.assertIsNotNone(alpha_wrapper)
        self.assertIsNotNone(beta_wrapper)
        assert alpha_wrapper is not None and beta_wrapper is not None
        self.assertEqual(alpha_wrapper.active_key_id, "v2")
        self.assertEqual(set(alpha_wrapper.key_ids), {"v1", "v2"})
        self.assertEqual(beta_wrapper.active_key_id, "v2")
        self.assertEqual(set(beta_wrapper.key_ids), {"v1", "v2"})


class TestPlaygroundCommandCenterHelpers(unittest.TestCase):
    def test_demo_jwt_minting_and_validation(self) -> None:
        secret = "local-dev-ops-jwt-secret-32bytes"
        aud = "dapr-ledger-ops-local"
        iss = "https://dev-local-issuer"
        token = cc_demo.mint_dev_jwt(
            actor="admin-1@example.com",
            roles=cc_demo.DEFAULT_ROLES,
            secret=secret,
            audience=aud,
            issuer=iss,
        )
        headers = cc_demo.build_auth_headers(token)
        auth = Authenticator(mode="local", dev_secret=secret, audience=aud, issuer=iss)
        actor = auth.authenticate_headers(headers)
        self.assertEqual(actor.actor, "admin-1@example.com")
        self.assertEqual(actor.roles, ("ops-read", "ops-privacy", "ops-admin"))

        with self.assertRaises(ValueError):
            cc_demo.mint_dev_jwt(
                actor="admin-1@example.com",
                secret="too-short",
                audience=aud,
                issuer=iss,
            )

    def test_demo_future_utc_iso_and_email_leak_check(self) -> None:
        base = datetime(2027, 1, 2, 12, 0, tzinfo=UTC)
        self.assertEqual(cc_demo.future_utc_iso(days=30, now=base), "2027-02-01T12:00:00Z")
        cc_demo.assert_no_subject_emails(
            [{"operator_actor": "admin-1@example.com", "target_ref": "sub-1234"}]
        )
        with self.assertRaises(AssertionError):
            cc_demo.assert_no_subject_emails(
                [{"target_ref": "sub-1234", "summary": {"note": "alice@example.com"}}]
            )

    def test_producer_seed_config_and_privacy_helpers(self) -> None:
        env = {
            "AZURE_STORAGE_CONNECTION_STRING": (
                "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;"
            ),
            "APP_ALPHA_KEK_V1": _KEK_V1,
            "APP_ALPHA_KEK_V2": _KEK_V2,
            "APP_BETA_KEK_V1": _BETA_V1,
            "APP_BETA_KEK_V2": _BETA_V2,
        }
        cfg = cc_producer.seed_config_from_env(env)
        self.assertEqual(cfg.cache_epoch_poll_seconds, 2.0)
        wrapper = cc_producer.build_kek_wrapper(cfg.alpha_keks, active_key_id="v1")
        self.assertEqual(wrapper.active_key_id, "v1")
        self.assertEqual(set(wrapper.key_ids), {"v1", "v2"})
        policy = cc_producer.build_user_privacy_policy()
        self.assertTrue(policy.pseudonymize_stream_key)
        self.assertEqual(policy.encrypt_fields, ("email", "full_name"))

        bad_env = dict(env)
        bad_env["APP_ALPHA_KEK_V1"] = base64.b64encode(b"short").decode("ascii")
        with self.assertRaises(ValueError):
            cc_producer.seed_config_from_env(bad_env)

        missing_conn = dict(env)
        missing_conn.pop("AZURE_STORAGE_CONNECTION_STRING")
        with self.assertRaises(ValueError):
            cc_producer.seed_config_from_env(missing_conn)


if __name__ == "__main__":
    unittest.main()
