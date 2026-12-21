from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger.config import (  # noqa: E402
    build_allowlist_policy,
    build_key_resolver,
    parse_env_bool,
    resolve_app_id,
    resolve_key_resolver_backend,
    split_env_csv,
)
from dapr_ledger.signing import LocalPemKeyResolver, LocalSigner  # noqa: E402


class TestConfigHelpers(unittest.TestCase):
    def test_parse_env_bool(self) -> None:
        self.assertFalse(parse_env_bool(None))
        self.assertTrue(parse_env_bool(None, default=True))
        self.assertTrue(parse_env_bool("  ", default=True))
        for truthy in ("1", "true", "TRUE", "yes", " on "):
            self.assertTrue(parse_env_bool(truthy))
        for falsy in ("0", "false", "no", "off", "nope"):
            self.assertFalse(parse_env_bool(falsy, default=True))

    def test_split_env_csv(self) -> None:
        self.assertEqual(split_env_csv(None), ())
        self.assertEqual(split_env_csv("  , , "), ())
        self.assertEqual(split_env_csv("a, b , ,c"), ("a", "b", "c"))

    def test_resolve_app_id(self) -> None:
        self.assertEqual(resolve_app_id(" explicit "), "explicit")
        self.assertEqual(resolve_app_id(environ={"DAPR_APP_ID": "from-dapr"}), "from-dapr")
        self.assertEqual(resolve_app_id(environ={"APP_ID": "from-app"}), "from-app")
        self.assertEqual(resolve_app_id(environ={}, default="fallback"), "fallback")
        with self.assertRaisesRegex(ValueError, "app_id is required"):
            resolve_app_id(environ={})
        with self.assertRaises(ValueError):
            resolve_app_id("bad/app", environ={})

    def test_resolve_key_resolver_backend(self) -> None:
        self.assertEqual(resolve_key_resolver_backend(environ={}), "local")
        self.assertEqual(
            resolve_key_resolver_backend(
                environ={}, allowed_vault_hosts=("v.vault.azure.net",), auto_detect_azure=True
            ),
            "azure",
        )
        self.assertEqual(
            resolve_key_resolver_backend(
                environ={}, allowed_vault_hosts=("v.vault.azure.net",), auto_detect_azure=False
            ),
            "local",
        )
        self.assertEqual(
            resolve_key_resolver_backend(environ={"KEY_RESOLVER_BACKEND": "azure"}), "azure"
        )
        self.assertEqual(resolve_key_resolver_backend("local", environ={}), "local")
        with self.assertRaisesRegex(ValueError, "Unsupported KEY_RESOLVER_BACKEND"):
            resolve_key_resolver_backend("kms", environ={})

    def test_build_key_resolver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            priv = Path(tmp) / "k.pem"
            pub = Path(tmp) / "k.pub.pem"
            LocalSigner(priv, public_key_export_path=pub)
            res_pub = build_key_resolver(backend="local", public_key_path=pub)
            self.assertIsInstance(res_pub, LocalPemKeyResolver)
            res_sig = build_key_resolver(backend="local", signing_key_path=priv)
            self.assertIsInstance(res_sig, LocalPemKeyResolver)

        with self.assertRaisesRegex(ValueError, "KeyResolver requires"):
            build_key_resolver(backend="local")

        with (
            patch("dapr_ledger.azure.AzureKeyVaultKeyResolver") as mock_kv,
        ):
            build_key_resolver(
                backend="azure",
                allowed_vault_hosts=("v.vault.azure.net",),
                allowed_key_names=("k1",),
            )
            mock_kv.assert_called_once_with(
                allowed_vault_hosts=("v.vault.azure.net",), allowed_key_names=("k1",)
            )
            build_key_resolver(backend="azure", allow_unsafe_azure=True)
            mock_kv.create_unsafe.assert_called_once_with(allowed_key_names=None)

    def test_build_allowlist_policy(self) -> None:
        self.assertIsNone(build_allowlist_policy({}, optional=True))
        with tempfile.TemporaryDirectory() as tmp:
            allow_path = Path(tmp) / "allow.json"
            allow_path.write_text(
                json.dumps({"apps": {"orders": {"ledgers": ["l1"], "key_ids": ["k1"]}}}),
                encoding="utf-8",
            )
            pol = build_allowlist_policy({}, allowlist_path=allow_path)
            self.assertIsNotNone(pol)
            assert pol is not None
            self.assertIn("orders", pol.config.apps)

        dev_pol = build_allowlist_policy({}, insecure_dev=True)
        self.assertIsNotNone(dev_pol)
        assert dev_pol is not None
        self.assertTrue(dev_pol.config.allow_all_local)

        with self.assertRaises(ValueError):
            build_allowlist_policy({})
