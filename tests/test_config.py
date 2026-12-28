from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dapr_ledger.config import (  # noqa: E402
    AllowlistSource,
    AzureKeyVaultResolverSpec,
    LocalKeyResolverSpec,
    NoopKeyResolverSpec,
    ReceiverClientConfig,
    parse_env_bool,
    resolve_app_id,
    resolve_key_resolver_backend,
    resolve_key_resolver_spec,
    split_env_csv,
)
from dapr_ledger.signing import LocalPemKeyResolver, LocalSigner  # noqa: E402


class TestConfigHelpers(unittest.IsolatedAsyncioTestCase):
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

    def test_receiver_client_config(self) -> None:
        default = ReceiverClientConfig.from_env({}, default_actor="ledger-cli")
        self.assertEqual(default.receiver_url, "http://localhost:8000")
        self.assertEqual(default.actor, "ledger-cli")
        self.assertIsNone(default.bearer_token)
        self.assertIsNone(default.entra_scope)
        self.assertIsNone(default.roles)
        self.assertEqual(default.timeout_seconds, 10.0)
        self.assertEqual(default.max_retries, 4)

        client = default.build()
        self.assertEqual(client.receiver_url, "http://localhost:8000")

        for bad_kwargs in (
            {"timeout_seconds": float("nan")},
            {"timeout_seconds": 0},
            {"timeout_seconds": True},
            {"max_retries": 0},
            {"max_retries": True},
        ):
            with self.assertRaises(ValueError):
                ReceiverClientConfig(receiver_url="http://localhost:8000", **bad_kwargs)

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

    async def test_key_resolver_specs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            priv = Path(tmp) / "k.pem"
            pub = Path(tmp) / "k.pub.pem"
            LocalSigner(priv, public_key_export_path=pub)
            spec_pub = resolve_key_resolver_spec(backend="local", public_key_path=pub)
            self.assertIsInstance(spec_pub, LocalKeyResolverSpec)
            async with spec_pub.open() as res_pub:
                self.assertIsInstance(res_pub, LocalPemKeyResolver)

            spec_sig = resolve_key_resolver_spec(backend="local", signing_key_path=priv)
            self.assertIsInstance(spec_sig.build(), LocalPemKeyResolver)

        with self.assertRaisesRegex(ValueError, "KeyResolver requires"):
            resolve_key_resolver_spec(backend="local")

        with self.assertRaisesRegex(ValueError, "KEY_VAULT_ALLOWED_HOSTS"):
            resolve_key_resolver_spec(backend="azure")

        self.assertIsInstance(resolve_key_resolver_spec(backend="none"), NoopKeyResolverSpec)
        async with NoopKeyResolverSpec().open() as noop_res:
            self.assertEqual(type(noop_res).__name__, "NoopKeyResolver")

        with patch("dapr_ledger.azure.AzureKeyVaultKeyResolver") as mock_kv:
            az_spec = resolve_key_resolver_spec(
                backend="azure",
                allowed_vault_hosts=("v.vault.azure.net",),
                allowed_key_names=("k1",),
            )
            self.assertIsInstance(az_spec, AzureKeyVaultResolverSpec)
            az_spec.build()
            mock_kv.assert_called_once_with(
                allowed_vault_hosts=("v.vault.azure.net",),
                allowed_key_names=("k1",),
                key_client_factory=None,
            )
            unsafe_spec = resolve_key_resolver_spec(backend="azure", allow_unsafe_azure=True)
            unsafe_spec.build()
            mock_kv.create_unsafe.assert_called_once_with(
                key_client_factory=None,
                allowed_key_names=None,
            )

    def test_allowlist_source(self) -> None:
        self.assertIsNone(AllowlistSource.from_env({}))
        with self.assertRaisesRegex(ValueError, "AllowlistSource requires"):
            AllowlistSource(allowlist_json="   ")

        inline = json.dumps({"apps": {"orders": {"ledgers": ["l1"], "key_ids": ["k1"]}}})
        src_json = AllowlistSource.from_env({"ALLOWLIST_JSON": inline})
        self.assertIsNotNone(src_json)
        assert src_json is not None
        self.assertIn("orders", src_json.load().config.apps)

        with tempfile.TemporaryDirectory() as tmp:
            allow_path = Path(tmp) / "allow.json"
            allow_path.write_text(inline, encoding="utf-8")
            src_explicit = AllowlistSource.from_env({}, allowlist_path=allow_path)
            assert src_explicit is not None
            self.assertIn("orders", src_explicit.load().config.apps)

            src_env = AllowlistSource.from_env(
                {"ALLOWLIST_PATH": str(allow_path), "ALLOWLIST_RELOAD_INTERVAL_SECONDS": "2.5"}
            )
            assert src_env is not None
            self.assertEqual(src_env.reload_interval_seconds, 2.5)
            self.assertIn("orders", src_env.load().config.apps)

            src_env_default = AllowlistSource.from_env({"ALLOWLIST_PATH": str(allow_path)})
            assert src_env_default is not None
            self.assertIsNone(src_env_default.reload_interval_seconds)
