from __future__ import annotations

import asyncio
import base64
import io
import json
import logging
import os
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    DaprStateCheckpointStorage,
    FileCheckpointStorage,
    LedgerRuntime,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry  # noqa: E402
from dapr_ledger.reference.app import (  # noqa: E402
    JsonLogFormatter,
    build_log_config,
    create_app,
)
from dapr_ledger.reference.app import main as app_main  # noqa: E402
from dapr_ledger.reference.auth import (  # noqa: E402
    AuthConfig,
    AuthenticationError,
    Authenticator,
    _CooldownJWKClient,
)
from dapr_ledger.reference.config import ReferenceConfig  # noqa: E402
from dapr_ledger.testing import (  # noqa: E402
    InMemoryCheckpointStorage,
    InMemoryEventPublisher,
    InMemoryLedgerStorage,
)


def _encode_principal(payload: dict[str, object]) -> str:
    raw = json.dumps(payload).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def _cloudevent(data: dict[str, object]) -> dict[str, object]:
    return {"specversion": "1.0", "source": "config-ledger", "data": data}


class TestReferenceFastApiApp(unittest.TestCase):
    def test_reference_server_routes_auth_and_storage_ownership(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "local.pub.pem"
            signer = LocalSigner(Path(tmp) / "local.pem", public_key_export_path=pub_path)
            pub = InMemoryEventPublisher()
            runtime = LedgerRuntime.create(
                app_id="config-ledger",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
                background_worker=False,
            )
            asyncio.run(
                runtime.get_ledger("app_config_ledger", stream_key="stream_key").append(
                    {"rps": 100}, actor="alice@example.com", notes="init", stream_key="rate-limits"
                )
            )
            asyncio.run(runtime.flush())
            ev1 = pub.events[0].model_dump(mode="json")

            class _TrackedCheckpointStorage(InMemoryCheckpointStorage):
                def __init__(self) -> None:
                    super().__init__()
                    self.closed = False

                async def close(self) -> None:
                    self.closed = True

            storage = _TrackedCheckpointStorage()
            secret = "test-secret-key-at-least-32-bytes!!"
            app = create_app(
                storage=storage,
                key_resolver=LocalPemKeyResolver(key_path=pub_path),
                policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
                authenticator=Authenticator(mode="local", dev_secret=secret),
                config=ReferenceConfig.from_env(
                    {"DAPR_LEDGER_INSECURE_DEV": "1", "APP_API_TOKEN": "dev-token"}
                ),
            )
            self.assertEqual(app.version, dapr_ledger.__version__)

            now = datetime.now(UTC)
            token = jwt.encode(
                {
                    "sub": "auditor@example.com",
                    "preferred_username": "auditor@example.com",
                    "aud": "dapr-ledger-checkpoint",
                    "iss": "https://dev-local-issuer",
                    "iat": int(now.timestamp()),
                    "exp": int((now + timedelta(minutes=5)).timestamp()),
                },
                secret,
                algorithm="HS256",
            )

            with TestClient(app) as client:
                self.assertEqual(client.get("/health").status_code, 200)
                self.assertEqual(client.get("/dapr/subscribe").status_code, 401)
                dapr_headers = {"dapr-api-token": "dev-token"}
                sub = client.get("/dapr/subscribe", headers=dapr_headers)
                self.assertEqual(sub.status_code, 200)
                self.assertEqual(sub.json()[0]["topic"], "ledger-entries")

                unauth = client.get("/metrics")
                self.assertEqual(unauth.status_code, 401)
                bad_bearer = client.get("/metrics", headers={"Authorization": "Bearer invalid"})
                self.assertEqual(bad_bearer.status_code, 401)
                self.assertEqual(bad_bearer.headers.get("www-authenticate"), "Bearer")

                r = client.post(
                    "/events/ledger-entries", json=_cloudevent(ev1), headers=dapr_headers
                )
                self.assertEqual(r.json(), {"status": "SUCCESS"})

                headers = {"Authorization": f"Bearer {token}"}
                cp = client.get(
                    "/checkpoints/config-ledger/app_config_ledger/rate-limits/1",
                    headers=headers,
                )
                self.assertEqual(cp.status_code, 200)
                self.assertEqual(cp.json()["entry"]["actor"], "alice@example.com")
                self.assertEqual(
                    client.get("/metrics", headers=headers).json()["checkpoints_written"], 1
                )

            # Caller-injected storage is NOT closed by lifespan shutdown
            self.assertFalse(storage.closed)

    def test_direct_config_requires_nonblank_app_api_token(self) -> None:
        with self.assertRaisesRegex(ValueError, "APP_API_TOKEN"):
            create_app(config=ReferenceConfig(app_api_token=" \t ", insecure_dev=True))

    def test_app_api_token_enforced_on_dapr_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "local.pub.pem"
            signer = LocalSigner(Path(tmp) / "local.pem", public_key_export_path=pub_path)
            pub = InMemoryEventPublisher()
            runtime = LedgerRuntime.create(
                app_id="config-ledger",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
                background_worker=False,
            )
            asyncio.run(
                runtime.get_ledger("app_config_ledger", stream_key="stream_key").append(
                    {"rps": 100}, actor="alice@example.com", notes="init", stream_key="rate-limits"
                )
            )
            asyncio.run(runtime.flush())
            ev1 = pub.events[0].model_dump(mode="json")

            for bad_dev_env in (
                {"DAPR_LEDGER_INSECURE_DEV": "1"},
                {"DAPR_LEDGER_INSECURE_DEV": "1", "APP_API_TOKEN": "   "},
            ):
                with self.assertRaisesRegex(ValueError, "APP_API_TOKEN"):
                    create_app(
                        storage=InMemoryCheckpointStorage(),
                        key_resolver=LocalPemKeyResolver(key_path=pub_path),
                        policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
                        authenticator=Authenticator(mode="local", dev_secret="x" * 32),
                        config=ReferenceConfig.from_env(bad_dev_env),
                    )

            dev_env = {"APP_API_TOKEN": "env-app-secret", "DAPR_LEDGER_INSECURE_DEV": "1"}
            with patch.dict(os.environ, dev_env):
                with self.assertRaisesRegex(ValueError, "APP_API_TOKEN"):
                    create_app(
                        storage=InMemoryCheckpointStorage(),
                        key_resolver=LocalPemKeyResolver(key_path=pub_path),
                        policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
                        authenticator=Authenticator(mode="local", dev_secret="x" * 32),
                        app_api_token="",
                    )
                app_env = create_app(
                    storage=InMemoryCheckpointStorage(),
                    key_resolver=LocalPemKeyResolver(key_path=pub_path),
                    policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
                    authenticator=Authenticator(mode="local", dev_secret="x" * 32),
                )

            with TestClient(app_env) as client:
                self.assertEqual(client.get("/health").status_code, 200)
                self.assertEqual(client.get("/dapr/subscribe").status_code, 401)
                self.assertEqual(
                    client.get("/dapr/subscribe", headers={"dapr-api-token": "wrong"}).status_code,
                    401,
                )
                self.assertEqual(
                    client.post("/events/ledger-entries", json=_cloudevent(ev1)).status_code,
                    401,
                )

                good = {"dapr-api-token": "env-app-secret"}
                self.assertEqual(client.get("/dapr/subscribe", headers=good).status_code, 200)
                res = client.post("/events/ledger-entries", json=_cloudevent(ev1), headers=good)
                self.assertEqual(res.status_code, 200)
                self.assertEqual(res.json(), {"status": "SUCCESS"})

                # Clearing app_api_token at runtime fails closed with 401
                app_env.state.app_api_token = None
                self.assertEqual(client.get("/dapr/subscribe", headers=good).status_code, 401)
                self.assertEqual(
                    client.post(
                        "/events/ledger-entries", json=_cloudevent(ev1), headers=good
                    ).status_code,
                    401,
                )

            with patch.dict(os.environ, dev_env):
                app_arg = create_app(
                    storage=InMemoryCheckpointStorage(),
                    key_resolver=LocalPemKeyResolver(key_path=pub_path),
                    policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
                    authenticator=Authenticator(mode="local", dev_secret="x" * 32),
                    app_api_token="explicit-app-secret",
                )

            with TestClient(app_arg) as client:
                self.assertEqual(
                    client.get(
                        "/dapr/subscribe", headers={"dapr-api-token": "env-app-secret"}
                    ).status_code,
                    401,
                )
                self.assertEqual(
                    client.get(
                        "/dapr/subscribe", headers={"dapr-api-token": "explicit-app-secret"}
                    ).status_code,
                    200,
                )

    def test_pure_authenticator_local_easyauth_and_entra_modes(self) -> None:
        # Local mode needs an explicit, long DEV_JWT_SECRET and only accepts Bearer tokens
        with self.assertRaises(ValueError):
            Authenticator.from_env({})
        with self.assertRaises(ValueError):
            Authenticator.from_env({"DEV_JWT_SECRET": "short"})
        local_jwt = Authenticator.from_env({"DEV_JWT_SECRET": "y" * 32})
        with self.assertRaises(AuthenticationError):
            local_jwt.authenticate_headers({"X-Actor": "alice"})

        # insecure-headers mode: X-Actor / X-Roles (development only)
        local_auth = Authenticator.from_env({"AUTH_MODE": "insecure-headers"})
        actor = local_auth.authenticate_headers({"X-Actor": "alice", "X-Roles": "auditor, reader"})
        self.assertEqual(actor.actor, "alice")
        self.assertEqual(actor.roles, ("auditor", "reader"))

        with self.assertRaises(AuthenticationError):
            local_auth.authenticate_headers({})

        # EasyAuth mode: X-MS-CLIENT-PRINCIPAL base64 claims
        easy_auth = Authenticator.from_env({"AUTH_MODE": "easyauth"})
        principal = _encode_principal(
            {
                "claims": [
                    {"typ": "preferred_username", "val": "bob@example.com"},
                    {"typ": "roles", "val": "Checkpoint.Reader"},
                ]
            }
        )
        easy_actor = easy_auth.authenticate_headers({"X-MS-CLIENT-PRINCIPAL": principal})
        self.assertEqual(easy_actor.actor, "bob@example.com")
        self.assertEqual(easy_actor.roles, ("Checkpoint.Reader",))

        with self.assertRaises(AuthenticationError):
            easy_auth.authenticate_headers({})
        with self.assertRaises(AuthenticationError):
            easy_auth.authenticate_headers({"X-MS-CLIENT-PRINCIPAL": "not-base64!"})

        # Entra mode: RS256 Bearer token with injected JWKS client + optional EasyAuth trust
        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        other_rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        # Default Entra Authenticator constructs PyJWKClient with bounded timeout
        entra_default = Authenticator(
            mode="entra", tenant_id="tenant-123", audience="api://checkpoint"
        )
        self.assertEqual(entra_default._jwks_client.timeout, 10)

        class _FakeJwksClient:
            def __init__(self, key: object) -> None:
                self._key = key
                self.max_concurrent = 0
                self._active = 0

            def get_signing_key_from_jwt(self, _token: str) -> SimpleNamespace:
                import time

                self._active += 1
                self.max_concurrent = max(self.max_concurrent, self._active)
                time.sleep(0.01)
                self._active -= 1
                return SimpleNamespace(key=self._key)

        entra_auth = Authenticator(
            mode="entra",
            tenant_id="tenant-123",
            audience="api://checkpoint",
            jwks_client=_FakeJwksClient(rsa_priv.public_key()),
            trust_easy_auth=False,
        )
        now = datetime.now(UTC)
        rs_token = jwt.encode(
            {
                "upn": "carol@contoso.com",
                "roles": ["Auditor"],
                "aud": "api://checkpoint",
                "iss": "https://login.microsoftonline.com/tenant-123/v2.0",
                "iat": int(now.timestamp()),
                "exp": int((now + timedelta(minutes=5)).timestamp()),
            },
            rsa_priv,
            algorithm="RS256",
        )
        entra_actor = entra_auth.authenticate_headers({"Authorization": f"Bearer {rs_token}"})
        self.assertEqual(entra_actor.actor, "carol@contoso.com")
        self.assertEqual(entra_actor.roles, ("Auditor",))

        # Concurrent authenticate() calls serialize through _jwks_lock
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(
                pool.map(
                    lambda _: entra_auth.authenticate(rs_token).actor,
                    range(4),
                )
            )
        self.assertEqual(results, ["carol@contoso.com"] * 4)
        self.assertEqual(entra_auth._jwks_client.max_concurrent, 1)

        # Wrong signing key -> AuthenticationError with Bearer challenge
        bad_rs_token = jwt.encode(
            {
                "upn": "carol@contoso.com",
                "aud": "api://checkpoint",
                "iss": "https://login.microsoftonline.com/tenant-123/v2.0",
                "iat": int(now.timestamp()),
                "exp": int((now + timedelta(minutes=5)).timestamp()),
            },
            other_rsa_priv,
            algorithm="RS256",
        )
        with self.assertRaises(AuthenticationError) as exc_ctx:
            entra_auth.authenticate_headers({"Authorization": f"Bearer {bad_rs_token}"})
        self.assertEqual(exc_ctx.exception.www_authenticate, "Bearer")

        # Principal header ignored unless trust_easy_auth=True
        with self.assertRaises(AuthenticationError):
            entra_auth.authenticate_headers({"X-MS-CLIENT-PRINCIPAL": principal})

        entra_trust = Authenticator(
            mode="entra",
            tenant_id="tenant-123",
            audience="api://checkpoint",
            jwks_client=_FakeJwksClient(rsa_priv.public_key()),
            trust_easy_auth=True,
        )
        self.assertEqual(
            entra_trust.authenticate_headers({"X-MS-CLIENT-PRINCIPAL": principal}).actor,
            "bob@example.com",
        )

        # Env validation errors
        with self.assertRaises(ValueError):
            Authenticator.from_env({"AUTH_MODE": "entra"})
        with self.assertRaises(ValueError):
            Authenticator.from_env({"AUTH_MODE": "bogus"})

    def test_insecure_settings_refused_and_production_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "local.pub.pem"
            signer = LocalSigner(Path(tmp) / "local.pem", public_key_export_path=pub_path)
            pub = InMemoryEventPublisher()
            runtime = LedgerRuntime.create(
                app_id="config-ledger",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
                background_worker=False,
            )
            asyncio.run(
                runtime.get_ledger("app_config_ledger", stream_key="stream_key").append(
                    {"rps": 100}, actor="alice@example.com", notes="init", stream_key="rate-limits"
                )
            )
            asyncio.run(runtime.flush())
            ev1 = pub.events[0].model_dump(mode="json")
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "config-ledger": AppAllowlistEntry(
                            ledgers=["app_config_ledger"], key_ids=[signer.key_id]
                        )
                    }
                )
            )
            resolver = LocalPemKeyResolver(key_path=pub_path)

            # APP_API_TOKEN is required even when DAPR_LEDGER_INSECURE_DEV=1
            for cfg_missing_tok in (
                ReferenceConfig.from_env({}),
                ReferenceConfig.from_env({"DAPR_LEDGER_INSECURE_DEV": "1"}),
            ):
                with self.assertRaises(ValueError) as ctx_tok:
                    create_app(config=cfg_missing_tok)
                self.assertIn("APP_API_TOKEN", str(ctx_tok.exception))

            # Other insecure defaults refuse to start and say why
            with self.assertRaises(ValueError) as ctx:
                create_app(config=ReferenceConfig.from_env({"APP_API_TOKEN": "app-secret"}))
            for needle in ("in-memory", "AUTH_MODE=local"):
                self.assertIn(needle, str(ctx.exception))

            class _DurableStorage:
                """Stands in for a durable backend (not an InMemoryCheckpointStorage)."""

                def __init__(self) -> None:
                    self._inner = InMemoryCheckpointStorage()

                def __getattr__(self, name: str) -> object:
                    return getattr(self._inner, name)

            app = create_app(
                storage=_DurableStorage(),
                key_resolver=resolver,
                policy=policy,
                authenticator=Authenticator(mode="easyauth", trust_easy_auth=True),
                app_api_token="app-secret",
                read_role="Checkpoint.Reader",
                config=ReferenceConfig.from_env({}),
            )
            token = {"dapr-api-token": "app-secret"}
            reader = _encode_principal(
                {
                    "claims": [
                        {"typ": "preferred_username", "val": "bob@example.com"},
                        {"typ": "roles", "val": "Checkpoint.Reader"},
                    ]
                }
            )
            no_role = _encode_principal({"claims": [{"typ": "name", "val": "eve"}]})

            with TestClient(app) as client:
                ok = client.post("/events/ledger-entries", json=_cloudevent(ev1), headers=token)
                self.assertEqual(ok.json(), {"status": "SUCCESS"})

                too_big = client.post(
                    "/events/ledger-entries",
                    content=b"{" + b" " * (1024 * 1024 + 1) + b"}",
                    headers={**token, "content-type": "application/json"},
                )
                self.assertEqual(too_big.status_code, 413)

                # READ_ROLE enforced on read API
                denied = client.get("/metrics", headers={"X-MS-CLIENT-PRINCIPAL": no_role})
                self.assertEqual(denied.status_code, 403)
                allowed = client.get("/metrics", headers={"X-MS-CLIENT-PRINCIPAL": reader})
                self.assertEqual(allowed.status_code, 200)
                self.assertEqual(
                    client.get(
                        "/incidents?limit=5000", headers={"X-MS-CLIENT-PRINCIPAL": reader}
                    ).status_code,
                    422,
                )

    def test_reference_config_and_allowlist_env_assembly(self) -> None:
        # Default empty env -> memory storage + local key resolver; policy fails closed
        cfg_default = ReferenceConfig.from_env({})
        self.assertEqual(cfg_default.storage_backend, "memory")
        self.assertFalse(cfg_default.insecure_dev)
        self.assertIsInstance(cfg_default.build_storage(), InMemoryCheckpointStorage)
        self.assertIsInstance(cfg_default.build_key_resolver(), LocalPemKeyResolver)
        with self.assertRaises(ValueError):
            cfg_default.build_policy()
        cfg_dev = ReferenceConfig.from_env({"DAPR_LEDGER_INSECURE_DEV": "1"})
        self.assertTrue(cfg_dev.build_policy().config.allow_all_local)

        # Dapr state auto-detection via DAPR_STATESTORE_NAME + DAPR_API_TOKEN + DAPR_HTTP_PORT
        with patch.dict(os.environ, {"DAPR_API_TOKEN": "process-leaked-token"}):
            cfg_dapr = ReferenceConfig.from_env(
                {
                    "DAPR_STATESTORE_NAME": "custom-store",
                    "DAPR_HTTP_PORT": "3599",
                    "DAPR_API_TOKEN": "cfg-token",
                }
            )
            self.assertEqual(cfg_dapr.storage_backend, "dapr")
            st = cfg_dapr.build_storage()
            self.assertIsInstance(st, DaprStateCheckpointStorage)
            self.assertEqual(st.store_name, "custom-store")
            self.assertEqual(st._http.dapr_http_url, "http://localhost:3599")
            self.assertEqual(st._http.api_token, "cfg-token")

            # Empty DAPR_API_TOKEN in custom environ does NOT leak os.environ
            st_no_token = ReferenceConfig.from_env(
                {"DAPR_STATESTORE_NAME": "custom-store"}
            ).build_storage()
            self.assertIsInstance(st_no_token, DaprStateCheckpointStorage)
            self.assertIsNone(st_no_token._http.api_token)

        # Shared ReceiverClientConfig covers defaults, env, and overrides
        from dapr_ledger.config import ReceiverClientConfig

        rx_default = ReceiverClientConfig.from_env({}, default_actor="ledger-cli")
        self.assertEqual(rx_default.receiver_url, "http://localhost:8000")
        self.assertEqual(rx_default.actor, "ledger-cli")
        self.assertIsNone(rx_default.bearer_token)
        self.assertIsNone(rx_default.entra_scope)
        self.assertIsNone(rx_default.roles)

        rx_env = ReceiverClientConfig.from_env(
            {
                "RECEIVER_URL": "https://rx.example.com/",
                "RECEIVER_BEARER_TOKEN": " tok ",
                "RECEIVER_ENTRA_SCOPE": " api://rx/.default ",
                "RECEIVER_ACTOR": " svc-actor ",
                "RECEIVER_ROLES": " Reader ",
            }
        )
        self.assertEqual(rx_env.receiver_url, "https://rx.example.com")
        self.assertEqual(rx_env.bearer_token, "tok")
        self.assertEqual(rx_env.entra_scope, "api://rx/.default")
        self.assertEqual(rx_env.actor, "svc-actor")
        self.assertEqual(rx_env.roles, "Reader")

        rx_ov = ReceiverClientConfig.from_env(
            {"RECEIVER_BEARER_TOKEN": "env-tok", "RECEIVER_ACTOR": "env-actor"},
            receiver_url="http://127.0.0.1:9000/",
            bearer_token="  ",
            entra_scope="scope-ov",
            actor="actor-ov",
            roles="role-ov",
        )
        self.assertEqual(rx_ov.receiver_url, "http://127.0.0.1:9000")
        self.assertIsNone(rx_ov.bearer_token)
        self.assertEqual(rx_ov.entra_scope, "scope-ov")
        self.assertEqual(rx_ov.actor, "actor-ov")
        self.assertEqual(rx_ov.roles, "role-ov")

        # File storage auto-detection via CHECKPOINT_DIR / CHECKPOINT_WORM_FILE and prod startup
        with tempfile.TemporaryDirectory() as tmp:
            cp_dir = Path(tmp) / "cp-state"
            worm_file = Path(tmp) / "checkpoints.jsonl"
            cfg_file = ReferenceConfig.from_env(
                {"CHECKPOINT_DIR": str(cp_dir), "CHECKPOINT_WORM_FILE": str(worm_file)}
            )
            self.assertEqual(cfg_file.storage_backend, "file")
            built_file = cfg_file.build_storage()
            self.assertIsInstance(built_file, FileCheckpointStorage)
            self.assertEqual(built_file.checkpoints_path, worm_file)

            file_prod_env = {
                "CHECKPOINT_STORAGE_BACKEND": "file",
                "CHECKPOINT_DIR": str(cp_dir),
                "AUTH_MODE": "easyauth",
                "APP_API_TOKEN": "prod-token",
                "ALLOWLIST_JSON": json.dumps(
                    {"apps": {"cfg": {"ledgers": ["l1"], "key_ids": ["k1"]}}}
                ),
            }
            file_app = create_app(
                key_resolver=LocalPemKeyResolver(inline_pems={}),
                config=ReferenceConfig.from_env(file_prod_env),
            )
            with TestClient(file_app) as client:
                self.assertEqual(client.get("/health").status_code, 200)

        # ATTESTATION_CLOCK_SKEW_SECONDS parsed, validated, and wired into CheckpointReceiver
        self.assertEqual(
            ReferenceConfig.from_env(
                {"ATTESTATION_CLOCK_SKEW_SECONDS": "12.5"}
            ).attestation_clock_skew_seconds,
            12.5,
        )
        for bad_skew in ("-1", "nan", "inf"):
            with self.assertRaises(ValueError):
                ReferenceConfig.from_env({"ATTESTATION_CLOCK_SKEW_SECONDS": bad_skew})

        skew_app = create_app(
            storage=InMemoryCheckpointStorage(),
            key_resolver=LocalPemKeyResolver(inline_pems={}),
            policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
            authenticator=Authenticator(mode="local", dev_secret="x" * 32),
            config=ReferenceConfig.from_env(
                {
                    "DAPR_LEDGER_INSECURE_DEV": "1",
                    "APP_API_TOKEN": "dev-tok",
                    "ATTESTATION_CLOCK_SKEW_SECONDS": "5",
                }
            ),
        )
        with TestClient(skew_app):
            self.assertEqual(skew_app.state.receiver._attestations.clock_skew, timedelta(seconds=5))

        # AllowlistPolicy.from_env is strict; permissive variant is explicit
        with self.assertRaises(ValueError):
            AllowlistPolicy.from_env({})
        with self.assertRaises(ValueError):
            AllowlistPolicy.from_env({"ALLOWLIST_JSON": '{"allow_all_local": true}'})
        self.assertTrue(AllowlistPolicy.from_env_insecure_dev({}).config.allow_all_local)

        with tempfile.TemporaryDirectory() as tmp:
            allow_path = Path(tmp) / "allowlist.json"
            allow_path.write_text(
                json.dumps({"apps": {"orders": {"ledgers": ["orders_ledger"], "key_ids": ["k1"]}}}),
                encoding="utf-8",
            )
            strict_policy = AllowlistPolicy.from_env({"ALLOWLIST_PATH": str(allow_path)})
            self.assertTrue(strict_policy.is_authorized("orders", "orders_ledger", "k1"))
            self.assertFalse(strict_policy.is_authorized("orders", "orders_ledger", "k2"))

        # KEY_RESOLVER_BACKEND=azure enforces strict allowlist via ReferenceConfig.build_policy()
        cfg_azure_no_allow = ReferenceConfig.from_env(
            {
                "KEY_RESOLVER_BACKEND": "azure",
                "AZURE_STORAGE_ACCOUNT_URL": "https://worm.blob.core.windows.net",
            }
        )
        self.assertEqual(cfg_azure_no_allow.storage_backend, "azure")
        with self.assertRaises(ValueError):
            cfg_azure_no_allow.build_policy()

        cfg_azure_with_allow = ReferenceConfig.from_env(
            {
                "KEY_RESOLVER_BACKEND": "azure",
                "ALLOWLIST_JSON": json.dumps(
                    {"apps": {"cfg": {"ledgers": ["l1"], "key_ids": ["kv-v1"]}}}
                ),
            }
        )
        self.assertTrue(cfg_azure_with_allow.build_policy().is_authorized("cfg", "l1", "kv-v1"))

        with self.assertRaises(ValueError):
            ReferenceConfig.from_env({"CHECKPOINT_STORAGE_BACKEND": "sqlite"})
        with self.assertRaises(ValueError):
            ReferenceConfig.from_env({"KEY_RESOLVER_BACKEND": "kms"})
        self.assertIsNone(
            ReferenceConfig.from_env({"GAP_TIMEOUT_SECONDS": "none"}).gap_timeout_seconds
        )
        self.assertEqual(
            ReferenceConfig.from_env({"GAP_TIMEOUT_SECONDS": "15.5"}).gap_timeout_seconds, 15.5
        )
        for bad_gap in ("0", "-5", "nan", "inf"):
            with self.assertRaises(ValueError):
                ReferenceConfig.from_env({"GAP_TIMEOUT_SECONDS": bad_gap})

        from dapr_ledger.incidents import DEFAULT_GAP_STATE_TTL_SECONDS, DEFAULT_MAX_GAP_STATES

        default_cfg = ReferenceConfig.from_env({})
        self.assertEqual(default_cfg.max_gap_states, DEFAULT_MAX_GAP_STATES)
        self.assertEqual(default_cfg.gap_state_ttl_seconds, DEFAULT_GAP_STATE_TTL_SECONDS)
        self.assertEqual(ReferenceConfig.from_env({"MAX_GAP_STATES": "42"}).max_gap_states, 42)
        for bad_max in ("0", "-1", "abc", "1.5"):
            with self.assertRaises(ValueError):
                ReferenceConfig.from_env({"MAX_GAP_STATES": bad_max})
        for disabled in ("none", "OFF", "disabled"):
            self.assertIsNone(
                ReferenceConfig.from_env({"GAP_STATE_TTL_SECONDS": disabled}).gap_state_ttl_seconds
            )
        self.assertEqual(
            ReferenceConfig.from_env({"GAP_STATE_TTL_SECONDS": "120.5"}).gap_state_ttl_seconds,
            120.5,
        )
        for bad_ttl in ("0", "-5", "nan", "inf"):
            with self.assertRaises(ValueError):
                ReferenceConfig.from_env({"GAP_STATE_TTL_SECONDS": bad_ttl})

        self.assertEqual(ReferenceConfig.from_env({}).log_format, "text")
        self.assertEqual(ReferenceConfig.from_env({"LOG_FORMAT": "JSON"}).log_format, "json")
        with self.assertRaises(ValueError):
            ReferenceConfig.from_env({"LOG_FORMAT": "xml"})

    def test_structured_json_incident_logging(self) -> None:
        self.assertIsNone(build_log_config("text"))
        with self.assertRaises(ValueError):
            build_log_config("xml")

        json_cfg = build_log_config("json")
        assert json_cfg is not None
        self.assertEqual(
            json_cfg["formatters"]["json"]["()"],
            "dapr_ledger.reference.app.JsonLogFormatter",
        )
        self.assertEqual(json_cfg["handlers"]["stderr"]["stream"], "ext://sys.stderr")
        self.assertEqual(json_cfg["loggers"]["dapr_ledger"]["handlers"], ["stderr"])

        async def _exercise() -> tuple[str, list[dict[str, object]]]:
            with tempfile.TemporaryDirectory() as tmp:
                signer = LocalSigner(Path(tmp) / "local.pem")
                resolver = LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
                policy = AllowlistPolicy(
                    AllowlistConfig(
                        apps={
                            "orders": AppAllowlistEntry(
                                ledgers=["orders_ledger"], key_ids=[signer.key_id]
                            )
                        }
                    )
                )
                receiver = CheckpointReceiver(
                    storage=InMemoryCheckpointStorage(),
                    key_resolver=resolver,
                    policy=policy,
                )

                buf = io.StringIO()
                handler = logging.StreamHandler(buf)
                handler.setFormatter(JsonLogFormatter())
                ckpt_logger = logging.getLogger("dapr_ledger.checkpoint")
                ckpt_logger.addHandler(handler)
                prev_level = ckpt_logger.level
                prev_propagate = ckpt_logger.propagate
                ckpt_logger.setLevel(logging.INFO)
                ckpt_logger.propagate = False
                try:
                    # 1) Non-halting incident (invalid schema)
                    bad_res = await receiver.handle_event({"bad": "payload"})
                    self.assertEqual(bad_res.action, "DROP")

                    # 2) Halting incident (validly signed fork at v1)
                    async def _build_v1(amount: int) -> dict[str, object]:
                        pub = InMemoryEventPublisher()
                        rt = LedgerRuntime.create(
                            app_id="orders",
                            storage=InMemoryLedgerStorage(),
                            signer=signer,
                            key_resolver=resolver,
                            publisher=pub,
                        )
                        try:
                            ledger = rt.get_ledger("orders_ledger", stream_key="stream_key")
                            await ledger.append(
                                {"amount": amount}, actor="alice", notes="init", stream_key="ord-1"
                            )
                            await ledger.flush()
                            return pub.events[0].model_dump(mode="json")
                        finally:
                            await rt.close()

                    ev1 = await _build_v1(10)
                    ev2 = await _build_v1(20)
                    self.assertEqual((await receiver.handle_event(ev1)).action, "SUCCESS")
                    self.assertEqual((await receiver.handle_event(ev2)).action, "DROP")
                finally:
                    ckpt_logger.removeHandler(handler)
                    ckpt_logger.setLevel(prev_level)
                    ckpt_logger.propagate = prev_propagate

                lines = [line for line in buf.getvalue().splitlines() if line.strip()]
                return signer.key_id, [json.loads(line) for line in lines]

        key_id, records = asyncio.run(_exercise())
        self.assertEqual(len(records), 2)

        non_halt, halt = records
        self.assertEqual(non_halt["level"], "ERROR")
        self.assertEqual(non_halt["logger"], "dapr_ledger.checkpoint")
        self.assertEqual(non_halt["event"], "security_incident")
        self.assertFalse(non_halt["halt_stream"])
        self.assertEqual(non_halt["severity"], "warning")
        self.assertTrue(str(non_halt["reason"]).startswith("invalid_event_schema:"))
        self.assertTrue(non_halt["incident_id"])
        self.assertTrue(non_halt["detected_at"])
        self.assertTrue(str(non_halt["timestamp"]).endswith("Z"))

        self.assertEqual(halt["level"], "ERROR")
        self.assertEqual(halt["event"], "security_incident")
        self.assertTrue(halt["halt_stream"])
        self.assertEqual(halt["severity"], "critical")
        self.assertEqual(halt["reason"], "fork_detected:v1")
        self.assertEqual(halt["app_id"], "orders")
        self.assertEqual(halt["ledger_id"], "orders_ledger")
        self.assertEqual(halt["stream_key"], "ord-1")
        self.assertEqual(halt["version"], 1)
        self.assertEqual(halt["key_id"], key_id)
        self.assertTrue(halt["event_id"])

    def test_security_review_2_http_and_auth_hardening(self) -> None:
        from dapr_ledger.errors import StorageUnavailableError
        from dapr_ledger.reference.app import MAX_EVENT_BYTES
        from dapr_ledger.reference.auth import _CooldownJWKClient

        # Finding 15: empty env vars fall back to defaults instead of ""
        entra_empty_iss = Authenticator.from_env(
            {
                "AUTH_MODE": "entra",
                "ENTRA_TENANT_ID": "t1",
                "ENTRA_CLIENT_ID": "aud1",
                "ENTRA_ISSUER": "",
            }
        )
        self.assertEqual(entra_empty_iss.issuer, "https://login.microsoftonline.com/t1/v2.0")
        local_empty = Authenticator.from_env(
            {"DEV_JWT_SECRET": "z" * 32, "DEV_JWT_AUDIENCE": "  ", "DEV_JWT_ISSUER": ""}
        )
        self.assertEqual(local_empty.audience, "dapr-ledger-checkpoint")
        self.assertEqual(local_empty.issuer, "https://dev-local-issuer")

        # Finding 15: JWT without exp claim rejected in both local and entra modes
        no_exp_local = jwt.encode(
            {"sub": "alice", "aud": "dapr-ledger-checkpoint", "iss": "https://dev-local-issuer"},
            "z" * 32,
            algorithm="HS256",
        )
        with self.assertRaises(AuthenticationError):
            local_empty.authenticate(no_exp_local)

        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        class _StaticJwks:
            def get_signing_key_from_jwt(self, _tok: str) -> SimpleNamespace:
                return SimpleNamespace(key=rsa_priv.public_key())

        entra_no_exp_auth = Authenticator(
            mode="entra",
            tenant_id="t1",
            audience="aud1",
            jwks_client=_StaticJwks(),
        )
        no_exp_rs = jwt.encode(
            {"upn": "alice", "aud": "aud1", "iss": "https://login.microsoftonline.com/t1/v2.0"},
            rsa_priv,
            algorithm="RS256",
        )
        with self.assertRaises(AuthenticationError):
            entra_no_exp_auth.authenticate(no_exp_rs)

        # Finding 9: _CooldownJWKClient rate-limits forced JWKS refreshes on unknown kid
        t = [100.0]
        fetches = [0]
        jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(rsa_priv.public_key()))
        jwk_dict["kid"] = "known-kid"
        jwk_dict["use"] = "sig"

        jwks_client = _CooldownJWKClient(
            "https://login.microsoftonline.com/t1/discovery/v2.0/keys",
            refresh_cooldown_seconds=60.0,
            clock=lambda: t[0],
            cache_jwk_set=True,
        )

        def _fake_fetch() -> dict[str, object]:
            fetches[0] += 1
            return {"keys": [jwk_dict]}

        jwks_client.fetch_data = _fake_fetch  # type: ignore[method-assign]
        entra_cd = Authenticator(
            mode="entra",
            tenant_id="t1",
            audience="aud1",
            jwks_client=jwks_client,
        )
        # Missing kid rejects without any JWKS fetch
        tok_no_kid = jwt.encode(
            {
                "upn": "a",
                "aud": "aud1",
                "iss": "https://login.microsoftonline.com/t1/v2.0",
                "exp": int((datetime.now(UTC) + timedelta(minutes=5)).timestamp()),
            },
            rsa_priv,
            algorithm="RS256",
        )
        with self.assertRaises(AuthenticationError):
            entra_cd.authenticate(tok_no_kid)
        self.assertEqual(fetches[0], 0)

        with patch("jwt.jwks_client.time.monotonic", side_effect=lambda: t[0]):
            # Flood of unknown kids triggers only 1 JWKS fetch within cooldown window
            for i in range(5):
                unk = jwt.encode(
                    {
                        "upn": "a",
                        "aud": "aud1",
                        "iss": "https://login.microsoftonline.com/t1/v2.0",
                        "exp": int((datetime.now(UTC) + timedelta(minutes=5)).timestamp()),
                    },
                    rsa_priv,
                    algorithm="RS256",
                    headers={"kid": f"unknown-{i}"},
                )
                with self.assertRaises(AuthenticationError):
                    entra_cd.authenticate(unk)
            self.assertEqual(fetches[0], 1)

            # After cooldown expires, one refresh is permitted
            t[0] += 61.0
            unk_after = jwt.encode(
                {
                    "upn": "a",
                    "aud": "aud1",
                    "iss": "https://login.microsoftonline.com/t1/v2.0",
                    "exp": int((datetime.now(UTC) + timedelta(minutes=5)).timestamp()),
                },
                rsa_priv,
                algorithm="RS256",
                headers={"kid": "unknown-after"},
            )
            with self.assertRaises(AuthenticationError):
                entra_cd.authenticate(unk_after)
        self.assertEqual(fetches[0], 2)

        # Finding 3 & 1: ReferenceConfig INCIDENTS_CONTAINER and Azure Key Vault host guard
        cfg_az = ReferenceConfig.from_env(
            {
                "CHECKPOINT_STORAGE_BACKEND": "azure",
                "AZURE_STORAGE_CONNECTION_STRING": "UseDevelopmentStorage=true",
                "INCIDENTS_CONTAINER": "worm-incidents",
                "KEY_RESOLVER_BACKEND": "azure",
                "APP_API_TOKEN": "az-tok",
            }
        )
        self.assertEqual(cfg_az.incidents_container, "worm-incidents")
        with self.assertRaises(ValueError):
            create_app(config=cfg_az)

        # Findings 9 & 15: chunked-body 413 abort, malformed JSON incident, version>=1, 503 mapping
        class _OutageStorage(InMemoryCheckpointStorage):
            def __init__(self) -> None:
                super().__init__()
                self.fail_reads = False

            async def list_cursors(self):
                if self.fail_reads:
                    raise StorageUnavailableError("blob timeout")
                return await super().list_cursors()

        st = _OutageStorage()
        app = create_app(
            storage=st,
            key_resolver=LocalPemKeyResolver(inline_pems={}),
            policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
            authenticator=Authenticator(mode="insecure-headers"),
            config=ReferenceConfig.from_env(
                {"DAPR_LEDGER_INSECURE_DEV": "1", "APP_API_TOKEN": "dev-tok"}
            ),
        )
        import httpx2

        async def _check_chunked_abort() -> tuple[int, int]:
            yielded = 0

            async def _agen():
                nonlocal yielded
                for _ in range(32):
                    yielded += 1
                    yield b"x" * 128 * 1024

            async with httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=app), base_url="http://testserver"
            ) as aclient:
                resp = await aclient.post(
                    "/events/ledger-entries",
                    content=_agen(),
                    headers={
                        "content-type": "application/json",
                        "dapr-api-token": "dev-tok",
                    },
                )
            return resp.status_code, yielded

        with TestClient(app) as client:
            # Chunked transfer without Content-Length aborts early at MAX_EVENT_BYTES
            status_code, chunks_yielded = asyncio.run(_check_chunked_abort())
            self.assertEqual(status_code, 413)
            self.assertLess(chunks_yielded * 128 * 1024, MAX_EVENT_BYTES + 256 * 1024)

            # Malformed JSON records an invalid_event_payload incident instead of silent drop
            r_bad_json = client.post(
                "/events/ledger-entries",
                content=b"{not-json",
                headers={
                    "content-type": "application/json",
                    "dapr-api-token": "dev-tok",
                },
            )
            self.assertEqual(r_bad_json.status_code, 200)
            self.assertEqual(r_bad_json.json(), {"status": "DROP"})
            incs = client.get("/incidents", headers={"X-Actor": "auditor"}).json()
            self.assertEqual(incs["total"], 1)
            self.assertEqual(len(incs["items"]), 1)
            self.assertFalse(incs["has_more"])
            self.assertEqual(incs["items"][0]["reason"], "invalid_event_payload")

            # Version path param enforces >= 1
            self.assertEqual(
                client.get(
                    "/checkpoints/app1/ldg1/s1/0", headers={"X-Actor": "auditor"}
                ).status_code,
                422,
            )

            # StorageUnavailableError maps to 503 on read endpoints
            st.fail_reads = True
            self.assertEqual(
                client.get("/metrics", headers={"X-Actor": "auditor"}).status_code, 503
            )

        # Security scan #3 (Finding 3): DAPR_HTTP_PORT, DAPR_HTTP_URL, Entra tenant/audience
        with self.assertRaises(ValueError):
            ReferenceConfig.from_env({"DAPR_HTTP_PORT": "80@attacker:8080#"})
        with self.assertRaises(ValueError):
            ReferenceConfig.from_env({"DAPR_HTTP_URL": "ftp://dapr:3500"})
        with self.assertRaises(ValueError):
            Authenticator(mode="entra", tenant_id="t1")
        for bad_tid in ("../other", "t1/sub", "t1?x=1", "t1#y", "."):
            with self.assertRaises(ValueError):
                Authenticator(mode="entra", tenant_id=bad_tid, audience="aud1")

        # Security scan #3 (Finding 4): injected guards, port/retry range, JWKS transient, EasyAuth
        from dapr_ledger.azure import AzureKeyVaultKeyResolver

        with tempfile.TemporaryDirectory() as tmp_cp:
            file_st = FileCheckpointStorage(tmp_cp)
            with self.assertRaises(ValueError):
                create_app(
                    storage=file_st,
                    key_resolver=LocalPemKeyResolver(inline_pems={}),
                    policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
                    authenticator=Authenticator(mode="easyauth", trust_easy_auth=True),
                    app_api_token="app-secret",
                    config=ReferenceConfig.from_env({}),
                )
            with self.assertRaises(ValueError):
                create_app(
                    storage=file_st,
                    key_resolver=AzureKeyVaultKeyResolver.create_unsafe(
                        key_client_factory=lambda _u: None
                    ),
                    policy=AllowlistPolicy(
                        AllowlistConfig(
                            apps={"cfg": AppAllowlistEntry(ledgers=["l1"], key_ids=["k1"])}
                        )
                    ),
                    authenticator=Authenticator(mode="easyauth", trust_easy_auth=True),
                    app_api_token="app-secret",
                    config=ReferenceConfig.from_env({}),
                )
        for bad_env in (
            {"STARTUP_RETRY_DELAY_SECONDS": "nan"},
            {"STARTUP_RETRY_DELAY_SECONDS": "-1"},
            {"PORT": "0"},
            {"PORT": "70000"},
        ):
            with self.assertRaises(ValueError):
                ReferenceConfig.from_env(bad_env)

        cfg_kn = ReferenceConfig.from_env(
            {
                "KEY_RESOLVER_BACKEND": "azure",
                "KEY_VAULT_ALLOWED_HOSTS": "vault.vault.azure.net",
                "KEY_VAULT_ALLOWED_KEY_NAMES": "k-prod, k-next",
            }
        )
        self.assertEqual(cfg_kn.allowed_key_names, ("k-prod", "k-next"))
        with patch(
            "dapr_ledger.azure._require_azure_keyvault",
            return_value=(object, object, object, object),
        ):
            self.assertEqual(
                cfg_kn.build_key_resolver()._allowed_key_names,  # type: ignore[attr-defined]
                frozenset({"k-prod", "k-next"}),
            )

        # Transient JWKS fetch failure must not engage cooldown blackout
        fail_once = [True]
        cd_err = _CooldownJWKClient(
            "https://login.microsoftonline.com/t1/discovery/v2.0/keys",
            refresh_cooldown_seconds=60.0,
            clock=lambda: 100.0,
            cache_jwk_set=True,
        )

        def _flaky_fetch() -> dict[str, object]:
            if fail_once[0]:
                fail_once[0] = False
                raise jwt.PyJWKClientConnectionError("transient network error")
            return {"keys": [jwk_dict]}

        cd_err.fetch_data = _flaky_fetch  # type: ignore[method-assign]
        with self.assertRaises(jwt.PyJWKClientConnectionError):
            cd_err.get_jwk_set()
        self.assertEqual(len(cd_err.get_jwk_set().keys), 1)

        # EasyAuth strict base64, size cap, and URL-safe base64
        easy = Authenticator(mode="easyauth", trust_easy_auth=True)
        urlsafe = (
            base64.urlsafe_b64encode(
                json.dumps({"claims": [{"typ": "preferred_username", "val": "alice"}]}).encode()
            )
            .decode("ascii")
            .rstrip("=")
        )
        self.assertEqual(easy._parse_easy_auth_principal(urlsafe).actor, "alice")
        with self.assertRaises(AuthenticationError):
            easy._parse_easy_auth_principal("not@valid*b64")
        with self.assertRaises(AuthenticationError):
            easy._parse_easy_auth_principal("A" * 65537)

        # Security scan #3 (Finding 8): lifespan closes owned key_resolver
        closed_res: list[bool] = []

        class _OwnedResolver(LocalPemKeyResolver):
            async def close(self) -> None:
                closed_res.append(True)

        with patch.object(ReferenceConfig, "build_key_resolver", return_value=_OwnedResolver()):
            owned_app = create_app(
                storage=InMemoryCheckpointStorage(),
                policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
                authenticator=Authenticator(mode="insecure-headers"),
                config=ReferenceConfig.from_env(
                    {"DAPR_LEDGER_INSECURE_DEV": "1", "APP_API_TOKEN": "dev-tok"}
                ),
            )
            with TestClient(owned_app):
                pass
        self.assertEqual(closed_res, [True])

    def test_list_checkpoints_endpoint_filtering_pagination_and_auth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "local.pub.pem"
            signer = LocalSigner(Path(tmp) / "local.pem", public_key_export_path=pub_path)
            pub = InMemoryEventPublisher()
            for app_id, ledger_id, stream_key in (
                ("app-a", "l1", "s1"),
                ("app-a", "l1", "s2"),
                ("app-b", "l2", "s3"),
            ):
                rt = LedgerRuntime.create(
                    app_id=app_id,
                    storage=InMemoryLedgerStorage(),
                    signer=signer,
                    publisher=pub,
                    background_worker=False,
                )
                asyncio.run(
                    rt.get_ledger(ledger_id, stream_key="stream_key").append(
                        {"ok": 1}, actor="a", notes="n1", stream_key=stream_key
                    )
                )
                asyncio.run(rt.flush())

            # Fork app-a/l1/s2
            fork_pub = InMemoryEventPublisher()
            fork_rt = LedgerRuntime.create(
                app_id="app-a",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=fork_pub,
                background_worker=False,
            )
            asyncio.run(
                fork_rt.get_ledger("l1", stream_key="stream_key").append(
                    {"ok": 999}, actor="m", notes="fork", stream_key="s2"
                )
            )
            asyncio.run(fork_rt.flush())

            cp_store = InMemoryCheckpointStorage()
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "app-a": AppAllowlistEntry(ledgers=["l1"], key_ids=[signer.key_id]),
                        "app-b": AppAllowlistEntry(ledgers=["l2"], key_ids=[signer.key_id]),
                    }
                )
            )
            app = create_app(
                storage=cp_store,
                key_resolver=LocalPemKeyResolver(key_path=pub_path),
                policy=policy,
                authenticator=Authenticator(mode="insecure-headers"),
                app_api_token="tok",
                read_role="Ledger.Reader",
                config=ReferenceConfig.from_env({"DAPR_LEDGER_INSECURE_DEV": "1"}),
            )
            with TestClient(app) as client:
                # Unauthenticated / missing role rejected
                self.assertEqual(client.get("/checkpoints").status_code, 401)
                self.assertEqual(
                    client.get("/checkpoints", headers={"X-Actor": "bob"}).status_code, 403
                )

                for ev in pub.events:
                    r = client.post(
                        "/events/ledger-entries",
                        json=_cloudevent(ev.model_dump(mode="json")),
                        headers={"dapr-api-token": "tok"},
                    )
                    self.assertEqual(r.status_code, 200)
                client.post(
                    "/events/ledger-entries",
                    json=_cloudevent(fork_pub.events[0].model_dump(mode="json")),
                    headers={"dapr-api-token": "tok"},
                )

                hdrs = {"X-Actor": "alice", "X-Roles": "Ledger.Reader"}
                r_all = client.get("/checkpoints", headers=hdrs)
                self.assertEqual(r_all.status_code, 200)
                self.assertEqual(r_all.json()["total"], 3)

                r_halted = client.get("/checkpoints", params={"status": "halted"}, headers=hdrs)
                self.assertEqual(r_halted.status_code, 200)
                self.assertEqual(r_halted.json()["total"], 1)
                self.assertEqual(r_halted.json()["items"][0]["stream_key"], "s2")

                r_page = client.get(
                    "/checkpoints",
                    params={"app_id": "app-a", "limit": 1, "offset": 0},
                    headers=hdrs,
                )
                self.assertEqual(r_page.status_code, 200)
                self.assertEqual(r_page.json()["total"], 2)
                self.assertTrue(r_page.json()["has_more"])
                self.assertEqual(r_page.json()["items"][0]["stream_key"], "s1")

                # Invalid identifier filter -> 422
                self.assertEqual(
                    client.get(
                        "/checkpoints", params={"app_id": "../bad"}, headers=hdrs
                    ).status_code,
                    422,
                )
                # Invalid status -> 422
                self.assertEqual(
                    client.get(
                        "/checkpoints", params={"status": "bogus"}, headers=hdrs
                    ).status_code,
                    422,
                )

                # ledger_id filter: valid 200 and invalid 422
                r_ledger = client.get("/checkpoints", params={"ledger_id": "l1"}, headers=hdrs)
                self.assertEqual(r_ledger.status_code, 200)
                self.assertEqual(r_ledger.json()["total"], 2)
                self.assertEqual(
                    client.get(
                        "/checkpoints", params={"ledger_id": "../bad"}, headers=hdrs
                    ).status_code,
                    422,
                )

                # GET /checkpoints/{app_id}/{ledger_id}/{stream_key} -> 200, 404, 422
                r_cur = client.get("/checkpoints/app-a/l1/s1", headers=hdrs)
                self.assertEqual(r_cur.status_code, 200)
                self.assertEqual(r_cur.json()["stream_key"], "s1")
                self.assertEqual(
                    client.get("/checkpoints/app-a/l1/missing", headers=hdrs).status_code, 404
                )
                self.assertEqual(
                    client.get("/checkpoints/app-a/bad!ledger/s1", headers=hdrs).status_code, 422
                )

                # GET /checkpoints/{app_id}/{ledger_id}/{stream_key}/{version} -> 404, 422
                self.assertEqual(
                    client.get("/checkpoints/app-a/l1/s1/99", headers=hdrs).status_code, 404
                )
                self.assertEqual(
                    client.get("/checkpoints/app-a/bad!ledger/s1/1", headers=hdrs).status_code, 422
                )

    def test_json_log_formatter_with_exception_and_main_entrypoint(self) -> None:
        formatter = JsonLogFormatter()
        try:
            raise ValueError("boom")
        except ValueError:
            record = logging.LogRecord(
                name="dapr_ledger.test",
                level=logging.ERROR,
                pathname=__file__,
                lineno=1,
                msg="failed %s",
                args=("step",),
                exc_info=sys.exc_info(),
            )
        parsed = json.loads(formatter.format(record))
        self.assertEqual(parsed["message"], "failed step")
        self.assertIn("ValueError: boom", parsed["exception"])

        with tempfile.TemporaryDirectory() as tmp:
            allow_p = Path(tmp) / "allow.json"
            allow_p.write_text(
                AllowlistConfig(allow_all_local=True).model_dump_json(), encoding="utf-8"
            )
            base_env = {
                "CHECKPOINT_STORAGE_BACKEND": "memory",
                "ALLOWLIST_PATH": str(allow_p),
                "AUTH_MODE": "insecure-headers",
                "DAPR_LEDGER_INSECURE_DEV": "1",
                "APP_API_TOKEN": "dev-tok",
            }
            for fmt, expect_log_cfg in (("json", True), ("text", False)):
                cfg = ReferenceConfig.from_env({**base_env, "LOG_FORMAT": fmt})
                with (
                    patch("dapr_ledger.reference.app.ReferenceConfig.from_env", return_value=cfg),
                    patch("dapr_ledger.reference.app.logging.config.dictConfig") as mock_dict_cfg,
                    patch("uvicorn.run") as mock_uvicorn_run,
                ):
                    app_main()
                if expect_log_cfg:
                    mock_dict_cfg.assert_called_once()
                    self.assertIn("log_config", mock_uvicorn_run.call_args.kwargs)
                else:
                    mock_dict_cfg.assert_not_called()
                    self.assertNotIn("log_config", mock_uvicorn_run.call_args.kwargs)

    def test_lifespan_startup_retries_and_sync_or_no_close_resources(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                allow_p = Path(tmp) / "allow.json"
                allow_p.write_text(
                    AllowlistConfig(allow_all_local=True).model_dump_json(), encoding="utf-8"
                )
                cfg = ReferenceConfig.from_env(
                    {
                        "CHECKPOINT_STORAGE_BACKEND": "file",
                        "CHECKPOINT_DIR": str(Path(tmp) / "cp"),
                        "ALLOWLIST_PATH": str(allow_p),
                        "AUTH_MODE": "insecure-headers",
                        "DAPR_LEDGER_INSECURE_DEV": "1",
                        "APP_API_TOKEN": "dev-tok",
                        "STARTUP_RETRY_ATTEMPTS": "2",
                        "STARTUP_RETRY_DELAY_SECONDS": "0",
                    }
                )
                events: list[str] = []

                class _FlakyThenSyncCloseStorage:
                    def __init__(self) -> None:
                        self.attempts = 0

                    async def ensure_containers(self) -> None:
                        self.attempts += 1
                        if self.attempts == 1:
                            raise RuntimeError("transient startup failure")

                    def close(self) -> None:
                        events.append("sync-storage-closed")

                class _NoCloseResolver:
                    pass

                storage_instance = _FlakyThenSyncCloseStorage()
                with (
                    patch.object(ReferenceConfig, "build_storage", lambda _s: storage_instance),
                    patch.object(
                        ReferenceConfig, "build_key_resolver", lambda _s: _NoCloseResolver()
                    ),
                ):
                    app = create_app(
                        config=cfg, authenticator=Authenticator(mode="insecure-headers")
                    )
                    async with app.router.lifespan_context(app):
                        self.assertEqual(storage_instance.attempts, 2)
                self.assertEqual(events, ["sync-storage-closed"])

                # Exhausted retries re-raise and still close owned storage
                events.clear()

                class _AlwaysFailingStorage:
                    async def ensure_containers(self) -> None:
                        raise RuntimeError("permanent startup failure")

                    def close(self) -> None:
                        events.append("failed-storage-closed")

                with patch.object(
                    ReferenceConfig, "build_storage", lambda _s: _AlwaysFailingStorage()
                ):
                    app2 = create_app(
                        config=cfg, authenticator=Authenticator(mode="insecure-headers")
                    )
                    with self.assertRaisesRegex(RuntimeError, "permanent startup failure"):
                        async with app2.router.lifespan_context(app2):
                            pass
                self.assertEqual(events, ["failed-storage-closed"])

        asyncio.run(_run())

    def test_authenticator_and_reference_config_edge_cases(self) -> None:
        # Authenticator.from_env Entra validation
        with self.assertRaisesRegex(ValueError, "ENTRA_TENANT_ID"):
            Authenticator.from_env({"AUTH_MODE": "entra"})
        with self.assertRaisesRegex(ValueError, "ENTRA_CLIENT_ID"):
            Authenticator.from_env({"AUTH_MODE": "entra", "ENTRA_TENANT_ID": "tenant-1"})
        with self.assertRaisesRegex(ValueError, "ENTRA_TENANT_ID"):
            Authenticator(mode="entra", audience="aud1")

        # Local mode missing secret & Entra mode missing JWKS client
        local_secret = "dev-secret-" + "x" * 24
        auth_local_none = Authenticator(
            mode="local", dev_secret=local_secret, audience="aud1", issuer="iss1"
        )
        auth_local_none.dev_secret = None
        with self.assertRaisesRegex(AuthenticationError, "DEV_JWT_SECRET"):
            auth_local_none.authenticate("tok")
        auth_entra_no_jwks = Authenticator(
            mode="entra",
            tenant_id="t1",
            audience="aud1",
            jwks_client=SimpleNamespace(),
        )
        auth_entra_no_jwks._jwks_client = None
        with self.assertRaisesRegex(AuthenticationError, "Entra JWKS client"):
            auth_entra_no_jwks.authenticate("tok")

        # Entra unsupported JWT algorithm and invalid kid header
        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(tz=UTC)
        hs_tok = jwt.encode(
            {"sub": "alice", "exp": now + timedelta(minutes=5)},
            "secret",
            algorithm="HS256",
        )
        auth_entra = Authenticator(
            mode="entra",
            tenant_id="t1",
            audience="aud1",
            jwks_client=SimpleNamespace(),
        )
        with self.assertRaisesRegex(AuthenticationError, "Unsupported JWT algorithm"):
            auth_entra.authenticate(hs_tok)

        rs_bad_kid = jwt.encode(
            {
                "sub": "alice",
                "aud": "aud1",
                "iss": auth_entra.issuer,
                "exp": now + timedelta(minutes=5),
            },
            rsa_priv,
            algorithm="RS256",
            headers={"kid": "   "},
        )
        with self.assertRaisesRegex(AuthenticationError, "Invalid JWT kid header"):
            auth_entra.authenticate(rs_bad_kid)

        # Token missing actor claim + string space-separated roles
        no_actor_tok = jwt.encode(
            {"aud": "aud1", "iss": "iss1", "exp": now + timedelta(minutes=5)},
            local_secret,
            algorithm="HS256",
        )
        local_auth = Authenticator(
            mode="local", dev_secret=local_secret, audience="aud1", issuer="iss1"
        )
        with self.assertRaisesRegex(AuthenticationError, "missing actor identity"):
            local_auth.authenticate(no_actor_tok)

        str_roles_tok = jwt.encode(
            {
                "sub": "alice",
                "roles": "Reader Auditor",
                "aud": "aud1",
                "iss": "iss1",
                "exp": now + timedelta(minutes=5),
            },
            local_secret,
            algorithm="HS256",
        )
        actor_res = local_auth.authenticate(str_roles_tok)
        self.assertEqual(actor_res.roles, ("Reader", "Auditor"))

        # EasyAuth principal parsing edges: missing claims list, non-dict claim entry, missing actor
        with self.assertRaisesRegex(AuthenticationError, "missing claims list"):
            Authenticator._parse_easy_auth_principal(_encode_principal({"not_claims": []}))
        with self.assertRaisesRegex(AuthenticationError, "missing actor identity"):
            Authenticator._parse_easy_auth_principal(
                _encode_principal({"claims": ["skip-non-dict", {"typ": "roles", "val": "R"}]})
            )

        # insecure-headers mode accepts X-MS-CLIENT-PRINCIPAL when present
        ea_hdr = _encode_principal({"claims": [{"typ": "preferred_username", "val": "alice"}]})
        ea_actor = Authenticator(mode="insecure-headers").authenticate_headers(
            {"X-MS-CLIENT-PRINCIPAL": ea_hdr}
        )
        self.assertEqual(ea_actor.actor, "alice")

        # ReferenceConfig validation & Azure builder paths
        with self.assertRaisesRegex(ValueError, "STARTUP_RETRY_ATTEMPTS"):
            ReferenceConfig.from_env({"STARTUP_RETRY_ATTEMPTS": "0"})
        with self.assertRaisesRegex(ValueError, "ALLOWLIST_RELOAD_INTERVAL_SECONDS"):
            ReferenceConfig.from_env({"ALLOWLIST_RELOAD_INTERVAL_SECONDS": "-1"})

        az_cfg = ReferenceConfig.from_env(
            {
                "CHECKPOINT_STORAGE_BACKEND": "azure",
                "AZURE_STORAGE_CONNECTION_STRING": "UseDevelopmentStorage=true",
                "KEY_RESOLVER_BACKEND": "azure",
                "DAPR_LEDGER_INSECURE_DEV": "1",
            }
        )
        with (
            patch("dapr_ledger.azure.AzureBlobCheckpointStorage", return_value="az-store") as m_st,
            patch(
                "dapr_ledger.azure.AzureKeyVaultKeyResolver.create_unsafe",
                return_value="az-resolver",
            ) as m_res,
        ):
            self.assertEqual(az_cfg.build_storage(), "az-store")
            self.assertEqual(az_cfg.build_key_resolver(), "az-resolver")
        m_st.assert_called_once()
        m_res.assert_called_once()

    def test_ledger_topic_and_pubsub_env_override_subscribe_route(self) -> None:
        cfg = ReferenceConfig.from_env(
            {
                "DAPR_LEDGER_INSECURE_DEV": "1",
                "APP_API_TOKEN": "dev-tok",
                "AUTH_MODE": "insecure-headers",
                "DAPR_PUBSUB_NAME": "custom-pubsub",
                "LEDGER_TOPIC": "custom-ledger-topic",
            }
        )
        app = create_app(
            storage=InMemoryCheckpointStorage(),
            policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
            config=cfg,
        )
        with TestClient(app) as client:
            sub = client.get("/dapr/subscribe", headers={"dapr-api-token": "dev-tok"})
            self.assertEqual(sub.status_code, 200)
            self.assertEqual(
                sub.json(),
                [
                    {
                        "pubsubname": "custom-pubsub",
                        "topic": "custom-ledger-topic",
                        "route": "/events/ledger-entries",
                    }
                ],
            )

    def test_dashboard_fail_closed_config_and_security_headers(self) -> None:
        import re

        self.assertFalse(ReferenceConfig.from_env({}).dashboard_enabled)
        for truthy in ("1", "true", "TRUE", " yes ", "Yes"):
            self.assertTrue(
                ReferenceConfig.from_env({"DASHBOARD_ENABLED": truthy}).dashboard_enabled
            )
        for falsy in ("", "0", "false", "no", "off"):
            self.assertFalse(
                ReferenceConfig.from_env({"DASHBOARD_ENABLED": falsy}).dashboard_enabled
            )

        # Disabled by default -> 404 on /dashboard and /dashboard/
        default_app = create_app(
            storage=InMemoryCheckpointStorage(),
            policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
            config=ReferenceConfig.from_env(
                {
                    "DAPR_LEDGER_INSECURE_DEV": "1",
                    "APP_API_TOKEN": "dev-tok",
                    "AUTH_MODE": "insecure-headers",
                }
            ),
        )
        with TestClient(default_app) as client:
            self.assertEqual(client.get("/dashboard").status_code, 404)
            self.assertEqual(client.get("/dashboard/").status_code, 404)

        # Explicit dashboard_enabled=False overrides DASHBOARD_ENABLED=true
        overridden_app = create_app(
            storage=InMemoryCheckpointStorage(),
            policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
            dashboard_enabled=False,
            config=ReferenceConfig.from_env(
                {
                    "DAPR_LEDGER_INSECURE_DEV": "1",
                    "APP_API_TOKEN": "dev-tok",
                    "AUTH_MODE": "insecure-headers",
                    "DASHBOARD_ENABLED": "true",
                }
            ),
        )
        with TestClient(overridden_app) as client:
            self.assertEqual(client.get("/dashboard").status_code, 404)

        # Production config with DASHBOARD_ENABLED=true starts without DAPR_LEDGER_INSECURE_DEV
        class _DurableStorage:
            def __init__(self) -> None:
                self._inner = InMemoryCheckpointStorage()

            def __getattr__(self, name: str) -> object:
                return getattr(self._inner, name)

        prod_app = create_app(
            storage=_DurableStorage(),
            key_resolver=LocalPemKeyResolver(inline_pems={}),
            policy=AllowlistPolicy(
                AllowlistConfig(
                    apps={"app-a": AppAllowlistEntry(ledgers=["l1"], key_ids=["kid-1"])}
                )
            ),
            authenticator=Authenticator(mode="easyauth", trust_easy_auth=True),
            app_api_token="prod-secret",
            config=ReferenceConfig.from_env({"DASHBOARD_ENABLED": "true"}),
        )
        with TestClient(prod_app) as client:
            r1 = client.get("/dashboard")
            r2 = client.get("/dashboard/")
            self.assertEqual(r1.status_code, 200)
            self.assertEqual(r2.status_code, 200)
            self.assertTrue(r1.headers["content-type"].startswith("text/html"))

            # Protected data endpoints remain authenticated even when dashboard is enabled
            for protected in ("/metrics", "/metrics/live", "/checkpoints", "/incidents"):
                self.assertEqual(client.get(protected).status_code, 401)

            # /openapi.json excludes /dashboard
            openapi_paths = client.get("/openapi.json").json()["paths"]
            self.assertNotIn("/dashboard", openapi_paths)
            self.assertNotIn("/dashboard/", openapi_paths)

            # Strict security headers and per-request CSP nonce
            for resp in (r1, r2):
                self.assertEqual(resp.headers.get("cache-control"), "no-store")
                self.assertEqual(resp.headers.get("x-content-type-options"), "nosniff")
                self.assertEqual(resp.headers.get("x-frame-options"), "DENY")
                self.assertEqual(resp.headers.get("referrer-policy"), "no-referrer")

            csp1 = r1.headers["content-security-policy"]
            csp2 = r2.headers["content-security-policy"]
            self.assertIn("default-src 'none'", csp1)
            self.assertIn("frame-ancestors 'none'", csp1)
            self.assertNotIn("'unsafe-inline'", csp1)

            m1 = re.search(r"script-src 'nonce-([^']+)'", csp1)
            m2 = re.search(r"script-src 'nonce-([^']+)'", csp2)
            self.assertIsNotNone(m1)
            self.assertIsNotNone(m2)
            assert m1 is not None and m2 is not None
            nonce1, nonce2 = m1.group(1), m2.group(1)
            self.assertNotEqual(nonce1, nonce2)
            self.assertIn(f"style-src 'nonce-{nonce1}'", csp1)

            html = r1.text
            self.assertNotIn("__CSP_NONCE__", html)
            self.assertIn(f'<style nonce="{nonce1}">', html)
            self.assertIn(f'<script nonce="{nonce1}">', html)

            # Static safety checks: read-only, no innerHTML, no inline event/style attrs
            self.assertNotIn("innerHTML", html)
            self.assertIsNone(re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE))
            self.assertIsNone(re.search(r"\sstyle\s*=", html, re.IGNORECASE))
            for write_method in ('"POST"', '"PUT"', '"PATCH"', '"DELETE"'):
                self.assertNotIn(write_method, html)
            for endpoint in ("/readyz", "/metrics", "/metrics/live", "/checkpoints", "/incidents"):
                self.assertIn(endpoint, html)
            for marker in ("live-error-banner", "live-ledgers-body", "Activity by Ledger"):
                self.assertIn(marker, html)

    def test_live_history_uses_wall_boundaries_and_monotonic_expiry(self) -> None:
        from dapr_ledger.reference.stats import LiveStatsCollector

        mono = [1000.0]
        wall = [datetime(2026, 12, 22, 0, 59, 59, tzinfo=UTC)]
        stats = LiveStatsCollector(monotonic_clock=lambda: mono[0], wall_clock=lambda: wall[0])
        stats.observe_result(SimpleNamespace(action="DROP", detail="bad"), 99.0)
        mono[0] += 2
        wall[0] += timedelta(seconds=2)
        stats.record(12.0)

        for granularity, drop_time in (("1m", "00:59"), ("5m", "00:55"), ("1h", "00:00")):
            with self.subTest(granularity=granularity):
                snapshot = stats.snapshot(granularity=granularity)
                self.assertEqual(
                    [
                        (p.timestamp, p.writes, p.dropped, p.avg_ms)
                        for p in snapshot.latency.avg_history
                    ],
                    [
                        (f"2026-12-22T{drop_time}:00Z", 0, 1, None),
                        ("2026-12-22T01:00:00Z", 1, 0, 12.0),
                    ],
                )
                self.assertEqual(snapshot.deliveries.packages.last_1h, 2)

        # Keep the wall clock fixed: both points still expire on the monotonic ring.
        mono[0] += 24 * 60 * 60
        expired = stats.snapshot()
        self.assertEqual(expired.deliveries.packages.last_24h, 0)
        self.assertEqual(expired.deliveries.packages.total_since_start, 2)
        self.assertEqual(expired.latency.avg_history, [])

    def test_live_stats_collector_windows_latency_and_filtering(self) -> None:
        from dapr_ledger.reference.stats import (
            DIRECT_SOURCE_LABEL,
            OVERFLOW_LABEL,
            UNKNOWN_LABEL,
            LiveStatsCollector,
            ObservedBytesHandler,
            classify_result,
        )

        with self.assertRaisesRegex(ValueError, "rolling_window_size"):
            LiveStatsCollector(rolling_window_size=0)
        with self.assertRaisesRegex(ValueError, "max_ledgers"):
            LiveStatsCollector(max_ledgers=0)
        with self.assertRaisesRegex(ValueError, "max_sources_per_ledger"):
            LiveStatsCollector(max_sources_per_ledger=0)

        mono = [1000.0]
        wall = [datetime(2026, 12, 22, 1, 0, 0, tzinfo=UTC)]
        stats = LiveStatsCollector(
            rolling_window_size=2,
            max_ledgers=2,
            max_sources_per_ledger=2,
            monotonic_clock=lambda: mono[0],
            wall_clock=lambda: wall[0],
        )

        with self.assertRaisesRegex(ValueError, "Unsupported granularity"):
            stats.snapshot(granularity="2m")  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "max_points"):
            stats.snapshot(max_points=0)
        with self.assertRaisesRegex(ValueError, "Unsupported delivery outcome"):
            stats.record(5.0, outcome="bogus")  # type: ignore[arg-type]

        # classify_result mapping (structured outcome + generic BytesResult fallbacks)
        self.assertEqual(
            classify_result(SimpleNamespace(action="SUCCESS", outcome="written")),
            "written",
        )
        self.assertEqual(
            classify_result(SimpleNamespace(action="SUCCESS", outcome="duplicate")),
            "duplicate",
        )
        self.assertEqual(
            classify_result(SimpleNamespace(action="DROP", outcome="dropped")),
            "dropped",
        )
        self.assertEqual(
            classify_result(SimpleNamespace(action="RETRY", outcome="retried")),
            "retried",
        )
        self.assertIsNone(classify_result(SimpleNamespace(action="SUCCESS", outcome="attestation")))
        self.assertIsNone(classify_result(SimpleNamespace(action="SUCCESS", detail="other")))
        self.assertEqual(classify_result(SimpleNamespace(action="DROP")), "dropped")
        self.assertEqual(classify_result(SimpleNamespace(action="RETRY")), "retried")
        self.assertIsNone(classify_result(SimpleNamespace(action="OTHER")))

        # ObservedBytesHandler reads structured ProcessResult without re-parsing JSON
        class _FakeHandler:
            async def handle_bytes(self, _raw: bytes) -> SimpleNamespace:
                return SimpleNamespace(
                    action="SUCCESS",
                    outcome="written",
                    app_id="app-1",
                    ledger_id="ldg-1",
                    source="svc-a",
                    incident=None,
                )

        obs_stats = LiveStatsCollector(
            monotonic_clock=lambda: mono[0],
            wall_clock=lambda: wall[0],
        )
        obs = ObservedBytesHandler(_FakeHandler(), obs_stats)
        with patch("json.loads", side_effect=AssertionError("must not re-parse raw JSON")):
            asyncio.run(obs.handle_bytes(b"not-json"))
        obs_snap = obs_stats.snapshot()
        self.assertEqual(obs_snap.deliveries.writes.total_since_start, 1)
        self.assertEqual(obs_snap.ledgers[0].app_id, "app-1")
        self.assertEqual(obs_snap.ledgers[0].ledger_id, "ldg-1")
        self.assertEqual(obs_snap.ledgers[0].sources[0].source, "svc-a")
        obs_stats.record(1.0, outcome="written", app_id="  ", ledger_id="  ", source="  ")
        self.assertEqual(obs_stats.snapshot().deliveries.writes.total_since_start, 2)

        # Fallback to incident app_id/ledger_id when result fields are absent
        class _IncidentOnlyHandler:
            async def handle_bytes(self, _raw: bytes) -> SimpleNamespace:
                return SimpleNamespace(
                    action="DROP",
                    incident=SimpleNamespace(app_id="inc-app", ledger_id="inc-ldg"),
                )

        inc_obs = ObservedBytesHandler(_IncidentOnlyHandler(), obs_stats)
        asyncio.run(inc_obs.handle_bytes(b"{bad"))
        self.assertEqual(obs_stats.snapshot().deliveries.dropped.total_since_start, 1)

        # _rejected_stream_ids covers HeadAttestationEvent, Entry, raw dict, and blank ids
        from dapr_ledger.checkpoint import _clean_id, _rejected_stream_ids
        from dapr_ledger.models import HeadAttestationData, HeadAttestationEvent
        from dapr_ledger.verification import RejectedEvent

        self.assertIsNone(_clean_id("   "))
        self.assertIsNone(_clean_id(123))
        self.assertEqual(_clean_id(" app "), "app")
        att_ev = HeadAttestationEvent(
            event_id="e1",
            attestation=HeadAttestationData(
                app_id="att-app",
                ledger_id="att-ldg",
                ledger_module_version="0.4.0",
                attested_at="2026-12-22T01:00:00Z",
                heads=[],
            ),
            attestation_hash="h",
            key_id="k",
            algorithm="ES256",
            signature="s",
        )
        self.assertEqual(
            _rejected_stream_ids(RejectedEvent(reason="r", detail="d", raw_event={}, event=att_ev)),
            ("att-app", "att-ldg"),
        )
        self.assertEqual(
            _rejected_stream_ids(
                RejectedEvent(
                    reason="r",
                    detail="d",
                    raw_event={"entry": {"app_id": "raw-app", "ledger_id": "raw-ldg"}},
                )
            ),
            ("raw-app", "raw-ldg"),
        )
        self.assertEqual(
            _rejected_stream_ids(
                RejectedEvent(
                    reason="r",
                    detail="d",
                    raw_event={"attestation": {"app_id": "ra", "ledger_id": "rl"}},
                )
            ),
            ("ra", "rl"),
        )
        self.assertEqual(
            _rejected_stream_ids(RejectedEvent(reason="r", detail="d", raw_event={})),
            (None, None),
        )

        # Cold start snapshot uses defaults (5m, 12 points)
        empty = stats.snapshot()
        self.assertEqual(empty.checkpoints.total_since_start, 0)
        self.assertEqual(empty.checkpoints.last_1m, 0)
        self.assertEqual(empty.checkpoints.last_5m, 0)
        self.assertEqual(empty.checkpoints.last_1h, 0)
        self.assertEqual(empty.checkpoints.last_24h, 0)
        self.assertEqual(empty.deliveries.packages.total_since_start, 0)
        self.assertIsNone(empty.deliveries.last_outcome)
        self.assertIsNone(empty.deliveries.last_write_happened)
        self.assertIsNone(empty.deliveries.last_event_at)
        self.assertIsNone(empty.deliveries.last_write_at)
        self.assertIsNone(empty.latency.rolling_avg_ms)
        self.assertEqual(empty.latency.rolling_window_samples, 0)
        self.assertEqual(empty.latency.rolling_window_size, 2)
        self.assertIsNone(empty.latency.last_ms)
        self.assertIsNone(empty.latency.worst_ms)
        self.assertIsNone(empty.latency.worst_at)
        self.assertEqual(empty.latency.history_granularity, "5m")
        self.assertEqual(empty.latency.history_max_points, 12)
        self.assertEqual(empty.latency.avg_history, [])
        self.assertEqual(empty.ledgers, [])

        # Ignored results do not record anything
        self.assertFalse(
            stats.observe_result(
                SimpleNamespace(action="SUCCESS", detail="attestation_checked:ok"), 10.0
            )
        )
        self.assertFalse(stats.observe_result(SimpleNamespace(action="SUCCESS", detail=None), 10.0))
        self.assertEqual(stats.snapshot().deliveries.packages.total_since_start, 0)

        # Non-write outcomes count in delivery windows but NOT in writes or write latency
        self.assertTrue(
            stats.observe_result(
                SimpleNamespace(action="DROP", detail="bad"),
                99.0,
                app_id="app-a",
                ledger_id="l1",
                source="rogue",
            )
        )
        self.assertTrue(
            stats.observe_result(
                SimpleNamespace(action="RETRY", detail="gap"),
                88.0,
                app_id="app-a",
                ledger_id="l1",
                source="bus-a",
            )
        )
        self.assertTrue(
            stats.observe_result(
                SimpleNamespace(action="SUCCESS", detail="duplicate_accepted", outcome="duplicate"),
                77.0,
                app_id="app-a",
                ledger_id="l1",
                source="replay",
            )
        )
        self.assertTrue(
            stats.observe_result(
                SimpleNamespace(
                    action="SUCCESS", detail="recovered_existing_checkpoint", outcome="duplicate"
                ),
                66.0,
                app_id="app-a",
                ledger_id="l1",
                source="replay",
            )
        )
        non_write_snap = stats.snapshot(granularity="1m")
        self.assertEqual(non_write_snap.checkpoints.total_since_start, 0)
        self.assertEqual(non_write_snap.deliveries.packages.total_since_start, 4)
        self.assertEqual(non_write_snap.deliveries.duplicates.total_since_start, 2)
        self.assertEqual(non_write_snap.deliveries.dropped.total_since_start, 1)
        self.assertEqual(non_write_snap.deliveries.retried.total_since_start, 1)
        self.assertEqual(non_write_snap.deliveries.last_outcome, "duplicate")
        self.assertFalse(non_write_snap.deliveries.last_write_happened)
        self.assertIsNone(non_write_snap.latency.rolling_avg_ms)
        self.assertIsNone(non_write_snap.latency.worst_ms)
        self.assertIsNone(non_write_snap.latency.avg_history[0].avg_ms)
        self.assertIsNone(non_write_snap.latency.avg_history[0].max_ms)
        self.assertEqual(non_write_snap.latency.avg_history[0].count, 0)
        self.assertEqual(non_write_snap.latency.avg_history[0].packages_per_min, 4.0)
        self.assertIsNone(non_write_snap.ledgers[0].write_avg_ms)
        # Third source ("replay") overflows max_sources_per_ledger=2 into (other)
        self.assertEqual(
            {s.source for s in non_write_snap.ledgers[0].sources},
            {"rogue", "bus-a", OVERFLOW_LABEL},
        )

        # Two writes in the same second/minute: increasing then decreasing latency
        self.assertTrue(
            stats.observe_result(
                SimpleNamespace(action="SUCCESS", detail="checkpoint_created", outcome="written"),
                12.0,
                app_id="app-a",
                ledger_id="l1",
                source="rogue",
            )
        )
        self.assertTrue(
            stats.observe_result(
                SimpleNamespace(action="SUCCESS", detail="checkpoint_created", outcome="written"),
                4.0,
                app_id=None,
                ledger_id=None,
                source=None,
            )
        )
        snap = stats.snapshot(granularity="1m")
        self.assertEqual(snap.checkpoints.total_since_start, 2)
        self.assertEqual(snap.checkpoints.last_1m, 2)
        self.assertEqual(snap.checkpoints.last_5m, 2)
        self.assertEqual(snap.checkpoints.last_1h, 2)
        self.assertEqual(snap.checkpoints.last_24h, 2)
        self.assertEqual(snap.deliveries.packages.total_since_start, 6)
        self.assertEqual(snap.deliveries.last_outcome, "written")
        self.assertTrue(snap.deliveries.last_write_happened)
        self.assertEqual(snap.latency.rolling_avg_ms, 8.0)
        self.assertEqual(snap.latency.rolling_window_samples, 2)
        self.assertEqual(snap.latency.last_ms, 4.0)
        self.assertEqual(snap.latency.worst_ms, 12.0)
        self.assertEqual(snap.latency.worst_at, "2026-12-22T01:00:00.000Z")
        self.assertEqual(len(snap.latency.avg_history), 1)
        self.assertEqual(snap.latency.avg_history[0].avg_ms, 8.0)
        self.assertEqual(snap.latency.avg_history[0].max_ms, 12.0)
        self.assertEqual(snap.latency.avg_history[0].count, 2)
        self.assertEqual(snap.latency.avg_history[0].writes, 2)
        self.assertEqual(snap.latency.avg_history[0].duplicates, 2)
        self.assertEqual(snap.latency.avg_history[0].dropped, 1)
        self.assertEqual(snap.latency.avg_history[0].retried, 1)
        self.assertEqual(snap.latency.avg_history[0].timestamp, "2026-12-22T01:00:00Z")
        self.assertEqual(
            {(item.app_id, item.ledger_id) for item in snap.ledgers},
            {("app-a", "l1"), (UNKNOWN_LABEL, UNKNOWN_LABEL)},
        )
        unknown_ledger = next(item for item in snap.ledgers if item.app_id == UNKNOWN_LABEL)
        self.assertEqual(unknown_ledger.sources[0].source, DIRECT_SOURCE_LABEL)

        # 1m boundary: +59s still included, +60s expires from last_1m only
        mono[0] = 1059.0
        wall[0] = datetime(2026, 12, 22, 1, 0, 59, tzinfo=UTC)
        self.assertEqual(stats.snapshot().checkpoints.last_1m, 2)
        self.assertEqual(stats.snapshot().ledgers[0].packages_per_min, 5)
        mono[0] = 1060.0
        wall[0] = datetime(2026, 12, 22, 1, 1, 0, tzinfo=UTC)
        self.assertEqual(stats.snapshot().checkpoints.last_1m, 0)
        self.assertEqual(stats.snapshot().checkpoints.last_5m, 2)
        self.assertEqual(stats.snapshot().ledgers[0].packages_per_min, 0)

        # 5m boundary: +299s still included, +300s expires from last_5m only
        mono[0] = 1299.0
        wall[0] = datetime(2026, 12, 22, 1, 4, 59, tzinfo=UTC)
        self.assertEqual(stats.snapshot().checkpoints.last_5m, 2)
        mono[0] = 1300.0
        wall[0] = datetime(2026, 12, 22, 1, 5, 0, tzinfo=UTC)
        snap_5m = stats.snapshot()
        self.assertEqual(snap_5m.checkpoints.last_5m, 0)
        self.assertEqual(snap_5m.checkpoints.last_1h, 2)
        self.assertEqual(snap_5m.checkpoints.last_24h, 2)

        # Record new worst latency on a 3rd ledger -> overflows max_ledgers=2 into (other)/(other)
        stats.record(20.0, app_id="app-z", ledger_id="l9", source="overflow-src")
        snap_worst = stats.snapshot()
        self.assertEqual(snap_worst.latency.rolling_avg_ms, 12.0)
        self.assertEqual(snap_worst.latency.worst_ms, 20.0)
        self.assertEqual(snap_worst.latency.worst_at, "2026-12-22T01:05:00.000Z")
        self.assertEqual(
            (snap_worst.ledgers[0].app_id, snap_worst.ledgers[0].ledger_id),
            (OVERFLOW_LABEL, OVERFLOW_LABEL),
        )
        # Re-recording against existing (other)/(other) ledger reuses its slot
        stats.record(10.0, app_id="app-y", ledger_id="l8", source="overflow-src")
        self.assertEqual(stats.snapshot().ledgers[0].total_writes, 2)

        # Add more minutes to verify 1m/5m/1h roll-ups and max_points truncation
        for offset_min, latency_ms in ((10, 6.0), (11, 8.0)):
            mono[0] = 1000.0 + offset_min * 60.0
            wall[0] = datetime(2026, 12, 22, 1, offset_min, 0, tzinfo=UTC)
            stats.record(latency_ms, app_id="app-a", ledger_id="l1", source="rogue")

        snap_1m = stats.snapshot(granularity="1m", max_points=3)
        self.assertEqual(
            [p.timestamp for p in snap_1m.latency.avg_history],
            ["2026-12-22T01:05:00Z", "2026-12-22T01:10:00Z", "2026-12-22T01:11:00Z"],
        )

        # 5m roll-up merges 01:10 (6ms, n=1) and 01:11 (8ms, n=1) -> avg 7.0, max 8.0, count 2
        snap_5m_roll = stats.snapshot(granularity="5m", max_points=12)
        self.assertEqual(
            [(p.timestamp, p.avg_ms, p.max_ms, p.count) for p in snap_5m_roll.latency.avg_history],
            [
                ("2026-12-22T01:00:00Z", 8.0, 12.0, 2),
                ("2026-12-22T01:05:00Z", 15.0, 20.0, 2),
                ("2026-12-22T01:10:00Z", 7.0, 8.0, 2),
            ],
        )

        # 1h roll-up merges all 6 writes (12+4+20+10+6+8 = 60 / 6 = 10.0)
        snap_1h_roll = stats.snapshot(granularity="1h", max_points=12)
        self.assertEqual(
            [(p.timestamp, p.avg_ms, p.max_ms, p.count) for p in snap_1h_roll.latency.avg_history],
            [("2026-12-22T01:00:00Z", 10.0, 20.0, 6)],
        )

        # 1h boundary: minute 0 (at mono=1000 -> min_idx=16) expires when now_min=76 (mono=4600)
        mono[0] = 4600.0
        wall[0] = datetime(2026, 12, 22, 2, 0, 0, tzinfo=UTC)
        snap_1h = stats.snapshot()
        self.assertEqual(snap_1h.checkpoints.last_1h, 4)
        self.assertEqual(snap_1h.checkpoints.last_24h, 6)

        # 24h boundary and ring-buffer slot reuse after wraparound (exact same modulo slot)
        mono[0] = 1000.0 + 1440.0 * 60.0
        wall[0] = datetime(2026, 12, 23, 1, 0, 0, tzinfo=UTC)
        snap_24h = stats.snapshot()
        self.assertEqual(snap_24h.checkpoints.last_24h, 4)
        self.assertEqual(snap_24h.checkpoints.total_since_start, 6)
        # Reuses sec_idx % 300 and min_idx % 1440 slots previously written at mono=1000.0
        stats.record(2.0, app_id="app-a", ledger_id="l1", source="rogue")
        snap_wrap = stats.snapshot()
        self.assertEqual(snap_wrap.checkpoints.total_since_start, 7)
        self.assertEqual(snap_wrap.checkpoints.last_1m, 1)
        self.assertEqual(snap_wrap.checkpoints.last_5m, 1)
        self.assertEqual(snap_wrap.checkpoints.last_1h, 1)
        self.assertEqual(snap_wrap.checkpoints.last_24h, 5)

    def test_live_metrics_endpoint_passive_router_collection_and_auth(self) -> None:
        from dapr_ledger.reference.stats import LiveStatsCollector, ObservedBytesHandler

        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "local.pub.pem"
            signer = LocalSigner(Path(tmp) / "local.pem", public_key_export_path=pub_path)
            pub = InMemoryEventPublisher()
            runtime = LedgerRuntime.create(
                app_id="config-ledger",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
                background_worker=False,
            )
            ledger = runtime.get_ledger("app_config_ledger", stream_key="stream_key")
            asyncio.run(
                ledger.append(
                    {"rps": 100}, actor="alice@example.com", notes="v1", stream_key="rate-limits"
                )
            )
            asyncio.run(
                ledger.append(
                    {"rps": 200}, actor="alice@example.com", notes="v2", stream_key="rate-limits"
                )
            )
            asyncio.run(runtime.flush())
            ev1 = pub.events[0].model_dump(mode="json")
            ev2 = pub.events[1].model_dump(mode="json")
            att_count = asyncio.run(ledger.publish_head_attestation())
            self.assertEqual(att_count, 1)
            att_ev = pub.attestations[-1].model_dump(mode="json")
            self.assertEqual(att_ev["event_type"], "head_attestation")

            mono = [100.0]

            def _tick() -> float:
                mono[0] += 0.005
                return mono[0]

            collector = LiveStatsCollector(
                monotonic_clock=_tick,
                wall_clock=lambda: datetime(2026, 12, 22, 1, 30, 0, tzinfo=UTC),
            )
            storage = InMemoryCheckpointStorage()
            app = create_app(
                storage=storage,
                key_resolver=LocalPemKeyResolver(key_path=pub_path),
                policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
                authenticator=Authenticator(mode="insecure-headers"),
                app_api_token="tok",
                read_role="Ledger.Reader",
                live_stats=collector,
                config=ReferenceConfig.from_env({"DAPR_LEDGER_INSECURE_DEV": "1"}),
            )

            with TestClient(app) as client:
                # Auth and READ_ROLE enforcement
                self.assertEqual(client.get("/metrics/live").status_code, 401)
                self.assertEqual(
                    client.get("/metrics/live", headers={"X-Actor": "bob"}).status_code, 403
                )
                read_hdrs = {"X-Actor": "auditor", "X-Roles": "Ledger.Reader"}
                dapr_hdrs = {"dapr-api-token": "tok"}

                # Initial snapshot is empty and defaults to 5m / 12 points
                initial = client.get("/metrics/live", headers=read_hdrs)
                self.assertEqual(initial.status_code, 200)
                self.assertEqual(initial.json()["checkpoints"]["total_since_start"], 0)
                self.assertEqual(initial.json()["deliveries"]["packages"]["total_since_start"], 0)
                self.assertEqual(initial.json()["latency"]["history_granularity"], "5m")
                self.assertEqual(initial.json()["latency"]["history_max_points"], 12)
                self.assertEqual(initial.json()["ledgers"], [])

                # Explicit granularity / max_points query params and validation errors
                r_1m = client.get(
                    "/metrics/live",
                    params={"granularity": "1m", "max_points": 5},
                    headers=read_hdrs,
                )
                self.assertEqual(r_1m.status_code, 200)
                self.assertEqual(r_1m.json()["latency"]["history_granularity"], "1m")
                self.assertEqual(r_1m.json()["latency"]["history_max_points"], 5)

                r_1h = client.get(
                    "/metrics/live",
                    params={"granularity": "1h", "max_points": 24},
                    headers=read_hdrs,
                )
                self.assertEqual(r_1h.status_code, 200)
                self.assertEqual(r_1h.json()["latency"]["history_granularity"], "1h")
                self.assertEqual(r_1h.json()["latency"]["history_max_points"], 24)

                for bad_params in (
                    {"granularity": "2m"},
                    {"max_points": 0},
                    {"max_points": 1441},
                ):
                    self.assertEqual(
                        client.get(
                            "/metrics/live", params=bad_params, headers=read_hdrs
                        ).status_code,
                        422,
                    )

                # Malformed JSON (DROP) and CloudEvent invalid schema (DROP) count as dropped only
                self.assertEqual(
                    client.post(
                        "/events/ledger-entries",
                        content=b"{not-json",
                        headers={**dapr_hdrs, "content-type": "application/json"},
                    ).json(),
                    {"status": "DROP"},
                )
                self.assertEqual(
                    client.post(
                        "/events/ledger-entries",
                        json={
                            "specversion": "1.0",
                            "source": "rogue-svc",
                            "data": {"bad": "schema"},
                        },
                        headers=dapr_hdrs,
                    ).json(),
                    {"status": "DROP"},
                )
                # Out-of-order version gap (RETRY) counts as retried only
                self.assertEqual(
                    client.post(
                        "/events/ledger-entries", json=_cloudevent(ev2), headers=dapr_hdrs
                    ).json(),
                    {"status": "RETRY"},
                )
                after_ignored = client.get("/metrics/live", headers=read_hdrs).json()
                self.assertEqual(after_ignored["checkpoints"]["total_since_start"], 0)
                self.assertEqual(after_ignored["deliveries"]["dropped"]["total_since_start"], 2)
                self.assertEqual(after_ignored["deliveries"]["retried"]["total_since_start"], 1)
                self.assertEqual(after_ignored["deliveries"]["packages"]["total_since_start"], 3)
                self.assertIsNone(after_ignored["latency"]["rolling_avg_ms"])

                # Valid checkpoint write increments writes and records write latency
                self.assertEqual(
                    client.post(
                        "/events/ledger-entries", json=_cloudevent(ev1), headers=dapr_hdrs
                    ).json(),
                    {"status": "SUCCESS"},
                )
                snap_written = client.get("/metrics/live", headers=read_hdrs).json()
                self.assertEqual(snap_written["checkpoints"]["total_since_start"], 1)
                self.assertEqual(snap_written["deliveries"]["writes"]["total_since_start"], 1)
                self.assertTrue(snap_written["deliveries"]["last_write_happened"])
                self.assertEqual(snap_written["latency"]["rolling_window_samples"], 1)
                self.assertGreater(snap_written["latency"]["rolling_avg_ms"], 0.0)
                self.assertEqual(
                    snap_written["latency"]["last_ms"], snap_written["latency"]["worst_ms"]
                )
                self.assertEqual(snap_written["latency"]["worst_at"], "2026-12-22T01:30:00.000Z")
                first_avg = snap_written["latency"]["rolling_avg_ms"]

                # Redelivery (duplicate_accepted) from another source does NOT add write latency
                self.assertEqual(
                    client.post(
                        "/events/ledger-entries",
                        json={
                            "specversion": "1.0",
                            "source": "replay-worker",
                            "data": ev1,
                        },
                        headers=dapr_hdrs,
                    ).json(),
                    {"status": "SUCCESS"},
                )
                # Cursor recovery (recovered_existing_checkpoint) does NOT add write latency
                storage.cursors.clear()
                self.assertEqual(
                    client.post(
                        "/events/ledger-entries",
                        json={
                            "specversion": "1.0",
                            "source": "recovery-worker",
                            "data": ev1,
                        },
                        headers=dapr_hdrs,
                    ).json(),
                    {"status": "SUCCESS"},
                )
                # Head attestation is ignored by live delivery stats
                self.assertEqual(
                    client.post(
                        "/events/ledger-entries",
                        json=_cloudevent(att_ev),
                        headers=dapr_hdrs,
                    ).json(),
                    {"status": "SUCCESS"},
                )

                snap = client.get("/metrics/live", headers=read_hdrs).json()
                self.assertEqual(snap["checkpoints"]["total_since_start"], 1)
                self.assertEqual(snap["deliveries"]["writes"]["total_since_start"], 1)
                self.assertEqual(snap["deliveries"]["duplicates"]["total_since_start"], 2)
                self.assertEqual(snap["deliveries"]["dropped"]["total_since_start"], 2)
                self.assertEqual(snap["deliveries"]["retried"]["total_since_start"], 1)
                self.assertEqual(snap["deliveries"]["packages"]["total_since_start"], 6)
                self.assertEqual(snap["deliveries"]["last_outcome"], "duplicate")
                self.assertFalse(snap["deliveries"]["last_write_happened"])
                self.assertEqual(snap["latency"]["rolling_window_samples"], 1)
                self.assertEqual(snap["latency"]["rolling_avg_ms"], first_avg)

                # Ledger granularity: no stream_key in ledgers, sources attributed accurately
                cfg_ledger = next(
                    item for item in snap["ledgers"] if item["ledger_id"] == "app_config_ledger"
                )
                self.assertNotIn("stream_key", cfg_ledger)
                self.assertEqual(cfg_ledger["total_writes"], 1)
                self.assertEqual(cfg_ledger["total_duplicates"], 2)
                self.assertEqual(cfg_ledger["total_retried"], 1)
                by_src = {s["source"]: s for s in cfg_ledger["sources"]}
                self.assertEqual(by_src["config-ledger"]["writes"], 1)
                self.assertEqual(by_src["config-ledger"]["retried"], 1)
                self.assertEqual(by_src["replay-worker"]["duplicates"], 1)
                self.assertEqual(by_src["recovery-worker"]["duplicates"], 1)

                # Core receiver stays unwrapped on app.state and observed_handler is reused
                self.assertIsInstance(app.state.receiver, CheckpointReceiver)
                self.assertIsInstance(app.state.observed_handler, ObservedBytesHandler)

    def test_f6_env_loaded_allow_unsigned_blocked_in_production_and_warned_in_dev(self) -> None:
        from dapr_ledger.reference.auth import AuthConfig

        with tempfile.TemporaryDirectory() as td:
            pub_path = Path(td) / "k.pub.pem"
            LocalSigner(Path(td) / "k.pem", public_key_export_path=pub_path)
            allowlist_json = json.dumps(
                {"apps": {"app1": {"ledgers": ["orders"], "allow_unsigned": True}}}
            )
            prod_cfg = ReferenceConfig.from_env(
                {
                    "CHECKPOINT_STORAGE_BACKEND": "file",
                    "CHECKPOINT_DIR": str(Path(td) / "cp"),
                    "AUTH_MODE": "easyauth",
                    "APP_API_TOKEN": "prod-tok",
                    "LOCAL_PUBLIC_KEY_PATH": str(pub_path),
                    "ALLOWLIST_JSON": allowlist_json,
                }
            )
            self.assertFalse(hasattr(prod_cfg, "_environ"))
            with self.assertRaisesRegex(ValueError, "allow_unsigned=true"):
                create_app(config=prod_cfg)

            dev_cfg = ReferenceConfig.from_env(
                {
                    "DAPR_LEDGER_INSECURE_DEV": "1",
                    "CHECKPOINT_STORAGE_BACKEND": "memory",
                    "AUTH_MODE": "local",
                    "DEV_JWT_SECRET": "x" * 32,
                    "APP_API_TOKEN": "dev-tok",
                    "LOCAL_PUBLIC_KEY_PATH": str(pub_path),
                    "ALLOWLIST_JSON": allowlist_json,
                    "MAX_GAP_STATES": "77",
                    "GAP_STATE_TTL_SECONDS": "90.0",
                }
            )
            with self.assertLogs("dapr_ledger.reference.app", level="WARNING") as logs:
                dev_app = create_app(config=dev_cfg)
            self.assertTrue(any("allow_unsigned=true" in m for m in logs.output))
            with self.assertNoLogs("dapr_ledger.reference.app", level="WARNING"):
                with TestClient(dev_app) as client:
                    self.assertEqual(client.get("/health").status_code, 200)
                    self.assertEqual(dev_app.state.receiver._incidents.max_gap_states, 77)
                    self.assertEqual(dev_app.state.receiver._incidents.gap_state_ttl_seconds, 90.0)

            # Direct construction without from_env() builds both Authenticator and AllowlistPolicy
            direct_cfg = ReferenceConfig(
                storage_backend="file",
                checkpoint_dir=Path(td) / "cp",
                auth=AuthConfig(mode="easyauth"),
                app_api_token="prod-tok",
                allowlist_json=json.dumps(
                    {"apps": {"app1": {"ledgers": ["orders"], "key_ids": ["k1"]}}}
                ),
            )
            self.assertEqual(direct_cfg.build_authenticator().mode, "easyauth")
            self.assertTrue(direct_cfg.build_policy().is_authorized("app1", "orders", "k1"))

            # Valid prod storage/auth/resolver with missing allowlist fails eagerly in create_app()
            missing_allow_cfg = ReferenceConfig(
                storage_backend="file",
                checkpoint_dir=Path(td) / "cp",
                auth=AuthConfig(mode="easyauth"),
                app_api_token="prod-tok",
                local_public_key_path=pub_path,
            )
            with self.assertRaisesRegex(ValueError, "ALLOWLIST_JSON or ALLOWLIST_PATH"):
                create_app(config=missing_allow_cfg)

            # Production ReferenceConfig.build_policy() rejects hot-reload to unsafe allowlists
            allow_path = Path(td) / "allow.json"
            valid_json = json.dumps({"apps": {"app1": {"ledgers": ["orders"], "key_ids": ["k1"]}}})
            allow_path.write_text(valid_json, encoding="utf-8")
            hot_prod_cfg = ReferenceConfig(
                storage_backend="file",
                checkpoint_dir=Path(td) / "cp",
                auth=AuthConfig(mode="easyauth"),
                app_api_token="prod-tok",
                allowlist_path=allow_path,
                allowlist_reload_interval_seconds=0.0,
            )
            hot_pol = hot_prod_cfg.build_policy()
            allow_path.write_text(allowlist_json, encoding="utf-8")
            self.assertFalse(hot_pol.reload(force=True))
            allow_path.write_text(json.dumps({"allow_all_local": True}), encoding="utf-8")
            self.assertFalse(hot_pol.reload(force=True))

            # AllowlistPolicy.from_source() works directly without touching os.environ
            src_pol = AllowlistPolicy.from_source(allowlist_json=valid_json)
            self.assertTrue(src_pol.is_authorized("app1", "orders", "k1"))

    def test_incidents_filtering_pagination_and_validation(self) -> None:
        from dapr_ledger.models import SecurityIncident
        from dapr_ledger.reference.auth import AuthConfig

        with tempfile.TemporaryDirectory() as td:
            signer = LocalSigner(Path(td) / "k.pem")
            cp_store = InMemoryCheckpointStorage()
            app = create_app(
                storage=cp_store,
                key_resolver=LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem}),
                policy=AllowlistPolicy(
                    AllowlistConfig(
                        apps={"app-a": AppAllowlistEntry(ledgers=["l1"], key_ids=[signer.key_id])}
                    )
                ),
                authenticator=Authenticator(mode="insecure-headers"),
                app_api_token="dev-tok",
                dashboard_enabled=True,
                config=ReferenceConfig(
                    insecure_dev=True,
                    auth=AuthConfig(mode="insecure-headers"),
                    app_api_token="dev-tok",
                ),
            )
            seed = [
                ("inc-1", "2026-12-01T00:00:00Z", "app-a", "l1", "s1", True),
                ("inc-2", "2026-12-02T00:00:00Z", "app-a", "l1", "s2", False),
                ("inc-3", "2026-12-02T00:00:00Z", "app-a", "l2", "s1", True),
                ("inc-4", "2026-12-03T00:00:00Z", "app-b", "l1", "s1", False),
            ]
            for iid, ts, aid, lid, sk, halted in seed:
                asyncio.run(
                    cp_store.put_incident(
                        SecurityIncident(
                            incident_id=iid,
                            detected_at=ts,
                            reason=f"r-{iid}",
                            app_id=aid,
                            ledger_id=lid,
                            stream_key=sk,
                            halted=halted,
                            raw_event={},
                        )
                    )
                )

            hdrs = {"X-Actor": "auditor"}
            with TestClient(app) as client:
                dash = client.get("/dashboard")
                self.assertEqual(dash.status_code, 200)
                for marker in (
                    "incidents-app-filter",
                    "incidents-ledger-filter",
                    "incidents-stream-filter",
                    "incidents-page-info",
                    "incidents-prev-btn",
                    "incidents-next-btn",
                    "state.incidentsPage",
                    "state.overviewIncidents",
                    "state.overviewIncidentsTotal",
                    "Invalid /incidents response",
                    "Invalid /checkpoints response",
                    "ovIncRes.body.detail",
                    "ovStreamsRes.body.detail",
                ):
                    self.assertIn(marker, dash.text)

                r_app = client.get("/incidents", params={"app_id": "app-a"}, headers=hdrs).json()
                self.assertEqual(
                    [i["incident_id"] for i in r_app["items"]], ["inc-3", "inc-2", "inc-1"]
                )
                self.assertEqual(r_app["total"], 3)

                r_ledger = client.get("/incidents", params={"ledger_id": "l2"}, headers=hdrs).json()
                self.assertEqual([i["incident_id"] for i in r_ledger["items"]], ["inc-3"])

                r_stream = client.get(
                    "/incidents", params={"stream_key": "s2"}, headers=hdrs
                ).json()
                self.assertEqual([i["incident_id"] for i in r_stream["items"]], ["inc-2"])

                r_halted = client.get("/incidents", params={"halted": "true"}, headers=hdrs).json()
                self.assertEqual([i["incident_id"] for i in r_halted["items"]], ["inc-3", "inc-1"])

                r_warn = client.get("/incidents", params={"halted": "false"}, headers=hdrs).json()
                self.assertEqual([i["incident_id"] for i in r_warn["items"]], ["inc-4", "inc-2"])

                # Offset pagination
                off = client.get(
                    "/incidents", params={"limit": 2, "offset": 1}, headers=hdrs
                ).json()
                self.assertEqual([i["incident_id"] for i in off["items"]], ["inc-3", "inc-2"])
                self.assertTrue(off["has_more"])
                self.assertEqual(off["offset"], 1)

                # Cursor pagination
                p1 = client.get("/incidents", params={"limit": 2}, headers=hdrs).json()
                self.assertEqual([i["incident_id"] for i in p1["items"]], ["inc-4", "inc-3"])
                self.assertTrue(p1["has_more"])
                p2 = client.get(
                    "/incidents",
                    params={"limit": 2, "cursor": p1["next_cursor"]},
                    headers=hdrs,
                ).json()
                self.assertEqual([i["incident_id"] for i in p2["items"]], ["inc-2", "inc-1"])
                self.assertFalse(p2["has_more"])
                self.assertIsNone(p2["next_cursor"])

                # Validation errors -> HTTP 422
                for bad_params in (
                    {"app_id": "../bad"},
                    {"ledger_id": "system.policy"},
                    {"stream_key": "a/b"},
                    {"cursor": "not-valid!"},
                    {"cursor": p1["next_cursor"], "offset": 1},
                    {"limit": 0},
                    {"limit": 1001},
                    {"offset": -1},
                ):
                    with self.subTest(bad_params=bad_params):
                        self.assertEqual(
                            client.get("/incidents", params=bad_params, headers=hdrs).status_code,
                            422,
                        )

    def test_oidc_auth_mode_validation_roles_and_production_hardening(self) -> None:
        # AuthConfig.from_env defaults and custom values
        jwks_url = "https://idp.example.com:8443/realms/prod/protocol/openid-connect/certs"
        base_env = {
            "AUTH_MODE": "oidc",
            "OIDC_JWKS_URL": f" {jwks_url} ",
            "OIDC_ISSUER": " https://idp.example.com/realms/prod ",
            "OIDC_AUDIENCE": " dapr-ledger-api ",
        }
        cfg_default_claim = AuthConfig.from_env(base_env)
        self.assertEqual(cfg_default_claim.mode, "oidc")
        self.assertEqual(cfg_default_claim.oidc_jwks_url, jwks_url)
        self.assertEqual(cfg_default_claim.oidc_issuer, "https://idp.example.com/realms/prod")
        self.assertEqual(cfg_default_claim.oidc_audience, "dapr-ledger-api")
        self.assertEqual(cfg_default_claim.oidc_roles_claim, "roles")

        cfg_custom_claim = AuthConfig.from_env(
            {**base_env, "OIDC_ROLES_CLAIM": " realm_access.roles "}
        )
        self.assertEqual(cfg_custom_claim.oidc_roles_claim, "realm_access.roles")

        # Missing/blank env vars fail closed with explicit variable names
        for missing_key, env_override in (
            ("OIDC_JWKS_URL", {"OIDC_JWKS_URL": "  "}),
            ("OIDC_ISSUER", {"OIDC_ISSUER": ""}),
            ("OIDC_AUDIENCE", {"OIDC_AUDIENCE": "   "}),
        ):
            with self.subTest(missing_key=missing_key):
                with self.assertRaisesRegex(ValueError, missing_key):
                    AuthConfig.from_env({**base_env, **env_override}).build()

        # Direct Authenticator validation
        with self.assertRaisesRegex(ValueError, "OIDC_AUDIENCE"):
            Authenticator(
                mode="oidc",
                issuer="https://idp.example.com",
                jwks_url="https://idp.example.com/jwks",
            )
        with self.assertRaisesRegex(ValueError, "OIDC_ISSUER"):
            Authenticator(mode="oidc", audience="aud1", jwks_url="https://idp.example.com/jwks")
        with self.assertRaisesRegex(ValueError, "OIDC_JWKS_URL"):
            Authenticator(
                mode="oidc",
                audience="aud1",
                issuer="https://idp.example.com",
                jwks_url="  ",
            )
        with self.assertRaisesRegex(ValueError, "roles_claim"):
            Authenticator(
                mode="oidc",
                audience="aud1",
                issuer="https://idp.example.com",
                jwks_url="https://idp.example.com/jwks",
                roles_claim="   ",
            )
        with self.assertRaisesRegex(ValueError, "oidc"):
            Authenticator(mode="unknown-mode")

        # Strict HTTPS JWKS URL validation
        bad_urls = (
            "http://idp.example.com/jwks",
            "file:///etc/passwd",
            "https:///jwks",
            "https://user:pass@idp.example.com/jwks",
            "https://user@idp.example.com/jwks",
            "https://idp.example.com/jwks#frag",
            "https://idp.example.com/jwks#",
            "https://idp.example.com/jwks keys",
            "https://idp.example.com\\jwks",
            "https://idp.example.com/jwks\x00",
            "https://idp.example.com/jwks\x7f",
            "https://idp.example.com:0/jwks",
            "https://idp.example.com:99999/jwks",
            "https://idp.example.com:abc/jwks",
            "https://[bad/jwks",
            "https://idp.example.com/" + "a" * 2048,
        )
        for bad_url in bad_urls:
            with self.subTest(bad_url=bad_url[:60]):
                with self.assertRaisesRegex(ValueError, "OIDC_JWKS_URL"):
                    Authenticator(
                        mode="oidc",
                        audience="aud1",
                        issuer="https://idp.example.com",
                        jwks_url=bad_url,
                    )

        # Default _CooldownJWKClient wiring (URI, timeout=10, cooldown behavior)
        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ec_priv = ec.generate_private_key(ec.SECP256R1())
        now_tick = [100.0]
        oidc_default = Authenticator(
            mode="oidc",
            jwks_url=jwks_url,
            issuer="https://idp.example.com/realms/prod",
            audience="dapr-ledger-api",
            jwks_refresh_cooldown_seconds=60.0,
            clock=lambda: now_tick[0],
        )
        self.assertIsInstance(oidc_default._jwks_client, _CooldownJWKClient)
        self.assertEqual(oidc_default._jwks_client.uri, jwks_url)
        self.assertEqual(oidc_default._jwks_client.timeout, 10)
        jwk_dict = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(rsa_priv.public_key()))
        jwk_dict["kid"] = "k1"
        with patch.object(
            jwt.PyJWKClient,
            "get_jwk_set",
            return_value=jwt.PyJWKSet.from_dict({"keys": [jwk_dict]}),
        ):
            oidc_default._jwks_client.get_jwk_set(refresh=True)
            now_tick[0] = 110.0
            with self.assertRaisesRegex(jwt.PyJWKClientError, "cooldown"):
                # Clear cache so get_jwk_set(refresh=False) exercises cooldown rejection
                oidc_default._jwks_client.jwk_set_cache = None
                oidc_default._jwks_client.get_jwk_set(refresh=False)

        # Missing _jwks_client reports "OIDC JWKS client"
        oidc_no_jwks = Authenticator(
            mode="oidc",
            issuer="https://idp.example.com/realms/prod",
            audience="dapr-ledger-api",
            jwks_client=SimpleNamespace(),
        )
        oidc_no_jwks._jwks_client = None
        with self.assertRaisesRegex(AuthenticationError, "OIDC JWKS client"):
            oidc_no_jwks.authenticate("tok")

        # Algorithm checks (RS256 & ES256 accepted; HS256 & none rejected; Entra rejects ES256)
        now = datetime.now(UTC)

        class _StaticJwksClient:
            def __init__(self, key: object) -> None:
                self._key = key

            def get_signing_key_from_jwt(self, _token: str) -> SimpleNamespace:
                return SimpleNamespace(key=self._key)

        base_claims = {
            "sub": "user-123",
            "preferred_username": "alice@example.com",
            "aud": "dapr-ledger-api",
            "iss": "https://keycloak.example.com/realms/prod",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=5)).timestamp()),
        }

        # RS256 with Keycloak nested realm_access.roles
        kc_auth = Authenticator(
            mode="oidc",
            issuer="https://keycloak.example.com/realms/prod",
            audience="dapr-ledger-api",
            roles_claim="realm_access.roles",
            jwks_client=_StaticJwksClient(rsa_priv.public_key()),
            trust_easy_auth=True,  # must still be ignored in oidc mode
        )
        rs_tok = jwt.encode(
            {**base_claims, "realm_access": {"roles": ["Reader", "  ", "Auditor"]}},
            rsa_priv,
            algorithm="RS256",
        )
        kc_actor = kc_auth.authenticate_headers({"Authorization": f"Bearer {rs_tok}"})
        self.assertEqual(kc_actor.actor, "alice@example.com")
        self.assertEqual(kc_actor.roles, ("Reader", "Auditor"))

        # Missing Bearer token & X-MS-CLIENT-PRINCIPAL ignored even with trust_easy_auth=True
        principal = _encode_principal(
            {
                "claims": [
                    {"typ": "preferred_username", "val": "spoof@example.com"},
                    {"typ": "roles", "val": "Reader"},
                ]
            }
        )
        with self.assertRaises(AuthenticationError) as no_bearer_ctx:
            kc_auth.authenticate_headers({"X-MS-CLIENT-PRINCIPAL": principal})
        self.assertEqual(no_bearer_ctx.exception.www_authenticate, "Bearer")

        # ES256 accepted in oidc mode (and rejected in entra mode)
        es_tok = jwt.encode(
            {
                **base_claims,
                "iss": "https://auth.okta.example.com/oauth2/default",
                "groups": ["ops"],
            },
            ec_priv,
            algorithm="ES256",
        )
        okta_auth = Authenticator(
            mode="oidc",
            issuer="https://auth.okta.example.com/oauth2/default",
            audience="dapr-ledger-api",
            roles_claim="groups",
            jwks_client=_StaticJwksClient(ec_priv.public_key()),
        )
        self.assertEqual(okta_auth.authenticate(es_tok).roles, ("ops",))

        entra_auth = Authenticator(
            mode="entra",
            tenant_id="tenant-1",
            audience="dapr-ledger-api",
            jwks_client=_StaticJwksClient(ec_priv.public_key()),
        )
        with self.assertRaisesRegex(AuthenticationError, "Unsupported JWT algorithm"):
            entra_auth.authenticate(es_tok)

        # Incompatible token alg vs JWKS key type returns 401 (never HTTP 500)
        from cryptography.hazmat.primitives.asymmetric import ed25519

        ed_priv = ed25519.Ed25519PrivateKey.generate()
        ed_tok = jwt.encode(
            {**base_claims, "iss": "https://auth.okta.example.com/oauth2/default"},
            ed_priv,
            algorithm="EdDSA",
        )
        for mismatch_auth, mismatch_tok in (
            (
                Authenticator(
                    mode="oidc",
                    issuer="https://auth.okta.example.com/oauth2/default",
                    audience="dapr-ledger-api",
                    jwks_client=_StaticJwksClient(rsa_priv.public_key()),
                ),
                es_tok,
            ),
            (
                Authenticator(
                    mode="oidc",
                    issuer="https://auth.okta.example.com/oauth2/default",
                    audience="dapr-ledger-api",
                    jwks_client=_StaticJwksClient(ec_priv.public_key()),
                ),
                rs_tok,
            ),
            (
                Authenticator(
                    mode="oidc",
                    issuer="https://auth.okta.example.com/oauth2/default",
                    audience="dapr-ledger-api",
                    jwks_client=_StaticJwksClient(rsa_priv.public_key()),
                ),
                ed_tok,
            ),
        ):
            with self.assertRaisesRegex(AuthenticationError, "does not match signing key type"):
                mismatch_auth.authenticate(mismatch_tok)

        with patch.dict(os.environ, {"DAPR_LEDGER_INSECURE_DEV": "1"}):
            mismatch_app = create_app(
                storage=InMemoryCheckpointStorage(),
                key_resolver=LocalPemKeyResolver(inline_pems={}),
                policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
                app_api_token="test-oidc-token",
                authenticator=Authenticator(
                    mode="oidc",
                    issuer="https://auth.okta.example.com/oauth2/default",
                    audience="dapr-ledger-api",
                    jwks_client=_StaticJwksClient(rsa_priv.public_key()),
                ),
            )
        with TestClient(mismatch_app) as mclient:
            mresp = mclient.get("/metrics", headers={"Authorization": f"Bearer {es_tok}"})
            self.assertEqual(mresp.status_code, 401)

        # HS256 and alg=none rejected
        hs_tok = jwt.encode(base_claims, "shared-secret-value-at-least-32-bytes", algorithm="HS256")
        with self.assertRaisesRegex(AuthenticationError, "Unsupported JWT algorithm"):
            kc_auth.authenticate(hs_tok)

        b64_hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
        b64_pay = base64.urlsafe_b64encode(json.dumps(base_claims).encode()).rstrip(b"=").decode()
        with self.assertRaisesRegex(AuthenticationError, "Unsupported JWT algorithm"):
            kc_auth.authenticate(f"{b64_hdr}.{b64_pay}.")

        # Missing exp, wrong audience, wrong issuer rejected
        no_exp = {k: v for k, v in base_claims.items() if k != "exp"}
        for bad_claims in (
            no_exp,
            {**base_claims, "aud": "other-api"},
            {**base_claims, "iss": "https://evil.example.com"},
        ):
            bad_tok = jwt.encode(bad_claims, rsa_priv, algorithm="RS256")
            with self.assertRaises(AuthenticationError) as bad_ctx:
                kc_auth.authenticate(bad_tok)
            self.assertEqual(bad_ctx.exception.www_authenticate, "Bearer")

        # Role extraction across IdP claim shapes
        role_cases: list[tuple[str, dict[str, object], tuple[str, ...]]] = [
            ("roles", {"roles": ["Reader"]}, ("Reader",)),
            ("groups", {"groups": ["okta-admin", "reader"]}, ("okta-admin", "reader")),
            ("cognito:groups", {"cognito:groups": ["LedgerReaders"]}, ("LedgerReaders",)),
            (
                "https://example.com/roles",
                {"https://example.com/roles": ["auth0-reader"]},
                ("auth0-reader",),
            ),
            (
                "realm_access.roles",
                {"realm_access": {"roles": ["kc-reader"]}},
                ("kc-reader",),
            ),
            (
                "resource_access.app.roles",
                {"resource_access": {"app": {"roles": ["app-reader"]}}},
                ("app-reader",),
            ),
            ("realm_access.missing.roles", {"realm_access": {}}, ()),
            ("realm_access.roles", {"realm_access": "not-a-mapping"}, ()),
            ("roles", {"roles": "Reader Auditor"}, ("Reader", "Auditor")),
            ("roles", {"roles": 42}, ()),
            ("groups", {"roles": ["Reader"]}, ()),
        ]
        for claim_path, extra_claims, expected_roles in role_cases:
            with self.subTest(claim_path=claim_path, extra_claims=extra_claims):
                auth_case = Authenticator(
                    mode="oidc",
                    issuer=base_claims["iss"],
                    audience=base_claims["aud"],
                    roles_claim=claim_path,
                    jwks_client=_StaticJwksClient(rsa_priv.public_key()),
                )
                tok = jwt.encode({**base_claims, **extra_claims}, rsa_priv, algorithm="RS256")
                self.assertEqual(auth_case.authenticate(tok).roles, expected_roles)

        # Production hardening: insecure_settings mentions oidc; create_app accepts AUTH_MODE=oidc
        with self.assertRaisesRegex(ValueError, r"use entra, oidc, or easyauth"):
            create_app(config=ReferenceConfig.from_env({"APP_API_TOKEN": "app-secret"}))

        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "local.pub.pem"
            signer = LocalSigner(Path(tmp) / "local.pem", public_key_export_path=pub_path)
            kc_jwks_url = "https://keycloak.example.com/realms/prod/protocol/openid-connect/certs"
            prod_env = {
                "CHECKPOINT_STORAGE_BACKEND": "file",
                "CHECKPOINT_DIR": str(Path(tmp) / "cp-store"),
                "AUTH_MODE": "oidc",
                "OIDC_JWKS_URL": kc_jwks_url,
                "OIDC_ISSUER": "https://keycloak.example.com/realms/prod",
                "OIDC_AUDIENCE": "dapr-ledger-api",
                "OIDC_ROLES_CLAIM": "realm_access.roles",
                "APP_API_TOKEN": "prod-app-secret",
                "READ_ROLE": "Checkpoint.Reader",
                "ALLOWLIST_JSON": json.dumps(
                    {
                        "apps": {
                            "config-ledger": {
                                "ledgers": ["app_config_ledger"],
                                "key_ids": [signer.key_id],
                            }
                        }
                    }
                ),
            }
            prod_cfg = ReferenceConfig.from_env(prod_env)
            built_auth = prod_cfg.build_authenticator()
            self.assertEqual(built_auth.mode, "oidc")
            built_auth._jwks_client = _StaticJwksClient(rsa_priv.public_key())

            app = create_app(
                key_resolver=LocalPemKeyResolver(key_path=pub_path),
                authenticator=built_auth,
                config=prod_cfg,
            )
            reader_tok = jwt.encode(
                {**base_claims, "realm_access": {"roles": ["Checkpoint.Reader"]}},
                rsa_priv,
                algorithm="RS256",
            )
            no_role_tok = jwt.encode(
                {**base_claims, "realm_access": {"roles": ["Other"]}},
                rsa_priv,
                algorithm="RS256",
            )
            with TestClient(app) as client:
                self.assertEqual(
                    client.get(
                        "/metrics", headers={"X-MS-CLIENT-PRINCIPAL": principal}
                    ).status_code,
                    401,
                )
                self.assertEqual(
                    client.get(
                        "/metrics", headers={"Authorization": f"Bearer {no_role_tok}"}
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.get(
                        "/incidents", headers={"Authorization": f"Bearer {no_role_tok}"}
                    ).status_code,
                    403,
                )
                self.assertEqual(
                    client.get(
                        "/metrics", headers={"Authorization": f"Bearer {reader_tok}"}
                    ).status_code,
                    200,
                )
                self.assertEqual(
                    client.get(
                        "/incidents", headers={"Authorization": f"Bearer {reader_tok}"}
                    ).status_code,
                    200,
                )


if __name__ == "__main__":
    unittest.main()
