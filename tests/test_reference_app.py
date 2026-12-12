from __future__ import annotations

import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import jwt
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    AllowlistConfig,
    AllowlistPolicy,
    InMemoryCheckpointStorage,
    InMemoryLedgerStorage,
    LedgerEntryAppendedEvent,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.reference.app import create_app  # noqa: E402
from dapr_ledger.reference.auth import Authenticator  # noqa: E402


class _CapturingPublisher:
    def __init__(self) -> None:
        self.events: list[LedgerEntryAppendedEvent] = []

    async def publish(self, topic: str, event: LedgerEntryAppendedEvent) -> None:
        self.events.append(event)


class TestReferenceFastApiApp(unittest.TestCase):
    def tearDown(self) -> None:
        dapr_ledger.reset()

    def test_reference_server_routes_and_auth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "local.pub.pem"
            signer = LocalSigner(Path(tmp) / "local.pem", public_key_export_path=pub_path)
            pub = _CapturingPublisher()
            dapr_ledger.configure(
                app_id="config-ledger",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )

            import asyncio

            asyncio.run(
                dapr_ledger.get_ledger("app_config_ledger").append(
                    "rate-limits", {"rps": 100}, actor="alice@example.com", notes="init"
                )
            )
            ev1 = pub.events[0].model_dump(mode="json")

            secret = "test-secret-key-at-least-32-bytes!!"
            app = create_app(
                storage=InMemoryCheckpointStorage(),
                key_resolver=LocalPemKeyResolver(key_path=pub_path),
                policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
                authenticator=Authenticator(mode="local", dev_secret=secret),
            )

            now = datetime.now(timezone.utc)
            token = jwt.encode(
                {
                    "sub": "auditor@example.com",
                    "preferred_username": "auditor@example.com",
                    "aud": "hello-dapr-backend",
                    "iss": "https://dev-local-issuer",
                    "iat": int(now.timestamp()),
                    "exp": int((now + timedelta(minutes=5)).timestamp()),
                },
                secret,
                algorithm="HS256",
            )

            with TestClient(app) as client:
                self.assertEqual(client.get("/health").status_code, 200)
                sub = client.get("/dapr/subscribe")
                self.assertEqual(sub.status_code, 200)
                self.assertEqual(sub.json()[0]["topic"], "ledger-entries")

                self.assertEqual(client.get("/metrics").status_code, 401)

                r = client.post("/events/ledger-entries", json={"data": ev1})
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

    def test_app_api_token_enforced_on_dapr_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pub_path = Path(tmp) / "local.pub.pem"
            signer = LocalSigner(Path(tmp) / "local.pem", public_key_export_path=pub_path)
            pub = _CapturingPublisher()
            dapr_ledger.configure(
                app_id="config-ledger",
                storage=InMemoryLedgerStorage(),
                signer=signer,
                publisher=pub,
            )

            import asyncio

            asyncio.run(
                dapr_ledger.get_ledger("app_config_ledger").append(
                    "rate-limits", {"rps": 100}, actor="alice@example.com", notes="init"
                )
            )
            ev1 = pub.events[0].model_dump(mode="json")

            with patch.dict(os.environ, {"APP_API_TOKEN": "env-app-secret"}):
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
                    client.post("/events/ledger-entries", json={"data": ev1}).status_code,
                    401,
                )

                good = {"dapr-api-token": "env-app-secret"}
                self.assertEqual(client.get("/dapr/subscribe", headers=good).status_code, 200)
                res = client.post("/events/ledger-entries", json={"data": ev1}, headers=good)
                self.assertEqual(res.status_code, 200)
                self.assertEqual(res.json(), {"status": "SUCCESS"})

            # Explicit app_api_token overrides env var
            with patch.dict(os.environ, {"APP_API_TOKEN": "env-app-secret"}):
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


if __name__ == "__main__":
    unittest.main()
