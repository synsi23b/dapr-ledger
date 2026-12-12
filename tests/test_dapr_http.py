from __future__ import annotations

import json
import os
import sys
import tempfile
import types
import unittest
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import dapr_ledger  # noqa: E402
from dapr_ledger import (  # noqa: E402
    AllowlistConfig,
    AllowlistPolicy,
    CheckpointReceiver,
    DaprEventPublisher,
    DaprStateCheckpointStorage,
    DaprStateLedgerStorage,
    InMemoryLedgerStorage,
    LocalPemKeyResolver,
    LocalSigner,
)


@contextmanager
def _stub_otel(traceparent: str, tracestate: str | None = None):
    otel_mod = types.ModuleType("opentelemetry")
    prop_mod = types.ModuleType("opentelemetry.propagate")

    def inject(carrier: dict[str, str]) -> None:
        carrier["traceparent"] = traceparent
        if tracestate is not None:
            carrier["tracestate"] = tracestate

    prop_mod.inject = inject  # type: ignore[attr-defined]
    otel_mod.propagate = prop_mod  # type: ignore[attr-defined]

    saved = {
        name: sys.modules.get(name)
        for name in ("opentelemetry", "opentelemetry.propagate")
    }
    sys.modules["opentelemetry"] = otel_mod
    sys.modules["opentelemetry.propagate"] = prop_mod
    try:
        yield
    finally:
        for name, prev in saved.items():
            if prev is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = prev


class TestDaprHttpFeatures(unittest.IsolatedAsyncioTestCase):
    def tearDown(self) -> None:
        dapr_ledger.reset()

    async def _make_sample_event(self, tmp: str):
        pub_path = Path(tmp) / "pub.pem"
        signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub_path)
        events = []

        class _Capture:
            async def publish(self, topic: str, event: Any) -> None:
                events.append(event)

        dapr_ledger.configure(
            app_id="orders-svc",
            storage=InMemoryLedgerStorage(),
            signer=signer,
            publisher=_Capture(),
        )
        ledger = dapr_ledger.get_ledger("orders")
        await ledger.append("ord-1", {"total": 12}, actor="alice", notes="init")
        dapr_ledger.reset()
        return events[0], pub_path

    async def test_publisher_token_precedence_and_trace_headers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            event, _ = await self._make_sample_event(tmp)
            seen: list[tuple[str, dict[str, str], dict[str, Any]]] = []

            async def handler(request: httpx.Request) -> httpx.Response:
                seen.append(
                    (
                        str(request.url),
                        {k.lower(): v for k, v in request.headers.items()},
                        json.loads(request.content.decode("utf-8")),
                    )
                )
                return httpx.Response(204)

            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                # Explicit api_token
                pub1 = DaprEventPublisher(
                    "http://dapr:3500/",
                    pubsub_name="my-pubsub",
                    api_token="explicit-token",
                    client=client,
                )
                await pub1.publish("ledger-entries", event)
                await pub1.close()
                self.assertFalse(client.is_closed)

                # DAPR_API_TOKEN env fallback + W3C trace headers
                with patch.dict(os.environ, {"DAPR_API_TOKEN": "env-token"}):
                    with _stub_otel(
                        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                        "rojo=00f067aa0ba902b7",
                    ):
                        pub2 = DaprEventPublisher("http://dapr:3500", client=client)
                        await pub2.publish("ledger-entries", event)

                    # Explicit "" disables env fallback
                    pub3 = DaprEventPublisher("http://dapr:3500", api_token="", client=client)
                    await pub3.publish("ledger-entries", event)

            self.assertEqual(seen[0][0], "http://dapr:3500/v1.0/publish/my-pubsub/ledger-entries")
            self.assertEqual(seen[0][1]["dapr-api-token"], "explicit-token")
            self.assertEqual(seen[0][2]["event_id"], event.event_id)

            self.assertEqual(seen[1][1]["dapr-api-token"], "env-token")
            self.assertEqual(
                seen[1][1]["traceparent"],
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            )
            self.assertEqual(seen[1][1]["tracestate"], "rojo=00f067aa0ba902b7")

            self.assertNotIn("dapr-api-token", seen[2][1])

    async def test_publisher_pooled_client_reuse_and_close(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            event, _ = await self._make_sample_event(tmp)
            created_clients: list[httpx.AsyncClient] = []
            real_async_client = httpx.AsyncClient

            class _FakeClient(real_async_client):
                def __init__(self, *args: Any, **kwargs: Any) -> None:
                    kwargs["transport"] = httpx.MockTransport(
                        lambda _req: httpx.Response(204)
                    )
                    super().__init__(*args, **kwargs)
                    created_clients.append(self)

            with patch("dapr_ledger._dapr_http.httpx.AsyncClient", _FakeClient):
                pub = DaprEventPublisher("http://dapr:3500")
                await pub.publish("ledger-entries", event)
                await pub.publish("ledger-entries", event)
                self.assertEqual(len(created_clients), 1)
                self.assertFalse(created_clients[0].is_closed)
                await pub.close()
                self.assertTrue(created_clients[0].is_closed)

    async def test_state_storages_forward_token_trace_and_pool_client(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            event, pub_path = await self._make_sample_event(tmp)
            recorded_headers: list[tuple[str, str, dict[str, str]]] = []
            state_items: dict[str, tuple[Any, int]] = {}

            async def state_handler(request: httpx.Request) -> httpx.Response:
                recorded_headers.append(
                    (
                        request.method,
                        request.url.path,
                        {k.lower(): v for k, v in request.headers.items()},
                    )
                )
                prefix = "/v1.0/state/statestore"
                tail = request.url.path[len(prefix) :]
                if request.method == "GET" and tail.startswith("/"):
                    key = tail[1:]
                    if key not in state_items:
                        return httpx.Response(204)
                    val, ver = state_items[key]
                    return httpx.Response(200, json=val, headers={"ETag": str(ver)})
                if request.method == "POST" and tail == "":
                    for item in json.loads(request.content.decode("utf-8")):
                        cur = state_items.get(item["key"])
                        state_items[item["key"]] = (item["value"], (cur[1] + 1) if cur else 1)
                    return httpx.Response(204)
                if request.method == "POST" and tail == "/transaction":
                    for op in json.loads(request.content.decode("utf-8")).get("operations", []):
                        req = op["request"]
                        cur = state_items.get(req["key"])
                        state_items[req["key"]] = (req["value"], (cur[1] + 1) if cur else 1)
                    return httpx.Response(204)
                if request.method == "POST" and tail == "/bulk":
                    res = []
                    for key in json.loads(request.content.decode("utf-8")).get("keys", []):
                        if key in state_items:
                            val, ver = state_items[key]
                            res.append({"key": key, "data": val, "etag": str(ver)})
                    return httpx.Response(200, json=res)
                return httpx.Response(404)

            created_clients: list[httpx.AsyncClient] = []
            real_async_client = httpx.AsyncClient

            class _PooledFakeClient(real_async_client):
                def __init__(self, *args: Any, **kwargs: Any) -> None:
                    kwargs["transport"] = httpx.MockTransport(state_handler)
                    super().__init__(*args, **kwargs)
                    created_clients.append(self)

            with patch("dapr_ledger._dapr_http.httpx.AsyncClient", _PooledFakeClient):
                with _stub_otel("00-11111111111111111111111111111111-2222222222222222-01"):
                    async with DaprStateLedgerStorage(
                        "statestore",
                        api_token="state-secret",
                    ) as ledger_storage:
                        signer = LocalSigner(Path(tmp) / "s.pem")

                        class _NoopPub:
                            async def publish(self, topic: str, ev: Any) -> None:
                                return None

                        dapr_ledger.configure(
                            app_id="orders-svc",
                            storage=ledger_storage,
                            signer=signer,
                            publisher=_NoopPub(),
                        )
                        ledger = dapr_ledger.get_ledger("orders")
                        await ledger.append("ord-1", {"x": 1}, actor="alice", notes="v1")
                        await ledger.get_history("ord-1")
                        # Only one pooled client created for GET, POST /transaction, POST save, POST /bulk
                        self.assertEqual(len(created_clients), 1)
                        self.assertFalse(created_clients[0].is_closed)

                    # Exiting async with closes the owned pooled client
                    self.assertTrue(created_clients[0].is_closed)

                    async with DaprStateCheckpointStorage(
                        "statestore",
                        api_token="cp-secret",
                    ) as cp_storage:
                        receiver = CheckpointReceiver(
                            storage=cp_storage,
                            key_resolver=LocalPemKeyResolver(key_path=pub_path),
                            policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
                        )
                        res = await receiver.handle_event(event.model_dump(mode="json"))
                        self.assertEqual(res.action, "SUCCESS")
                        await receiver.list_incidents()
                        self.assertEqual(len(created_clients), 2)
                        self.assertFalse(created_clients[1].is_closed)

                    self.assertTrue(created_clients[1].is_closed)

            # Injected client is NOT closed by storage.close()
            async with httpx.AsyncClient(transport=httpx.MockTransport(state_handler)) as ext_client:
                ext_storage = DaprStateLedgerStorage("statestore", client=ext_client)
                await ext_storage.close()
                self.assertFalse(ext_client.is_closed)

            methods_seen = {m for m, _, _ in recorded_headers}
            paths_seen = {p for _, p, _ in recorded_headers}
            self.assertIn("GET", methods_seen)
            self.assertIn("POST", methods_seen)
            self.assertIn("/v1.0/state/statestore/transaction", paths_seen)
            self.assertIn("/v1.0/state/statestore/bulk", paths_seen)
            self.assertIn("/v1.0/state/statestore", paths_seen)
            for _, _, hdrs in recorded_headers:
                self.assertIn("dapr-api-token", hdrs)
                self.assertEqual(
                    hdrs["traceparent"],
                    "00-11111111111111111111111111111111-2222222222222222-01",
                )

    async def test_registry_configure_dapr_api_token_and_close(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            seen_tokens: list[str | None] = []
            created_clients: list[httpx.AsyncClient] = []
            real_async_client = httpx.AsyncClient

            def handler(request: httpx.Request) -> httpx.Response:
                seen_tokens.append(request.headers.get("dapr-api-token"))
                return httpx.Response(204)

            class _PooledFakeClient(real_async_client):
                def __init__(self, *args: Any, **kwargs: Any) -> None:
                    kwargs["transport"] = httpx.MockTransport(handler)
                    super().__init__(*args, **kwargs)
                    created_clients.append(self)

            closed_storage = False

            class _CloseableStorage(InMemoryLedgerStorage):
                async def close(self) -> None:
                    nonlocal closed_storage
                    closed_storage = True

            with patch("dapr_ledger._dapr_http.httpx.AsyncClient", _PooledFakeClient):
                signer = LocalSigner(Path(tmp) / "reg.pem")
                dapr_ledger.configure(
                    app_id="cfg-svc",
                    storage=_CloseableStorage(),
                    signer=signer,
                    dapr_http_url="http://dapr:3500",
                    dapr_api_token="reg-token",
                )
                ledger = dapr_ledger.get_ledger("cfg")
                await ledger.append("s1", {"k": 1}, actor="alice", notes="v1")
                self.assertEqual(seen_tokens, ["reg-token"])
                self.assertEqual(len(created_clients), 1)
                self.assertFalse(created_clients[0].is_closed)

                await dapr_ledger.close()
                self.assertTrue(created_clients[0].is_closed)
                self.assertTrue(closed_storage)

            with self.assertRaises(dapr_ledger.LedgerNotConfiguredError):
                dapr_ledger.get_ledger("cfg")


if __name__ == "__main__":
    unittest.main()
