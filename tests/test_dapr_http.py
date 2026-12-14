from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

import httpx2

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from _fake_dapr import FakeDaprSidecar  # noqa: E402

import dapr_ledger  # noqa: E402
import dapr_ledger.registry as registry  # noqa: E402
from dapr_ledger import (  # noqa: E402
    AllowlistPolicy,
    CheckpointReceiver,
    DaprEventPublisher,
    DaprStateCheckpointStorage,
    DaprStateLedgerStorage,
    LedgerRuntime,
    LocalPemKeyResolver,
    LocalSigner,
    NullPublisher,
)
from dapr_ledger._dapr_http import (  # noqa: E402
    DaprHttpClient,
    inject_trace_headers,
    resolve_dapr_http_url,
)
from dapr_ledger.errors import PreconditionFailedError, StorageUnavailableError  # noqa: E402
from dapr_ledger.models import AllowlistConfig  # noqa: E402
from dapr_ledger.testing import InMemoryEventPublisher, InMemoryLedgerStorage  # noqa: E402


class TestDaprHttpFeatures(unittest.IsolatedAsyncioTestCase):
    def tearDown(self) -> None:
        dapr_ledger.reset()

    async def _make_sample_event(self, tmp: str):
        pub_path = Path(tmp) / "pub.pem"
        signer = LocalSigner(Path(tmp) / "priv.pem", public_key_export_path=pub_path)
        pub = InMemoryEventPublisher()
        runtime = LedgerRuntime.create(
            app_id="orders-svc",
            storage=InMemoryLedgerStorage(),
            signer=signer,
            publisher=pub,
        )
        ledger = runtime.get_ledger("orders", stream_key="stream_key")
        await ledger.append({"total": 12}, actor="alice", notes="init", stream_key="ord-1")
        return pub.events[0], pub_path

    async def test_publisher_token_precedence_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            event, _ = await self._make_sample_event(tmp)
            sidecar = FakeDaprSidecar()

            async with sidecar.client() as ext_client:
                with self.assertRaises(ValueError):
                    DaprEventPublisher(client=ext_client, transport=sidecar.transport())

                # Explicit api_token
                pub1 = DaprEventPublisher(
                    "http://dapr:3500/",
                    pubsub_name="my-pubsub",
                    api_token="explicit-token",
                    client=ext_client,
                )
                await pub1.publish("ledger-entries", event)
                await pub1.close()
                self.assertFalse(ext_client.is_closed)

                # DAPR_API_TOKEN env fallback
                with patch.dict(os.environ, {"DAPR_API_TOKEN": "env-token"}):
                    pub2 = DaprEventPublisher("http://dapr:3500", client=ext_client)
                    await pub2.publish("ledger-entries", event)

                    # Explicit "" disables env fallback
                    pub3 = DaprEventPublisher("http://dapr:3500", api_token="", client=ext_client)
                    await pub3.publish("ledger-entries", event)

            self.assertEqual(
                sidecar.requests[0][1],
                "http://dapr:3500/v1.0/publish/my-pubsub/ledger-entries",
            )
            self.assertEqual(sidecar.requests[0][2]["dapr-api-token"], "explicit-token")
            self.assertEqual(sidecar.requests[0][3]["event_id"], event.event_id)

            self.assertEqual(sidecar.requests[1][2]["dapr-api-token"], "env-token")
            self.assertNotIn("dapr-api-token", sidecar.requests[2][2])

    async def test_trace_injector_hook_and_pooled_client_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            event, _ = await self._make_sample_event(tmp)
            sidecar = FakeDaprSidecar()

            def inject_w3c(headers: dict[str, str]) -> None:
                headers["traceparent"] = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
                headers["tracestate"] = "rojo=00f067aa0ba902b7"

            http = DaprHttpClient(
                dapr_http_url="http://dapr:3500",
                api_token="tok",
                transport=sidecar.transport(),
                trace_injector=inject_w3c,
            )
            c1 = http.get_client()
            await http.publish("pubsub", "ledger-entries", event.model_dump(mode="json"))
            c2 = http.get_client()
            await http.publish("pubsub", "ledger-entries", event.model_dump(mode="json"))
            self.assertIs(c1, c2)
            self.assertEqual(sidecar.aclose_count, 0)
            await http.close()
            self.assertTrue(c1.is_closed)
            self.assertEqual(sidecar.aclose_count, 1)

            for _, _, hdrs, _ in sidecar.requests:
                self.assertEqual(hdrs["dapr-api-token"], "tok")
                self.assertEqual(
                    hdrs["traceparent"],
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                )
                self.assertEqual(hdrs["tracestate"], "rojo=00f067aa0ba902b7")

            # Clean no-op when opentelemetry is absent
            plain = DaprHttpClient(dapr_http_url="http://dapr:3500")
            self.assertEqual(plain.build_headers(), {})

    async def test_state_storages_pool_headers_and_uniform_error_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            event, pub_path = await self._make_sample_event(tmp)
            sidecar = FakeDaprSidecar()

            async with DaprStateLedgerStorage(
                "statestore",
                api_token="state-secret",
                transport=sidecar.transport(),
            ) as ledger_storage:
                signer = LocalSigner(Path(tmp) / "s.pem")
                dapr_ledger.configure(
                    app_id="orders-svc",
                    storage=ledger_storage,
                    signer=signer,
                    publisher=NullPublisher(),
                    background_worker=False,
                )
                ledger = dapr_ledger.get_ledger("orders", stream_key="stream_key")
                await ledger.append({"x": 1}, actor="alice", notes="v1", stream_key="ord-1")
                await ledger.get_history("ord-1")
                self.assertEqual(sidecar.aclose_count, 0)

                # Uniform StorageUnavailableError on HTTP 503 for ledger storage too
                sidecar.fail_next_status = 503
                with self.assertRaises(StorageUnavailableError):
                    await ledger.get_latest("ord-1")

            self.assertEqual(sidecar.aclose_count, 1)

            async with DaprStateCheckpointStorage(
                "statestore",
                api_token="cp-secret",
                transport=sidecar.transport(),
            ) as cp_storage:
                receiver = CheckpointReceiver(
                    storage=cp_storage,
                    key_resolver=LocalPemKeyResolver(key_path=pub_path),
                    policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
                )
                res = await receiver.handle_event(event.model_dump(mode="json"))
                self.assertEqual(res.action, "SUCCESS")
                await receiver.list_incidents()

                sidecar.fail_next_status = 503
                with self.assertRaises(StorageUnavailableError):
                    await cp_storage.get_checkpoint("orders-svc", "orders", "ord-1", 1)

            self.assertEqual(sidecar.aclose_count, 2)

            # Injected client is NOT closed by storage.close()
            async with sidecar.client() as ext_client:
                ext_storage = DaprStateLedgerStorage("statestore", client=ext_client)
                await ext_storage.close()
                self.assertFalse(ext_client.is_closed)

            methods_seen = {m for m, _, _, _ in sidecar.requests}
            paths_seen = {httpx2.URL(u).path for _, u, _, _ in sidecar.requests}
            self.assertIn("GET", methods_seen)
            self.assertIn("POST", methods_seen)
            self.assertIn("/v1.0/state/statestore/transaction", paths_seen)
            self.assertIn("/v1.0/state/statestore/bulk", paths_seen)
            self.assertIn("/v1.0/state/statestore", paths_seen)
            for _, _, hdrs, _ in sidecar.requests:
                self.assertIn("dapr-api-token", hdrs)

    async def test_registry_configure_dapr_api_token_and_close(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sidecar = FakeDaprSidecar()
            closed_storage = False

            class _CloseableStorage(InMemoryLedgerStorage):
                async def close(self) -> None:
                    nonlocal closed_storage
                    closed_storage = True

            signer = LocalSigner(Path(tmp) / "reg.pem")

            # Verify configure(..., dapr_api_token=...) owns & closes its default publisher only
            dapr_ledger.configure(
                app_id="cfg-svc",
                storage=_CloseableStorage(),
                signer=signer,
                dapr_http_url="http://dapr:3500",
                dapr_api_token="reg-token",
                background_worker=False,
            )
            cfg = registry._default_runtime._config
            assert cfg is not None
            self.assertTrue(cfg.owns_publisher)
            self.assertIsInstance(cfg.publisher, DaprEventPublisher)
            self.assertEqual(cfg.publisher.api_token, "reg-token")
            owned_http_client = cfg.publisher._http.get_client()
            await dapr_ledger.close()
            self.assertTrue(owned_http_client.is_closed)
            self.assertFalse(closed_storage)

            # Caller-injected publisher and storage are NOT closed by dapr_ledger.close()
            closed_storage = False
            pub = DaprEventPublisher(
                "http://dapr:3500",
                api_token="reg-token",
                transport=sidecar.transport(),
            )
            dapr_ledger.configure(
                app_id="cfg-svc",
                storage=_CloseableStorage(),
                signer=signer,
                publisher=pub,
                background_worker=False,
            )
            ledger = dapr_ledger.get_ledger("cfg", stream_key="stream_key")
            entry = await ledger.append({"k": 1}, actor="alice", notes="v1", stream_key="s1")
            self.assertEqual(entry.version, 1)
            self.assertEqual(len(sidecar.published), 1)
            self.assertEqual(sidecar.requests[0][2]["dapr-api-token"], "reg-token")
            self.assertEqual(sidecar.aclose_count, 0)

            await dapr_ledger.close()
            self.assertEqual(sidecar.aclose_count, 0)
            self.assertFalse(closed_storage)
            await pub.close()
            self.assertEqual(sidecar.aclose_count, 1)

            with self.assertRaises(dapr_ledger.LedgerNotConfiguredError):
                dapr_ledger.get_ledger("cfg", stream_key="stream_key")

    async def test_state_http_500_conflict_mapping(self) -> None:
        responses: list[httpx2.Response] = [
            httpx2.Response(
                500,
                json={
                    "errorCode": "ERR_STATE_TRANSACTION",
                    "message": (
                        "error while executing state transaction: "
                        "possible etag mismatch. error from state store"
                    ),
                },
            ),
            httpx2.Response(
                500,
                json={
                    "errorCode": "ERR_STATE_SAVE",
                    "message": "failed saving state in state store statestore: no item was updated",
                },
            ),
            httpx2.Response(
                500,
                json={
                    "errorCode": "ERR_STATE_TRANSACTION",
                    "message": "connection refused",
                },
            ),
            httpx2.Response(500, json={"message": "etag mismatch"}),
            httpx2.Response(500, json={"message": "no item was updated"}),
        ]

        def _handler(_request: httpx2.Request) -> httpx2.Response:
            return responses.pop(0)

        http = DaprHttpClient(
            dapr_http_url="http://dapr:3500",
            transport=httpx2.MockTransport(_handler),
        )
        try:
            with self.assertRaises(PreconditionFailedError):
                await http.state_transaction("statestore", [{"operation": "upsert"}])
            with self.assertRaises(PreconditionFailedError):
                await http.state_save("statestore", [{"key": "k", "value": 1}])
            with self.assertRaises(StorageUnavailableError):
                await http.state_transaction("statestore", [{"operation": "upsert"}])
            with self.assertRaises(StorageUnavailableError):
                await http.state_get("statestore", "k")
            with self.assertRaises(StorageUnavailableError):
                await http.state_bulk_get("statestore", ["k"])
        finally:
            await http.close()

    async def test_http_env_otel_and_state_error_edge_cases(self) -> None:
        with patch.dict(os.environ, {"DAPR_HTTP_URL": "http://127.0.0.1:3599/"}):
            self.assertEqual(resolve_dapr_http_url(None), "http://127.0.0.1:3599")

        # inject_trace_headers with opentelemetry absent and with failing propagate.inject
        hdrs: dict[str, str] = {}
        with patch.dict(sys.modules):
            sys.modules.pop("opentelemetry", None)
            sys.modules.pop("opentelemetry.propagate", None)
            inject_trace_headers(hdrs)
        self.assertEqual(hdrs, {})

        fake_otel = ModuleType("opentelemetry")
        fake_prop = ModuleType("opentelemetry.propagate")

        def _boom_inject(_carrier: dict[str, str]) -> None:
            raise RuntimeError("otel broken")

        fake_prop.inject = _boom_inject  # type: ignore[attr-defined]
        with patch.dict(
            sys.modules,
            {"opentelemetry": fake_otel, "opentelemetry.propagate": fake_prop},
        ):
            inject_trace_headers(hdrs)
        self.assertEqual(hdrs, {})

        def _handler(request: httpx2.Request) -> httpx2.Response:
            if request.url.path.endswith("/transport-err"):
                raise httpx2.ConnectError("connection refused", request=request)
            if request.url.path.endswith("/bad-json"):
                return httpx2.Response(200, content=b"{not-json")
            if request.url.path.endswith("/bulk"):
                body = request.content.decode("utf-8")
                if "bad-json" in body:
                    return httpx2.Response(200, content=b"{not-json")
                if "not-list" in body:
                    return httpx2.Response(200, json={"unexpected": True})
                return httpx2.Response(
                    200,
                    json=[
                        "not-a-dict",
                        {"data": "ignored-without-key"},
                        {"key": "k-none", "data": None},
                        {"key": "k-ok", "data": {"v": 1}},
                    ],
                )
            return httpx2.Response(204)

        http = DaprHttpClient(
            dapr_http_url="http://dapr:3500",
            transport=httpx2.MockTransport(_handler),
        )
        try:
            with self.assertRaisesRegex(StorageUnavailableError, "transport error"):
                await http.state_get("statestore", "transport-err")
            with self.assertRaisesRegex(
                StorageUnavailableError, "Invalid JSON from Dapr state get"
            ):
                await http.state_get("statestore", "bad-json")

            self.assertEqual(await http.state_bulk_get("statestore", []), {})
            with self.assertRaisesRegex(
                StorageUnavailableError, "Invalid JSON from Dapr state bulk_get"
            ):
                await http.state_bulk_get("statestore", ["bad-json"], consistency=None)
            with self.assertRaisesRegex(
                StorageUnavailableError, "Expected list from Dapr state bulk_get"
            ):
                await http.state_bulk_get("statestore", ["not-list"])

            got = await http.state_bulk_get("statestore", ["k-ok"], consistency=None)
            self.assertEqual(got, {"k-ok": {"v": 1}})
        finally:
            await http.close()


if __name__ == "__main__":
    unittest.main()
