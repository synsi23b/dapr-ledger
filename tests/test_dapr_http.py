from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import threading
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
from dapr_ledger._internal import close_resource, close_resources  # noqa: E402
from dapr_ledger.dapr_http import (  # noqa: E402
    ENV_API_TOKEN,
    DaprHttpClient,
    first_write_item,
    inject_trace_headers,
    resolve_dapr_api_token,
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
        await ledger.flush()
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
            self.assertEqual(await ledger.flush(), 1)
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

    async def test_resolve_url_environ_state_delete_and_context_manager(self) -> None:
        self.assertEqual(
            resolve_dapr_http_url(environ={"DAPR_HTTP_PORT": "3591"}),
            "http://localhost:3591",
        )
        self.assertEqual(
            resolve_dapr_http_url(environ={"DAPR_HTTP_URL": "http://127.0.0.1:3592/"}),
            "http://127.0.0.1:3592",
        )
        self.assertEqual(resolve_dapr_http_url(environ={}), "http://localhost:3500")
        with self.assertRaises(ValueError):
            resolve_dapr_http_url(environ={"DAPR_HTTP_PORT": "99999"})

        calls: list[tuple[str, str, str]] = []

        def _handler(request: httpx2.Request) -> httpx2.Response:
            calls.append((request.method, str(request.url.path), str(request.url.query.decode())))
            if request.url.path.endswith("/conflict"):
                return httpx2.Response(409)
            if request.url.path.endswith("/boom"):
                return httpx2.Response(500)
            return httpx2.Response(204)

        async with DaprHttpClient(
            dapr_http_url="http://dapr:3500",
            transport=httpx2.MockTransport(_handler),
        ) as http:
            await http.state_delete("statestore", "k1")
            await http.state_delete("statestore", "k2", metadata={"partitionKey": "l1"})
            with self.assertRaises(ValueError):
                await http.state_delete("statestore", "..")
            with self.assertRaises(PreconditionFailedError):
                await http.state_delete("statestore", "conflict")
            with self.assertRaises(StorageUnavailableError):
                await http.state_delete("statestore", "boom")

        self.assertEqual(calls[0], ("DELETE", "/v1.0/state/statestore/k1", ""))
        self.assertEqual(
            calls[1], ("DELETE", "/v1.0/state/statestore/k2", "metadata.partitionKey=l1")
        )

    async def test_close_nowait_async_loop_and_mixin(self) -> None:
        http = DaprHttpClient(
            dapr_http_url="http://dapr:3500",
            transport=httpx2.MockTransport(lambda _r: httpx2.Response(204)),
        )
        self.assertIsNone(http.close_nowait())
        await http.state_get("statestore", "k")
        task = http.close_nowait()
        self.assertIsInstance(task, asyncio.Task)
        assert task is not None
        await task
        self.assertIsNone(http.close_nowait())

        pub = DaprEventPublisher(
            dapr_http_url="http://dapr:3500",
            transport=httpx2.MockTransport(lambda _r: httpx2.Response(204)),
        )
        self.assertIsNone(pub.close_nowait())

    def test_close_nowait_sync_loop_and_cross_thread_paths(self) -> None:
        def _handler(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(204)

        # 1) No running loop and cleared _client_loop -> asyncio.run
        http_no_loop = DaprHttpClient(
            dapr_http_url="http://dapr:3500",
            transport=httpx2.MockTransport(_handler),
        )

        async def _warm(client: DaprHttpClient) -> None:
            await client.state_get("statestore", "k")

        asyncio.run(_warm(http_no_loop))
        self.assertIsNone(http_no_loop.close_nowait())

        # Create owned client via asyncio.run and drop loop affinity so asyncio.run fallback hits
        async def _warm_and_keep(client: DaprHttpClient) -> httpx2.AsyncClient:
            return client.get_client()

        # Re-test: open on idle_loop, then drop _client_loop -> asyncio.run
        idle_loop = asyncio.new_event_loop()
        try:
            idle_loop.run_until_complete(_warm(http_no_loop))
            http_no_loop._client_loop = None
            self.assertIsNone(http_no_loop.close_nowait())
        finally:
            idle_loop.close()

        # 2) Open stopped _client_loop -> run_until_complete
        http_idle = DaprHttpClient(
            dapr_http_url="http://dapr:3500",
            transport=httpx2.MockTransport(_handler),
        )
        stopped_loop = asyncio.new_event_loop()
        try:
            stopped_loop.run_until_complete(_warm(http_idle))
            self.assertIsNone(http_idle.close_nowait())
            self.assertIsNone(http_idle._owned_client)
        finally:
            stopped_loop.close()

        # 3) Running _client_loop on another thread -> run_coroutine_threadsafe
        http_bg = DaprHttpClient(
            dapr_http_url="http://dapr:3500",
            transport=httpx2.MockTransport(_handler),
        )
        bg_loop = asyncio.new_event_loop()
        ready = threading.Event()

        def _run_bg() -> None:
            asyncio.set_event_loop(bg_loop)
            bg_loop.call_soon(ready.set)
            bg_loop.run_forever()

        thread = threading.Thread(target=_run_bg, daemon=True)
        thread.start()
        try:
            ready.wait(timeout=2.0)
            fut = asyncio.run_coroutine_threadsafe(_warm(http_bg), bg_loop)
            fut.result(timeout=2.0)
            self.assertIsNone(http_bg.close_nowait())
            # Flush scheduled coroutine before stopping background loop
            asyncio.run_coroutine_threadsafe(asyncio.sleep(0), bg_loop).result(timeout=2.0)
        finally:
            bg_loop.call_soon_threadsafe(bg_loop.stop)
            thread.join(timeout=2.0)
            bg_loop.close()

    async def test_api_token_sentinel_sidecar_lifecycle_and_close_helpers(self) -> None:
        self.assertEqual(repr(ENV_API_TOKEN), "ENV_API_TOKEN")
        with patch.dict(os.environ, {"DAPR_API_TOKEN": "ambient-secret"}):
            self.assertIsNone(resolve_dapr_api_token(None))
            self.assertIsNone(resolve_dapr_api_token("  "))
            self.assertEqual(resolve_dapr_api_token(" explicit "), "explicit")
            self.assertEqual(resolve_dapr_api_token(ENV_API_TOKEN), "ambient-secret")
            self.assertEqual(resolve_dapr_api_token(environ={"DAPR_API_TOKEN": "custom"}), "custom")
            self.assertIsNone(resolve_dapr_api_token(environ={}))

        # wait_for_healthz: 0s no-op, retry on 503/ConnectError -> 200, and timeout
        calls: list[tuple[str, str, dict[str, str]]] = []
        seq: list[httpx2.Response | Exception] = [
            httpx2.ConnectError("down"),
            httpx2.Response(503),
            httpx2.Response(204),
        ]

        def _healthz_handler(req: httpx2.Request) -> httpx2.Response:
            calls.append((req.method, req.url.path, {k.lower(): v for k, v in req.headers.items()}))
            nxt = seq.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt

        sleeps: list[float] = []

        async def _fake_sleep(dt: float) -> None:
            sleeps.append(dt)

        async with DaprHttpClient(
            dapr_http_url="http://dapr:3500",
            api_token="hc-tok",
            transport=httpx2.MockTransport(_healthz_handler),
        ) as http:
            await http.wait_for_healthz(timeout_seconds=0.0)
            self.assertEqual(calls, [])
            await http.wait_for_healthz(
                timeout_seconds=5.0, poll_interval_seconds=0.1, sleep=_fake_sleep
            )
            self.assertEqual(len(calls), 3)
            self.assertEqual(sleeps, [0.1, 0.1])
            self.assertEqual(calls[0][0], "GET")
            self.assertEqual(calls[0][1], "/v1.0/healthz/outbound")
            self.assertEqual(calls[0][2]["dapr-api-token"], "hc-tok")

        # shutdown: 2xx, non-2xx, transport error, explicit timeout
        sd_seq: list[httpx2.Response | Exception] = [
            httpx2.Response(204),
            httpx2.Response(500),
            httpx2.ConnectError("gone"),
        ]

        def _sd_handler(_req: httpx2.Request) -> httpx2.Response:
            nxt = sd_seq.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt

        async with DaprHttpClient(
            dapr_http_url="http://dapr:3500",
            api_token=None,
            transport=httpx2.MockTransport(_sd_handler),
        ) as http_sd:
            self.assertTrue(await http_sd.shutdown())
            with self.assertLogs("dapr_ledger.dapr_http", level="WARNING"):
                self.assertFalse(await http_sd.shutdown(timeout_seconds=1.0))
                self.assertFalse(await http_sd.shutdown())

        # Shared close_resource / close_resources in _internal.py
        events: list[str] = []

        class _SyncClose:
            def close(self) -> None:
                events.append("sync_close")

        class _AsyncClose:
            async def close(self) -> None:
                events.append("async_close")

        class _AsyncAclose:
            async def aclose(self) -> None:
                events.append("async_aclose")

        class _SyncAclose:
            def aclose(self) -> None:
                events.append("sync_aclose")

        class _BoomClose:
            def __init__(self, label: str) -> None:
                self._label = label

            async def close(self) -> None:
                events.append(f"boom:{self._label}")
                raise RuntimeError(self._label)

        await close_resource(None)
        await close_resource(object())
        await close_resources(_SyncClose(), _AsyncClose(), _AsyncAclose(), _SyncAclose())
        self.assertEqual(events, ["sync_close", "async_close", "async_aclose", "sync_aclose"])

        events.clear()
        with self.assertRaisesRegex(RuntimeError, "first"):
            await close_resources(_BoomClose("first"), _BoomClose("second"), _SyncClose())
        self.assertEqual(events, ["boom:first", "boom:second", "sync_close"])

    async def test_first_write_item_state_update_cas_and_bulk_get_chunking(self) -> None:
        self.assertEqual(
            first_write_item("k", {"v": 1}),
            {
                "key": "k",
                "value": {"v": 1},
                "options": {"concurrency": "first-write", "consistency": "strong"},
            },
        )
        self.assertEqual(first_write_item("k", 1, "e1")["etag"], "e1")

        attempts = 0
        bulk_chunks: list[list[str]] = []

        def _handler(request: httpx2.Request) -> httpx2.Response:
            nonlocal attempts
            if request.method == "GET" and request.url.path.endswith("/cas"):
                return httpx2.Response(200, json=["a"], headers={"etag": "e1"})
            if request.method == "POST" and request.url.path == "/v1.0/state/statestore":
                attempts += 1
                if attempts == 1:
                    return httpx2.Response(412)
                return httpx2.Response(204)
            if request.method == "POST" and request.url.path.endswith("/bulk"):
                keys = json.loads(request.content)["keys"]
                bulk_chunks.append(keys)
                if "err" in keys:
                    return httpx2.Response(200, json=[{"key": "err", "error": "boom"}])
                return httpx2.Response(200, json=[{"key": k, "data": {"k": k}} for k in keys])
            return httpx2.Response(404)

        async with DaprHttpClient(
            dapr_http_url="http://dapr:3500",
            transport=httpx2.MockTransport(_handler),
        ) as http:
            with self.assertRaisesRegex(ValueError, "max_retries must be >= 1"):
                await http.state_update_cas("statestore", "cas", lambda x: x, max_retries=0)
            with self.assertRaisesRegex(ValueError, "chunk_size must be >= 1"):
                await http.state_bulk_get("statestore", ["k1"], chunk_size=0)

            self.assertFalse(await http.state_update_cas("statestore", "cas", lambda _x: None))
            self.assertTrue(
                await http.state_update_cas(
                    "statestore", "cas", lambda x: [*(x or []), "b"], max_retries=3
                )
            )
            self.assertEqual(attempts, 2)

            with patch.object(http, "state_save", side_effect=PreconditionFailedError("conflict")):
                with self.assertRaises(PreconditionFailedError):
                    await http.state_update_cas(
                        "statestore", "cas", lambda _x: ["z"], max_retries=2
                    )

            merged = await http.state_bulk_get(
                "statestore", ["k1", "k2", "k3", "k4", "k5"], chunk_size=2
            )
            self.assertEqual(bulk_chunks, [["k1", "k2"], ["k3", "k4"], ["k5"]])
            self.assertEqual(sorted(merged.keys()), ["k1", "k2", "k3", "k4", "k5"])

            with self.assertRaisesRegex(StorageUnavailableError, "bulk_get failed"):
                await http.state_bulk_get("statestore", ["k1", "k2", "err"], chunk_size=2)


if __name__ == "__main__":
    unittest.main()
