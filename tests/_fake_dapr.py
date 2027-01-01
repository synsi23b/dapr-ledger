from __future__ import annotations

import copy
import json
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import unquote

import httpx2


class _RecordingTransport(httpx2.AsyncBaseTransport):
    def __init__(self, sidecar: FakeDaprSidecar) -> None:
        self._sidecar = sidecar
        self._inner = httpx2.MockTransport(sidecar._handle)

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        self._sidecar.aclose_count += 1
        await self._inner.aclose()


class FakeDaprSidecar:
    """In-memory Dapr HTTP v1.0 sidecar simulator (State + Pub/Sub) for offline tests."""

    def __init__(self, store_name: str = "statestore") -> None:
        self.store_name = store_name
        self.items: dict[str, tuple[Any, int]] = {}
        self.partitions: dict[str, str] = {}
        self.published: list[tuple[str, str, dict[str, Any]]] = []
        self.requests: list[tuple[str, str, dict[str, str], Any]] = []
        self.fail_next_status: int | None = None
        self.drop_next_publish: bool = False
        self.inject_conflict_on_next_tx: bool = False
        self.on_before_transaction: Callable[[dict[str, Any]], None] | None = None
        self.on_before_save: Callable[[list[dict[str, Any]]], None] | None = None
        self.on_publish: Callable[[str, str, dict[str, Any]], Awaitable[None]] | None = None
        self.aclose_count: int = 0
        self.shutdown_count: int = 0
        self.healthz_status: int = 204

    def transport(self) -> httpx2.AsyncBaseTransport:
        return _RecordingTransport(self)

    def client(self) -> httpx2.AsyncClient:
        return httpx2.AsyncClient(transport=self.transport())

    def _apply_upsert(
        self,
        req: dict[str, Any],
        staging: dict[str, tuple[Any, int]],
        staging_parts: dict[str, str],
        pk: str,
    ) -> bool:
        key = req["key"]
        val = copy.deepcopy(req["value"])
        opts = req.get("options") or {}
        concurrency = opts.get("concurrency")
        etag = req.get("etag")
        current = staging.get(key) if staging_parts.get(key, pk) == pk else None
        if etag is not None:
            if current is None or str(current[1]) != str(etag):
                return False
        elif concurrency == "first-write":
            if current is not None and etag is None:
                return False
        next_ver = (current[1] + 1) if current is not None else 1
        staging[key] = (val, next_ver)
        staging_parts[key] = pk
        return True

    async def _handle(self, request: httpx2.Request) -> httpx2.Response:
        body: Any = None
        if request.content:
            body = json.loads(request.content.decode("utf-8"))
        headers = {k.lower(): v for k, v in request.headers.items()}
        self.requests.append((request.method, str(request.url), headers, body))

        if self.fail_next_status is not None:
            code = self.fail_next_status
            self.fail_next_status = None
            return httpx2.Response(code, json={"error": "injected"})

        path = request.url.path
        if request.method == "GET" and path == "/v1.0/healthz/outbound":
            return httpx2.Response(self.healthz_status)
        if request.method == "POST" and path == "/v1.0/shutdown":
            self.shutdown_count += 1
            return httpx2.Response(204)
        if request.method == "POST" and path.startswith("/v1.0/publish/"):
            if self.drop_next_publish:
                self.drop_next_publish = False
                return httpx2.Response(503, json={"error": "simulated_pubsub_outage"})
            parts = path[len("/v1.0/publish/") :].split("/", 1)
            if len(parts) == 2:
                self.published.append((parts[0], parts[1], body))
                if self.on_publish is not None:
                    await self.on_publish(parts[0], parts[1], body)
                return httpx2.Response(204)

        prefix = f"/v1.0/state/{self.store_name}"
        if not path.startswith(prefix):
            return httpx2.Response(404)
        tail = path[len(prefix) :]

        pk = request.url.params.get("metadata.partitionKey", "")

        if request.method == "GET" and tail.startswith("/"):
            key = unquote(tail[1:])
            if key not in self.items or self.partitions.get(key, "") != pk:
                return httpx2.Response(204)
            val, ver = self.items[key]
            return httpx2.Response(200, json=val, headers={"ETag": str(ver)})

        if request.method == "DELETE" and tail.startswith("/"):
            key = unquote(tail[1:])
            if key in self.items and self.partitions.get(key, "") == pk:
                del self.items[key]
                del self.partitions[key]
            return httpx2.Response(204)

        if request.method == "POST" and tail == "":
            if self.on_before_save is not None:
                hook = self.on_before_save
                self.on_before_save = None
                hook(body)
            staging = copy.deepcopy(self.items)
            staging_parts = dict(self.partitions)
            for item in body:
                if not self._apply_upsert(item, staging, staging_parts, pk):
                    return httpx2.Response(409, json={"error": "etag_conflict"})
            self.items = staging
            self.partitions = staging_parts
            return httpx2.Response(204)

        if request.method == "POST" and tail == "/transaction":
            if self.on_before_transaction is not None:
                hook = self.on_before_transaction
                self.on_before_transaction = None
                hook(body)
            if self.inject_conflict_on_next_tx:
                self.inject_conflict_on_next_tx = False
                return httpx2.Response(409, json={"error": "concurrent_tx"})
            tx_pk = (body.get("metadata") or {}).get("partitionKey") or pk
            staging = copy.deepcopy(self.items)
            staging_parts = dict(self.partitions)
            for op in body.get("operations", []):
                if op.get("operation") == "upsert":
                    if not self._apply_upsert(op["request"], staging, staging_parts, tx_pk):
                        return httpx2.Response(409, json={"error": "tx_etag_conflict"})
                elif op.get("operation") == "delete":
                    req = op["request"]
                    key = req["key"]
                    etag = req.get("etag")
                    current = staging.get(key) if staging_parts.get(key, tx_pk) == tx_pk else None
                    if etag is not None and (current is None or str(current[1]) != str(etag)):
                        return httpx2.Response(409, json={"error": "tx_etag_conflict"})
                    if current is not None:
                        del staging[key]
                        del staging_parts[key]
            self.items = staging
            self.partitions = staging_parts
            return httpx2.Response(204)

        if request.method == "POST" and tail == "/bulk":
            result = []
            for key in body.get("keys", []):
                if key in self.items and self.partitions.get(key, "") == pk:
                    val, ver = self.items[key]
                    result.append({"key": key, "data": val, "etag": str(ver)})
            return httpx2.Response(200, json=result)

        return httpx2.Response(404)
