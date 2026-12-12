from __future__ import annotations

import copy
import json
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote

import httpx


class _RecordingTransport(httpx.AsyncBaseTransport):
    def __init__(self, sidecar: FakeDaprSidecar) -> None:
        self._sidecar = sidecar
        self._inner = httpx.MockTransport(sidecar._handle)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        self._sidecar.aclose_count += 1
        await self._inner.aclose()


class FakeDaprSidecar:
    """In-memory Dapr HTTP v1.0 sidecar simulator (State + Pub/Sub) for offline tests."""

    def __init__(self, store_name: str = "statestore") -> None:
        self.store_name = store_name
        self.items: dict[str, tuple[Any, int]] = {}
        self.published: list[tuple[str, str, dict[str, Any]]] = []
        self.requests: list[tuple[str, str, dict[str, str], Any]] = []
        self.fail_next_status: int | None = None
        self.inject_conflict_on_next_tx: bool = False
        self.on_before_transaction: Callable[[dict[str, Any]], None] | None = None
        self.on_before_save: Callable[[list[dict[str, Any]]], None] | None = None
        self.aclose_count: int = 0

    def transport(self) -> httpx.AsyncBaseTransport:
        return _RecordingTransport(self)

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self.transport())

    def _apply_upsert(self, req: dict[str, Any], staging: dict[str, tuple[Any, int]]) -> bool:
        key = req["key"]
        val = copy.deepcopy(req["value"])
        opts = req.get("options") or {}
        concurrency = opts.get("concurrency")
        etag = req.get("etag")
        current = staging.get(key)
        if etag is not None:
            if current is None or str(current[1]) != str(etag):
                return False
        elif concurrency == "first-write":
            if current is not None and etag is None:
                return False
        next_ver = (current[1] + 1) if current is not None else 1
        staging[key] = (val, next_ver)
        return True

    async def _handle(self, request: httpx.Request) -> httpx.Response:
        body: Any = None
        if request.content:
            body = json.loads(request.content.decode("utf-8"))
        headers = {k.lower(): v for k, v in request.headers.items()}
        self.requests.append((request.method, str(request.url), headers, body))

        if self.fail_next_status is not None:
            code = self.fail_next_status
            self.fail_next_status = None
            return httpx.Response(code, json={"error": "injected"})

        path = request.url.path
        if request.method == "POST" and path.startswith("/v1.0/publish/"):
            parts = path[len("/v1.0/publish/") :].split("/", 1)
            if len(parts) == 2:
                self.published.append((parts[0], parts[1], body))
                return httpx.Response(204)

        prefix = f"/v1.0/state/{self.store_name}"
        if not path.startswith(prefix):
            return httpx.Response(404)
        tail = path[len(prefix) :]

        if request.method == "GET" and tail.startswith("/"):
            key = unquote(tail[1:])
            if key not in self.items:
                return httpx.Response(204)
            val, ver = self.items[key]
            return httpx.Response(200, json=val, headers={"ETag": str(ver)})

        if request.method == "POST" and tail == "":
            if self.on_before_save is not None:
                hook = self.on_before_save
                self.on_before_save = None
                hook(body)
            staging = copy.deepcopy(self.items)
            for item in body:
                if not self._apply_upsert(item, staging):
                    return httpx.Response(409, json={"error": "etag_conflict"})
            self.items = staging
            return httpx.Response(204)

        if request.method == "POST" and tail == "/transaction":
            if self.on_before_transaction is not None:
                hook = self.on_before_transaction
                self.on_before_transaction = None
                hook(body)
            if self.inject_conflict_on_next_tx:
                self.inject_conflict_on_next_tx = False
                return httpx.Response(409, json={"error": "concurrent_tx"})
            staging = copy.deepcopy(self.items)
            for op in body.get("operations", []):
                if op.get("operation") == "upsert":
                    if not self._apply_upsert(op["request"], staging):
                        return httpx.Response(409, json={"error": "tx_etag_conflict"})
            self.items = staging
            return httpx.Response(204)

        if request.method == "POST" and tail == "/bulk":
            result = []
            for key in body.get("keys", []):
                if key in self.items:
                    val, ver = self.items[key]
                    result.append({"key": key, "data": val, "etag": str(ver)})
            return httpx.Response(200, json=result)

        return httpx.Response(404)
