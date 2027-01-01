from __future__ import annotations

import asyncio
import json
import logging
import math
import os
import sys
import time
from collections.abc import Awaitable, Callable, Mapping
from types import TracebackType
from typing import Any, Final, Self
from urllib.parse import quote, urlparse

import httpx2

from dapr_ledger._internal import validate_pos_float, validate_pos_int
from dapr_ledger.errors import PreconditionFailedError, StorageUnavailableError

logger = logging.getLogger(__name__)
_CONFLICT_MARKERS = ("etag mismatch", "no item was updated", "could not serialize access")


class _EnvTokenSentinel:
    def __repr__(self) -> str:
        return "ENV_API_TOKEN"


ENV_API_TOKEN: Final[_EnvTokenSentinel] = _EnvTokenSentinel()
ApiTokenArg = str | None | _EnvTokenSentinel


def validate_dapr_url(url: str) -> str:
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in url):
        raise ValueError(f"Invalid Dapr HTTP URL: {url!r}")
    clean = url.strip().rstrip("/")
    if not clean or any(c.isspace() or c in "?#@\\" for c in clean):
        raise ValueError(f"Invalid Dapr HTTP URL: {url!r}")
    parsed = urlparse(clean)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid Dapr HTTP URL port: {url!r}") from exc
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.params
        or parsed.query
        or parsed.fragment
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise ValueError(f"Invalid Dapr HTTP URL: {url!r}")
    return clean


def validate_path_segment(value: str, name: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value in (".", "..")
        or "\\" in value
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value)
    ):
        raise ValueError(f"Invalid Dapr {name}: {value!r}")
    return value


def resolve_dapr_http_url(
    dapr_http_url: str | None = None, *, environ: Mapping[str, str] | None = None
) -> str:
    """Resolve and validate the base Dapr sidecar HTTP URL from argument or environment."""
    if dapr_http_url is not None and dapr_http_url.strip():
        return validate_dapr_url(dapr_http_url)
    env = os.environ if environ is None else environ
    env_url = env.get("DAPR_HTTP_URL", "").strip()
    if env_url:
        return validate_dapr_url(env_url)
    port_raw = env.get("DAPR_HTTP_PORT", "3500").strip() or "3500"
    if not (port_raw.isascii() and port_raw.isdigit() and 1 <= int(port_raw) <= 65535):
        raise ValueError(f"Invalid DAPR_HTTP_PORT: {port_raw!r}")
    return f"http://localhost:{int(port_raw)}"


def resolve_dapr_api_token(
    api_token: ApiTokenArg = ENV_API_TOKEN,
    *,
    environ: Mapping[str, str] | None = None,
) -> str | None:
    """Resolve the Dapr sidecar API token (None disables auth; ENV_API_TOKEN reads env)."""
    if isinstance(api_token, _EnvTokenSentinel):
        env = os.environ if environ is None else environ
        return env.get("DAPR_API_TOKEN", "").strip() or None
    if api_token is None:
        return None
    return api_token.strip() or None


def inject_trace_headers(headers: dict[str, str]) -> None:
    """Inject W3C trace context headers if OpenTelemetry is loaded in sys.modules."""
    if "opentelemetry" not in sys.modules:
        return
    try:
        from opentelemetry.propagate import inject

        inject(headers)
    except Exception:
        return


def first_write_item(key: str, value: Any, etag: str | None = None) -> dict[str, Any]:
    """Build a Dapr state save item enforcing first-write concurrency and strong consistency."""
    item: dict[str, Any] = {
        "key": key,
        "value": value,
        "options": {"concurrency": "first-write", "consistency": "strong"},
    }
    if etag is not None:
        item["etag"] = etag
    return item


class DaprHttpClient:
    """Deep Dapr v1.0 HTTP client owning pooling, headers, requests, and state error mapping."""

    def __init__(
        self,
        *,
        dapr_http_url: str | None = None,
        api_token: ApiTokenArg = ENV_API_TOKEN,
        timeout_seconds: float = 5.0,
        client: httpx2.AsyncClient | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
        trace_injector: Callable[[dict[str, str]], None] | None = None,
    ) -> None:
        if client is not None and transport is not None:
            raise ValueError("Pass either client or transport, not both")
        self.dapr_http_url = resolve_dapr_http_url(dapr_http_url)
        self.api_token = resolve_dapr_api_token(api_token)
        self.timeout_seconds = validate_pos_float("timeout_seconds", timeout_seconds) or 5.0
        self._injected_client = client
        self._transport = transport
        self._trace_injector = trace_injector or inject_trace_headers
        self._owned_client: httpx2.AsyncClient | None = None
        self._client_loop: asyncio.AbstractEventLoop | None = None

    def build_headers(self, extra_headers: Mapping[str, str] | None = None) -> dict[str, str]:
        """Build outbound Dapr headers with optional W3C trace context and dapr-api-token."""
        headers: dict[str, str] = {}
        self._trace_injector(headers)
        if extra_headers:
            headers.update(extra_headers)
        if self.api_token is not None:
            for existing in [k for k in headers if k.lower() == "dapr-api-token"]:
                del headers[existing]
            headers["dapr-api-token"] = self.api_token
        return headers

    def get_client(self) -> httpx2.AsyncClient:
        """Return the injected client or a pooled client bound to the current running loop."""
        if self._injected_client is not None:
            return self._injected_client
        loop = asyncio.get_running_loop()
        if (
            self._owned_client is None
            or self._owned_client.is_closed
            or self._client_loop is not loop
        ):
            self._owned_client = httpx2.AsyncClient(
                timeout=self.timeout_seconds, transport=self._transport
            )
            self._client_loop = loop
        return self._owned_client

    async def close(self) -> None:
        """Close the internally owned client, leaving any injected client open."""
        if self._owned_client is not None and not self._owned_client.is_closed:
            await self._owned_client.aclose()
        self._owned_client = None
        self._client_loop = None

    def close_nowait(self) -> asyncio.Task[None] | None:
        """Retire any internally owned client from sync or async contexts."""
        if self._owned_client is None or self._owned_client.is_closed:
            self._owned_client = None
            self._client_loop = None
            return None
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            client_loop = self._client_loop
            if client_loop is not None and not client_loop.is_closed():
                if client_loop.is_running():
                    asyncio.run_coroutine_threadsafe(self.close(), client_loop)
                else:
                    client_loop.run_until_complete(self.close())
                return None
            asyncio.run(self.close())
            return None
        return loop.create_task(self.close())

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    async def wait_for_healthz(
        self,
        *,
        timeout_seconds: float = 30.0,
        poll_interval_seconds: float = 0.5,
        sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
    ) -> None:
        """Poll /v1.0/healthz/outbound until it responds 2xx or times out."""
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
        ):
            raise ValueError("timeout_seconds must be finite")
        if (
            isinstance(poll_interval_seconds, bool)
            or not isinstance(poll_interval_seconds, (int, float))
            or not math.isfinite(poll_interval_seconds)
            or poll_interval_seconds < 0
        ):
            raise ValueError("poll_interval_seconds must be finite and >= 0")
        if timeout_seconds <= 0:
            return
        url = f"{self.dapr_http_url}/v1.0/healthz/outbound"
        headers = self.build_headers() or None
        http = self.get_client()
        deadline = time.monotonic() + timeout_seconds
        req_timeout = min(2.0, timeout_seconds)
        last_exc: Exception | None = None
        while True:
            try:
                resp = await http.get(url, headers=headers, timeout=req_timeout)
                if 200 <= resp.status_code < 300:
                    return
                last_exc = StorageUnavailableError(
                    f"Dapr sidecar healthz returned HTTP {resp.status_code}"
                )
            except httpx2.HTTPError as exc:
                last_exc = exc
            if time.monotonic() >= deadline:
                raise StorageUnavailableError(
                    f"Dapr sidecar not ready at {url} within {timeout_seconds}s: {last_exc}"
                ) from last_exc
            await sleep(poll_interval_seconds)

    async def shutdown(self, *, timeout_seconds: float | None = None) -> bool:
        """Request clean Dapr sidecar shutdown without raising on HTTP/transport failure."""
        url = f"{self.dapr_http_url}/v1.0/shutdown"
        headers = self.build_headers() or None
        req_timeout = (
            self.timeout_seconds
            if timeout_seconds is None
            else validate_pos_float("timeout_seconds", timeout_seconds)
        )
        try:
            resp = await self.get_client().post(url, headers=headers, timeout=req_timeout)
            if 200 <= resp.status_code < 300:
                return True
            logger.warning("Dapr sidecar shutdown returned HTTP %s", resp.status_code)
            return False
        except httpx2.HTTPError as exc:
            logger.warning("Dapr sidecar shutdown request failed: %s", exc)
            return False

    async def publish(
        self,
        pubsub_name: str,
        topic: str,
        payload: dict[str, Any],
        *,
        metadata: Mapping[str, str] | None = None,
    ) -> None:
        """Publish a JSON payload to a Dapr Pub/Sub topic."""
        pubsub_clean = validate_path_segment(pubsub_name, "pubsub_name")
        topic_clean = validate_path_segment(topic, "topic")
        url = (
            f"{self.dapr_http_url}/v1.0/publish/"
            f"{quote(pubsub_clean, safe='')}/{quote(topic_clean, safe='')}"
        )
        client = self.get_client()
        params = self._state_params(metadata)
        resp = await client.post(
            url, json=payload, params=params, headers=self.build_headers() or None
        )
        resp.raise_for_status()

    async def _state_request(
        self,
        method: str,
        url: str,
        *,
        action: str,
        **kwargs: Any,
    ) -> httpx2.Response:
        client = self.get_client()
        headers = self.build_headers() or None
        try:
            resp = await client.request(method, url, headers=headers, **kwargs)
            resp.raise_for_status()
            return resp
        except httpx2.HTTPStatusError as exc:
            code = exc.response.status_code
            if code in (409, 412) or (
                code == 500
                and action in ("save", "transaction")
                and any(m in exc.response.text.lower() for m in _CONFLICT_MARKERS)
            ):
                raise PreconditionFailedError(
                    f"Dapr state conflict during {action}: {exc}"
                ) from exc
            raise StorageUnavailableError(f"Dapr state HTTP error during {action}: {exc}") from exc
        except httpx2.HTTPError as exc:
            raise StorageUnavailableError(
                f"Dapr state transport error during {action}: {exc}"
            ) from exc

    @staticmethod
    def _state_params(
        metadata: Mapping[str, str] | None = None,
        consistency: str | None = None,
    ) -> dict[str, str] | None:
        params = {f"metadata.{k}": v for k, v in (metadata or {}).items()}
        if consistency:
            params["consistency"] = consistency
        return params or None

    def _state_base(self, store_name: str) -> str:
        store_clean = validate_path_segment(store_name, "store_name")
        return f"{self.dapr_http_url}/v1.0/state/{quote(store_clean, safe='')}"

    async def state_get(
        self,
        store_name: str,
        key: str,
        *,
        consistency: str | None = "strong",
        metadata: Mapping[str, str] | None = None,
    ) -> tuple[Any | None, str | None]:
        key_clean = validate_path_segment(key, "key")
        resp = await self._state_request(
            "GET",
            f"{self._state_base(store_name)}/{quote(key_clean, safe='')}",
            action="get",
            params=self._state_params(metadata, consistency),
        )
        if resp.status_code == 204 or not resp.content:
            return None, None
        etag = resp.headers.get("etag") or resp.headers.get("ETag")
        try:
            return resp.json(), etag
        except (ValueError, RecursionError) as exc:
            raise StorageUnavailableError(f"Invalid JSON from Dapr state get: {exc}") from exc

    async def state_save(
        self,
        store_name: str,
        items: list[dict[str, Any]],
        *,
        metadata: Mapping[str, str] | None = None,
    ) -> None:
        await self._state_request(
            "POST",
            self._state_base(store_name),
            action="save",
            json=items,
            params=self._state_params(metadata),
        )

    async def state_update_cas(
        self,
        store_name: str,
        key: str,
        mutate: Callable[[Any | None], Any | None],
        *,
        metadata: Mapping[str, str] | None = None,
        max_retries: int = 5,
    ) -> bool:
        """Apply a conditional ETag compare-and-swap update; return False if mutate skips."""
        validate_pos_int("max_retries", max_retries)
        for attempt in range(max_retries):
            raw, etag = await self.state_get(store_name, key, metadata=metadata)
            updated = mutate(raw)
            if updated is None:
                return False
            try:
                await self.state_save(
                    store_name, [first_write_item(key, updated, etag)], metadata=metadata
                )
                return True
            except PreconditionFailedError:
                if attempt == max_retries - 1:
                    raise
        return False  # pragma: no cover

    async def state_delete(
        self,
        store_name: str,
        key: str,
        *,
        metadata: Mapping[str, str] | None = None,
    ) -> None:
        key_clean = validate_path_segment(key, "key")
        await self._state_request(
            "DELETE",
            f"{self._state_base(store_name)}/{quote(key_clean, safe='')}",
            action="delete",
            params=self._state_params(metadata),
        )

    async def state_transaction(
        self,
        store_name: str,
        operations: list[dict[str, Any]],
        *,
        metadata: dict[str, str] | None = None,
    ) -> None:
        body: dict[str, Any] = {"operations": operations}
        if metadata:
            body["metadata"] = metadata
        await self._state_request(
            "POST", f"{self._state_base(store_name)}/transaction", action="transaction", json=body
        )

    async def state_bulk_get(
        self,
        store_name: str,
        keys: list[str],
        *,
        consistency: str | None = "strong",
        metadata: Mapping[str, str] | None = None,
        chunk_size: int = 100,
    ) -> dict[str, Any]:
        validate_pos_int("chunk_size", chunk_size)
        if not keys:
            return {}
        base = f"{self._state_base(store_name)}/bulk"
        params = self._state_params(metadata, consistency)
        out: dict[str, Any] = {}
        for start in range(0, len(keys), chunk_size):
            chunk = keys[start : start + chunk_size]
            resp = await self._state_request(
                "POST",
                base,
                action="bulk_get",
                json={"keys": chunk, "parallelism": 10},
                params=params,
            )
            try:
                items = resp.json()
            except (ValueError, RecursionError) as exc:
                raise StorageUnavailableError(
                    f"Invalid JSON from Dapr state bulk_get: {exc}"
                ) from exc
            if not isinstance(items, list):
                raise StorageUnavailableError("Expected list from Dapr state bulk_get")
            for item in items:
                if not isinstance(item, dict):
                    continue
                if item.get("error"):
                    raise StorageUnavailableError(
                        f"Dapr state bulk_get failed for key {item.get('key')!r}: {item['error']}"
                    )
                key = item.get("key")
                if isinstance(key, str) and "data" in item and item["data"] is not None:
                    data = item["data"]
                    if isinstance(data, (bytes, bytearray)):
                        try:
                            data = json.loads(data.decode("utf-8"))
                        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
                            raise StorageUnavailableError(
                                f"Invalid UTF-8/JSON in Dapr state bulk_get for key {key!r}: {exc}"
                            ) from exc
                    out[key] = data
        return out


class DaprClientMixin:
    """Shared init and async lifecycle methods for Dapr adapters backed by DaprHttpClient."""

    _http: DaprHttpClient
    _owns_http: bool = True

    def _init_dapr_client(
        self,
        *,
        dapr_http_url: str | None = None,
        api_token: ApiTokenArg = ENV_API_TOKEN,
        timeout_seconds: float = 5.0,
        client: httpx2.AsyncClient | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
        http: DaprHttpClient | None = None,
    ) -> None:
        self._owns_http = http is None
        self._http = (
            http
            if http is not None
            else DaprHttpClient(
                dapr_http_url=dapr_http_url,
                api_token=api_token,
                timeout_seconds=timeout_seconds,
                client=client,
                transport=transport,
            )
        )

    @property
    def http_client(self) -> DaprHttpClient:
        """Return the underlying DaprHttpClient instance."""
        return self._http

    async def close(self) -> None:
        """Close any internally owned HTTP client."""
        if self._owns_http:
            await self._http.close()

    def close_nowait(self) -> asyncio.Task[None] | None:
        """Retire any internally owned HTTP client without awaiting."""
        return self._http.close_nowait() if self._owns_http else None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()
