from __future__ import annotations

import asyncio
import os
import sys
from collections.abc import Mapping

import httpx


def resolve_dapr_http_url(dapr_http_url: str | None = None) -> str:
    """Resolve the base Dapr sidecar HTTP URL from argument or environment."""
    if dapr_http_url is not None and dapr_http_url.strip():
        return dapr_http_url.strip().rstrip("/")
    env_url = os.getenv("DAPR_HTTP_URL", "").strip()
    if env_url:
        return env_url.rstrip("/")
    port = os.getenv("DAPR_HTTP_PORT", "3500").strip() or "3500"
    return f"http://localhost:{port}"


def resolve_dapr_api_token(api_token: str | None = None) -> str | None:
    """Resolve the Dapr sidecar API token (explicit '' disables env fallback)."""
    if api_token is not None:
        return api_token.strip() or None
    return os.getenv("DAPR_API_TOKEN", "").strip() or None


def inject_trace_headers(headers: dict[str, str]) -> None:
    """Inject W3C trace context headers if OpenTelemetry is loaded in sys.modules."""
    if "opentelemetry" not in sys.modules:
        return
    try:
        from opentelemetry.propagate import inject

        inject(headers)
    except Exception:
        return


class DaprHttpClient:
    """Shared pooled, event-loop-aware httpx.AsyncClient wrapper for Dapr HTTP calls."""

    def __init__(
        self,
        *,
        dapr_http_url: str | None = None,
        api_token: str | None = None,
        timeout_seconds: float = 5.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.dapr_http_url = resolve_dapr_http_url(dapr_http_url)
        self.api_token = resolve_dapr_api_token(api_token)
        self.timeout_seconds = timeout_seconds
        self._injected_client = client
        self._owned_client: httpx.AsyncClient | None = None
        self._client_loop: asyncio.AbstractEventLoop | None = None

    def build_headers(self, extra_headers: Mapping[str, str] | None = None) -> dict[str, str]:
        """Build outbound Dapr headers with optional W3C trace context and dapr-api-token."""
        headers: dict[str, str] = {}
        inject_trace_headers(headers)
        if extra_headers:
            headers.update(extra_headers)
        if self.api_token is not None:
            headers.setdefault("dapr-api-token", self.api_token)
        return headers

    def get_client(self) -> httpx.AsyncClient:
        """Return the injected client or a pooled client bound to the current running loop."""
        if self._injected_client is not None:
            return self._injected_client
        loop = asyncio.get_running_loop()
        if (
            self._owned_client is None
            or self._owned_client.is_closed
            or self._client_loop is not loop
        ):
            self._owned_client = httpx.AsyncClient(timeout=self.timeout_seconds)
            self._client_loop = loop
        return self._owned_client

    async def close(self) -> None:
        """Close the internally owned client, leaving any injected client open."""
        if self._owned_client is not None and not self._owned_client.is_closed:
            await self._owned_client.aclose()
        self._owned_client = None
        self._client_loop = None
