from __future__ import annotations

from types import TracebackType
from typing import Protocol

import httpx

from dapr_ledger._dapr_http import DaprHttpClient
from dapr_ledger.models import LedgerEntryAppendedEvent


class EventPublisher(Protocol):
    async def publish(self, topic: str, event: LedgerEntryAppendedEvent) -> None: ...


class DaprEventPublisher:
    """Publishes LedgerEntryAppendedEvent instances to a Dapr Pub/Sub HTTP sidecar."""

    def __init__(
        self,
        dapr_http_url: str | None = None,
        pubsub_name: str = "pubsub",
        timeout_seconds: float = 5.0,
        *,
        api_token: str | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._http = DaprHttpClient(
            dapr_http_url=dapr_http_url,
            api_token=api_token,
            timeout_seconds=timeout_seconds,
            client=client,
        )
        self.dapr_http_url = self._http.dapr_http_url
        self.api_token = self._http.api_token
        self.pubsub_name = pubsub_name
        self.timeout_seconds = timeout_seconds

    async def publish(self, topic: str, event: LedgerEntryAppendedEvent) -> None:
        url = f"{self.dapr_http_url}/v1.0/publish/{self.pubsub_name}/{topic}"
        client = self._http.get_client()
        headers = self._http.build_headers() or None
        resp = await client.post(
            url,
            json=event.model_dump(mode="json"),
            headers=headers,
        )
        resp.raise_for_status()

    async def close(self) -> None:
        """Close any internally owned HTTP client."""
        await self._http.close()

    async def __aenter__(self) -> DaprEventPublisher:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()


class NullPublisher:
    """No-op EventPublisher for local or publish-disabled usage."""

    async def publish(self, topic: str, event: LedgerEntryAppendedEvent) -> None:
        return None
