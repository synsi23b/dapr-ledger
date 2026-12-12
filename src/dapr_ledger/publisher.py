from __future__ import annotations

from typing import Protocol

import httpx

from dapr_ledger._dapr_http import DaprHttpClient, _DaprClientMixin
from dapr_ledger.models import HeadAttestationEvent, LedgerEntryAppendedEvent

PublishableEvent = LedgerEntryAppendedEvent | HeadAttestationEvent


class EventPublisher(Protocol):
    async def publish(self, topic: str, event: PublishableEvent) -> None: ...


class DaprEventPublisher(_DaprClientMixin):
    """Publishes LedgerEntryAppendedEvent instances to a Dapr Pub/Sub HTTP sidecar."""

    def __init__(
        self,
        dapr_http_url: str | None = None,
        pubsub_name: str = "pubsub",
        timeout_seconds: float = 5.0,
        *,
        api_token: str | None = None,
        client: httpx.AsyncClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._http = DaprHttpClient(
            dapr_http_url=dapr_http_url,
            api_token=api_token,
            timeout_seconds=timeout_seconds,
            client=client,
            transport=transport,
        )
        self.dapr_http_url = self._http.dapr_http_url
        self.api_token = self._http.api_token
        self.pubsub_name = pubsub_name
        self.timeout_seconds = timeout_seconds

    async def publish(self, topic: str, event: PublishableEvent) -> None:
        await self._http.publish(self.pubsub_name, topic, event.model_dump(mode="json"))


class NullPublisher:
    """No-op EventPublisher for local or publish-disabled usage."""

    async def publish(self, topic: str, event: PublishableEvent) -> None:
        return None
