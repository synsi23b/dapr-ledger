from __future__ import annotations

from typing import Protocol

import httpx2

from dapr_ledger.dapr_http import (
    ENV_API_TOKEN,
    ApiTokenArg,
    DaprHttpClient,
    _DaprClientMixin,
)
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
        api_token: ApiTokenArg = ENV_API_TOKEN,
        ordering_metadata_key: str | None = None,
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
        self.dapr_http_url = self._http.dapr_http_url
        self.api_token = self._http.api_token
        self.pubsub_name = pubsub_name
        self.timeout_seconds = timeout_seconds
        self.ordering_metadata_key = (
            ordering_metadata_key.strip() or None if ordering_metadata_key is not None else None
        )

    def _ordering_metadata(self, event: PublishableEvent) -> dict[str, str] | None:
        if not self.ordering_metadata_key:
            return None
        if isinstance(event, LedgerEntryAppendedEvent):
            key = f"{event.entry.app_id}/{event.entry.ledger_id}/{event.entry.stream_key}"
        else:
            key = f"{event.attestation.app_id}/{event.attestation.ledger_id}"
        return {self.ordering_metadata_key: key}

    async def publish(self, topic: str, event: PublishableEvent) -> None:
        await self._http.publish(
            self.pubsub_name,
            topic,
            event.model_dump(mode="json"),
            metadata=self._ordering_metadata(event),
        )


class NullPublisher:
    """No-op EventPublisher for local or publish-disabled usage."""

    async def publish(self, topic: str, event: PublishableEvent) -> None:
        return None
