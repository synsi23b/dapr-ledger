from __future__ import annotations

import os
from typing import Protocol

import httpx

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
    ) -> None:
        if dapr_http_url is None:
            env_url = os.getenv("DAPR_HTTP_URL", "").strip()
            if env_url:
                dapr_http_url = env_url
            else:
                port = os.getenv("DAPR_HTTP_PORT", "3500").strip() or "3500"
                dapr_http_url = f"http://localhost:{port}"
        self.dapr_http_url = dapr_http_url.rstrip("/")
        self.pubsub_name = pubsub_name
        self.timeout_seconds = timeout_seconds

    async def publish(self, topic: str, event: LedgerEntryAppendedEvent) -> None:
        url = f"{self.dapr_http_url}/v1.0/publish/{self.pubsub_name}/{topic}"
        async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
            resp = await client.post(url, json=event.model_dump(mode="json"))
            resp.raise_for_status()


class NullPublisher:
    """No-op EventPublisher for local or publish-disabled usage."""

    async def publish(self, topic: str, event: LedgerEntryAppendedEvent) -> None:
        return None
