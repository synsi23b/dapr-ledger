from __future__ import annotations

import asyncio
import math
import time
from collections.abc import Awaitable, Callable
from typing import Any, Literal, TypeVar
from urllib.parse import quote

import httpx2
from pydantic import BaseModel, ValidationError

from dapr_ledger._internal import close_resources
from dapr_ledger.dapr_http import validate_dapr_url
from dapr_ledger.errors import StorageUnavailableError
from dapr_ledger.models import (
    CheckpointRecord,
    MetricsSummary,
    SecurityIncident,
    SecurityIncidentPage,
    StreamCursor,
    StreamCursorPage,
    validate_identifier,
)
from dapr_ledger.storage import halt_stream_id, validate_incident_query
from dapr_ledger.worm import CursorTipWormReader, DiscoveredStreams
from dapr_ledger.worm_state import WormStreamView

_TRANSIENT_HTTP_STATUSES = frozenset({429, 502, 503, 504})
_CURSOR_PROBE_CONCURRENCY = 16


def _require_default_azure_credential() -> type[Any]:
    try:
        from azure.identity.aio import DefaultAzureCredential
    except ImportError as exc:
        raise ImportError(
            'Entra Managed Identity auth requires the "azure" extra: '
            'pip install "dapr-ledger[azure]"'
        ) from exc
    return DefaultAzureCredential


_ModelT = TypeVar("_ModelT", bound=BaseModel)


def _validate_model(model_cls: type[_ModelT], data: Any, label: str) -> _ModelT:
    try:
        return model_cls.model_validate(data)
    except (ValidationError, ValueError, TypeError, RecursionError) as exc:
        raise StorageUnavailableError(f"Malformed receiver {label} response: {exc}") from exc


def _stream_path(app_id: str, ledger_id: str, stream_key: str) -> str:
    clean_app = validate_identifier(app_id, field_name="app_id")
    clean_ledger = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    clean_stream = validate_identifier(stream_key, field_name="stream_key")
    return (
        f"/checkpoints/{quote(clean_app, safe='')}/"
        f"{quote(clean_ledger, safe='')}/{quote(clean_stream, safe='')}"
    )


def _clean_header_value(raw: str | None, name: str) -> str | None:
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in cleaned):
        raise ValueError(f"Invalid {name}")
    return cleaned


class CheckpointReceiverClient(CursorTipWormReader):
    """Unified HTTP client for CheckpointReceiver read endpoints and CursorTipWormReader."""

    def __init__(
        self,
        receiver_url: str,
        *,
        bearer_token: str | None = None,
        entra_scope: str | None = None,
        actor: str = "dapr-ledger-reconcile",
        roles: str | None = None,
        timeout_seconds: float = 10.0,
        max_retries: int = 4,
        retry_base_delay: float = 0.25,
        incidents_limit: int = 1000,
        credential: Any = None,
        client: httpx2.AsyncClient | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
    ) -> None:
        self.receiver_url = validate_dapr_url(receiver_url)
        self._bearer_token = _clean_header_value(bearer_token, "bearer_token")
        self._entra_scope = _clean_header_value(entra_scope, "entra_scope")
        self._actor = _clean_header_value(actor, "actor") or "dapr-ledger-reconcile"
        self._roles = _clean_header_value(roles, "roles")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be finite and > 0")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 1:
            raise ValueError("max_retries must be >= 1")
        if (
            isinstance(retry_base_delay, bool)
            or not isinstance(retry_base_delay, (int, float))
            or not math.isfinite(retry_base_delay)
            or retry_base_delay < 0
        ):
            raise ValueError("retry_base_delay must be finite and >= 0")
        if (
            isinstance(incidents_limit, bool)
            or not isinstance(incidents_limit, int)
            or incidents_limit < 1
        ):
            raise ValueError("incidents_limit must be >= 1")
        self._timeout_seconds = float(timeout_seconds)
        self._max_retries = max_retries
        self._retry_base_delay = float(retry_base_delay)
        self._incidents_limit = incidents_limit
        self._token_lock = asyncio.Lock()
        self._injected_credential = credential
        self._owned_credential: Any = None
        self._cached_token: str | None = None
        self._cached_token_expiry: float = 0.0
        self._injected_client = client
        self._owned_client: httpx2.AsyncClient | None = None
        self._transport = transport
        self._clock = clock
        self._sleep = sleep
        self._halted_incidents_cache: dict[tuple[str, str, str], SecurityIncident] | None = None

    def _get_client(self) -> httpx2.AsyncClient:
        if self._injected_client is not None:
            return self._injected_client
        if self._owned_client is None or self._owned_client.is_closed:
            self._owned_client = httpx2.AsyncClient(
                base_url=self.receiver_url,
                timeout=self._timeout_seconds,
                transport=self._transport,
            )
        return self._owned_client

    async def close(self) -> None:
        owned_client = self._owned_client
        owned_cred = self._owned_credential
        self._owned_client = None
        self._owned_credential = None
        await close_resources(
            owned_client if owned_client is not None and not owned_client.is_closed else None,
            owned_cred,
        )

    async def _auth_headers(self) -> dict[str, str]:
        if self._bearer_token is not None:
            return {"Authorization": f"Bearer {self._bearer_token}"}
        if self._entra_scope is not None:
            async with self._token_lock:
                now = self._clock()
                if self._cached_token is None or now >= self._cached_token_expiry - 60.0:
                    cred = self._injected_credential or self._owned_credential
                    if cred is None:
                        cred_cls = _require_default_azure_credential()
                        cred = cred_cls()
                        self._owned_credential = cred
                    access = await cred.get_token(self._entra_scope)
                    self._cached_token = access.token
                    self._cached_token_expiry = float(access.expires_on)
                return {"Authorization": f"Bearer {self._cached_token}"}
        headers = {"X-Actor": self._actor}
        if self._roles is not None:
            headers["X-Roles"] = self._roles
        return headers

    async def _get_json(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        allow_404: bool = False,
    ) -> Any:
        client = self._get_client()
        for attempt in range(self._max_retries):
            headers = await self._auth_headers()
            try:
                resp = await client.get(path, params=params, headers=headers)
            except httpx2.HTTPError as exc:
                if attempt == self._max_retries - 1:
                    raise StorageUnavailableError(f"Receiver request {path} failed: {exc}") from exc
                await self._sleep(self._retry_base_delay * (2**attempt))
                continue

            if allow_404 and resp.status_code == 404:
                return None
            if resp.status_code in _TRANSIENT_HTTP_STATUSES:
                if attempt == self._max_retries - 1:
                    raise StorageUnavailableError(
                        f"Receiver {path} returned transient HTTP {resp.status_code}"
                    )
                await self._sleep(self._retry_base_delay * (2**attempt))
                continue
            if resp.status_code >= 400:
                raise StorageUnavailableError(
                    f"Receiver {path} returned HTTP {resp.status_code}: {resp.text[:200]}"
                )
            try:
                return resp.json()
            except (ValueError, RecursionError) as exc:
                raise StorageUnavailableError(f"Invalid JSON from receiver {path}: {exc}") from exc
        raise AssertionError("unreachable")  # pragma: no cover

    async def __aenter__(self) -> CheckpointReceiverClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    async def get_metrics(self) -> MetricsSummary:
        """Fetch receiver operational metrics from GET /metrics."""
        return _validate_model(MetricsSummary, await self._get_json("/metrics"), "metrics")

    async def list_incidents(
        self,
        *,
        app_id: str | None = None,
        ledger_id: str | None = None,
        stream_key: str | None = None,
        halted: bool | None = None,
        limit: int = 100,
        offset: int = 0,
        cursor: str | None = None,
    ) -> SecurityIncidentPage:
        """Fetch a filtered, paginated page of Security Incidents from GET /incidents."""
        q = validate_incident_query(
            app_id=app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            halted=halted,
            limit=limit,
            offset=offset,
            cursor=cursor,
        )
        params: dict[str, Any] = {"limit": q.limit, "offset": q.offset}
        if q.app_id is not None:
            params["app_id"] = q.app_id
        if q.ledger_id is not None:
            params["ledger_id"] = q.ledger_id
        if q.stream_key is not None:
            params["stream_key"] = q.stream_key
        if q.halted is not None:
            params["halted"] = "true" if q.halted else "false"
        if q.cursor is not None:
            params["cursor"] = q.cursor
        return _validate_model(
            SecurityIncidentPage,
            await self._get_json("/incidents", params=params),
            "incident page",
        )

    async def list_cursors(
        self,
        *,
        app_id: str | None = None,
        ledger_id: str | None = None,
        status: Literal["active", "halted"] | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> StreamCursorPage:
        """Fetch a paginated slice of Stream Cursors from GET /checkpoints."""
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be >= 1")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be >= 0")
        if status is not None:
            if status not in ("active", "halted"):
                raise ValueError(f"Unsupported cursor status filter: {status!r}")
            params["status"] = status
        if app_id is not None:
            params["app_id"] = validate_identifier(app_id, field_name="app_id")
        if ledger_id is not None:
            params["ledger_id"] = validate_identifier(
                ledger_id, field_name="ledger_id", is_ledger_id=True
            )
        return _validate_model(
            StreamCursorPage,
            await self._get_json("/checkpoints", params=params),
            "cursor page",
        )

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        data = await self._get_json(_stream_path(app_id, ledger_id, stream_key), allow_404=True)
        if data is None:
            return None, None
        cursor = _validate_model(StreamCursor, data, "cursor")
        if (cursor.app_id, cursor.ledger_id, cursor.stream_key) != (app_id, ledger_id, stream_key):
            raise StorageUnavailableError("Receiver cursor identity does not match request")
        return cursor, None

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            raise ValueError("version must be a positive integer")
        data = await self._get_json(
            f"{_stream_path(app_id, ledger_id, stream_key)}/{version}", allow_404=True
        )
        if data is None:
            return None
        record = _validate_model(CheckpointRecord, data, "checkpoint")
        e = record.entry
        if (e.app_id, e.ledger_id, e.stream_key, e.version) != (
            app_id,
            ledger_id,
            stream_key,
            version,
        ):
            raise StorageUnavailableError("Receiver checkpoint identity does not match request")
        return record

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        if self._halted_incidents_cache is None:
            raw_page = await self._get_json(
                "/incidents",
                params={"halted": "true", "limit": self._incidents_limit},
                allow_404=True,
            )
            cache: dict[tuple[str, str, str], SecurityIncident] = {}
            if raw_page is not None:
                page = _validate_model(SecurityIncidentPage, raw_page, "incident page")
                for inc in page.items:
                    if sid := halt_stream_id(inc):
                        cache.setdefault(sid, inc)
            self._halted_incidents_cache = cache
        cached = self._halted_incidents_cache.get((app_id, ledger_id, stream_key))
        if cached is not None:
            return cached
        cursor, _ = await self.get_cursor(app_id, ledger_id, stream_key)
        if cursor is None or cursor.status != "halted":
            return None
        return _validate_model(
            SecurityIncident,
            {
                "incident_id": "cursor-halted",
                "detected_at": cursor.halted_at or cursor.updated_at,
                "reason": cursor.halted_reason or "stream_halted",
                "app_id": cursor.app_id,
                "ledger_id": cursor.ledger_id,
                "stream_key": cursor.stream_key,
                "version": cursor.last_version or None,
                "halted": True,
                "raw_event": {},
            },
            "halt incident",
        )

    async def discover_streams(self, app_id: str, ledger_id: str) -> DiscoveredStreams:
        """Discover Stream keys and refreshed authoritative Stream Cursors via GET /checkpoints."""
        return DiscoveredStreams.from_cursors(await self.list_stream_cursors(app_id, ledger_id))

    async def list_stream_cursors(self, app_id: str, ledger_id: str) -> list[StreamCursor]:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        cursors: list[StreamCursor] = []
        offset = 0
        while True:
            page = await self.list_cursors(
                app_id=app_clean, ledger_id=ledger_clean, limit=1000, offset=offset
            )
            for cur in page.items:
                if (cur.app_id, cur.ledger_id) != (app_clean, ledger_clean):
                    raise StorageUnavailableError("Receiver cursor identity does not match request")
            cursors.extend(page.items)
            if not page.has_more or not page.items:
                break
            offset += len(page.items)
        return await WormStreamView(self).refresh_cursors(
            cursors, concurrency=_CURSOR_PROBE_CONCURRENCY
        )
