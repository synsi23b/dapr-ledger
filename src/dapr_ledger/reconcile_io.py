from __future__ import annotations

import argparse
import asyncio
import inspect
import logging
import math
import os
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import quote

import httpx2
from pydantic import BaseModel, Field, ValidationError

from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.azure import AzureKeyVaultKeyResolver, download_blobs_with_prefix
from dapr_ledger.dapr_http import (
    resolve_dapr_http_url,
    validate_dapr_url,
    validate_path_segment,
)
from dapr_ledger.dapr_state import DaprStateLedgerStorage
from dapr_ledger.errors import LedgerTamperedError, StorageUnavailableError
from dapr_ledger.models import (
    CheckpointRecord,
    SecurityIncident,
    StreamCursor,
    StreamCursorPage,
    validate_identifier,
)
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.postgres import PostgresLedgerStorage
from dapr_ledger.publisher import DaprEventPublisher, EventPublisher
from dapr_ledger.signing import KeyResolver, LocalPemKeyResolver, LocalSigner
from dapr_ledger.storage import LedgerStorage, _encode_seg, checkpoint_blob_name, halt_blob_name
from dapr_ledger.verification import checkpoint_records_equivalent

logger = logging.getLogger(__name__)

_TRANSIENT_HTTP_STATUSES = frozenset({429, 502, 503, 504})
_CURSOR_PROBE_CONCURRENCY = 16


class WormStreamReader(Protocol):
    """Read-only seam for loading WORM checkpoints, cursor, and halt state for one stream."""

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None: ...

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None: ...

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]: ...

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None: ...


class WormLedgerReader(WormStreamReader, Protocol):
    """Extended WORM reader capable of listing stream cursors for an entire ledger."""

    async def list_stream_cursors(self, app_id: str, ledger_id: str) -> list[StreamCursor]: ...

    async def close(self) -> None: ...


class LoadedWormStream(BaseModel):
    """Loaded WORM checkpoints, cursor, halt marker, and missing versions for one stream."""

    records: list[CheckpointRecord]
    cursor: StreamCursor | None = None
    halt_incident: SecurityIncident | None = None
    missing_versions: list[int] = Field(default_factory=list)


def _require_default_azure_credential() -> type[Any]:
    try:
        from azure.identity.aio import DefaultAzureCredential
    except ImportError as exc:
        raise ImportError(
            'Entra Managed Identity auth requires the "azure" extra: '
            'pip install "dapr-ledger[azure]"'
        ) from exc
    return DefaultAzureCredential


def _require_async_mongo_client() -> type[Any]:
    try:
        from pymongo import AsyncMongoClient
    except ImportError as exc:
        raise ImportError(
            'MongoLedgerStorage requires the "mongo" extra: pip install "dapr-ledger[mongo]"'
        ) from exc
    return AsyncMongoClient


async def _close_obj(obj: Any) -> None:
    if obj is None:
        return
    close_fn = getattr(obj, "close", None)
    if callable(close_fn):
        res = close_fn()
        if inspect.isawaitable(res):
            await res
        return
    aclose_fn = getattr(obj, "aclose", None)
    if callable(aclose_fn):
        res = aclose_fn()
        if inspect.isawaitable(res):
            await res


async def wait_for_dapr_sidecar(
    dapr_http_url: str,
    *,
    api_token: str | None = None,
    timeout_seconds: float = 30.0,
    poll_interval_seconds: float = 0.5,
    client: httpx2.AsyncClient | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
    sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
) -> None:
    """Poll the Dapr sidecar outbound health endpoint until it responds 2xx or times out."""
    base = validate_dapr_url(dapr_http_url)
    if timeout_seconds <= 0:
        return
    url = f"{base}/v1.0/healthz/outbound"
    headers = {"dapr-api-token": api_token.strip()} if api_token and api_token.strip() else None
    owns_client = client is None
    http = client or httpx2.AsyncClient(timeout=min(2.0, timeout_seconds), transport=transport)
    deadline = time.monotonic() + timeout_seconds
    last_exc: Exception | None = None
    try:
        while True:
            try:
                resp = await http.get(url, headers=headers)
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
    finally:
        if owns_client:
            await http.aclose()


async def shutdown_dapr_sidecar(
    dapr_http_url: str,
    *,
    api_token: str | None = None,
    timeout_seconds: float = 5.0,
    client: httpx2.AsyncClient | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
) -> bool:
    """Request clean Dapr sidecar shutdown for one-shot Jobs without masking job exit codes."""
    base = validate_dapr_url(dapr_http_url)
    url = f"{base}/v1.0/shutdown"
    headers = {"dapr-api-token": api_token.strip()} if api_token and api_token.strip() else None
    owns_client = client is None
    http = client or httpx2.AsyncClient(timeout=timeout_seconds, transport=transport)
    try:
        resp = await http.post(url, headers=headers)
        if 200 <= resp.status_code < 300:
            return True
        logger.warning("Dapr sidecar shutdown returned HTTP %s", resp.status_code)
        return False
    except httpx2.HTTPError as exc:
        logger.warning("Dapr sidecar shutdown request failed: %s", exc)
        return False
    finally:
        if owns_client:
            await http.aclose()


def _stream_path(app_id: str, ledger_id: str, stream_key: str) -> str:
    return (
        f"/checkpoints/{quote(app_id, safe='')}/"
        f"{quote(ledger_id, safe='')}/{quote(stream_key, safe='')}"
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


class ReceiverHttpWormReader:
    """Production HTTP WormLedgerReader backed by CheckpointReceiver's read endpoints."""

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
        self._timeout_seconds = float(timeout_seconds)
        self._max_retries = max_retries
        self._retry_base_delay = float(retry_base_delay)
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
        if self._owned_client is not None and not self._owned_client.is_closed:
            await self._owned_client.aclose()
        self._owned_client = None
        if self._owned_credential is not None:
            await _close_obj(self._owned_credential)
            self._owned_credential = None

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
            except ValueError as exc:
                raise StorageUnavailableError(f"Invalid JSON from receiver {path}: {exc}") from exc
        raise AssertionError("unreachable")  # pragma: no cover

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        data = await self._get_json(_stream_path(app_id, ledger_id, stream_key), allow_404=True)
        if data is None:
            return None, None
        return StreamCursor.model_validate(data), None

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        data = await self._get_json(
            f"{_stream_path(app_id, ledger_id, stream_key)}/{version}", allow_404=True
        )
        if data is None:
            return None
        return CheckpointRecord.model_validate(data)

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        return None

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        if self._halted_incidents_cache is None:
            raw_list = await self._get_json("/incidents", params={"limit": 200}, allow_404=True)
            cache: dict[tuple[str, str, str], SecurityIncident] = {}
            if isinstance(raw_list, list):
                for item in raw_list:
                    inc = SecurityIncident.model_validate(item)
                    if inc.halted and inc.app_id and inc.ledger_id and inc.stream_key:
                        cache.setdefault((inc.app_id, inc.ledger_id, inc.stream_key), inc)
            self._halted_incidents_cache = cache
        cached = self._halted_incidents_cache.get((app_id, ledger_id, stream_key))
        if cached is not None:
            return cached
        cursor, _ = await self.get_cursor(app_id, ledger_id, stream_key)
        if cursor is None or cursor.status != "halted":
            return None
        return SecurityIncident(
            incident_id="cursor-halted",
            detected_at=cursor.halted_at or cursor.updated_at,
            reason=cursor.halted_reason or "stream_halted",
            app_id=cursor.app_id,
            ledger_id=cursor.ledger_id,
            stream_key=cursor.stream_key,
            version=cursor.last_version or None,
            halted=True,
            raw_event={},
        )

    async def _fast_forward_cursor(
        self, cursor: StreamCursor, sem: asyncio.Semaphore
    ) -> StreamCursor | None:
        if cursor.status == "halted":
            return cursor
        async with sem:
            latest_rec: CheckpointRecord | None = None
            probe_ver = cursor.last_version + 1
            while True:
                rec = await self.get_checkpoint(
                    cursor.app_id, cursor.ledger_id, cursor.stream_key, probe_ver
                )
                if rec is None:
                    break
                latest_rec = rec
                probe_ver += 1
            if latest_rec is None and cursor.last_version >= 1:
                latest_rec = await self.get_checkpoint(
                    cursor.app_id, cursor.ledger_id, cursor.stream_key, cursor.last_version
                )
            if latest_rec is None:
                for cand in dict.fromkeys((cursor.start_version, 1)):
                    if cand < 1 or cand == cursor.last_version:
                        continue
                    rec = await self.get_checkpoint(
                        cursor.app_id, cursor.ledger_id, cursor.stream_key, cand
                    )
                    if rec is not None:
                        latest_rec = rec
                        probe_ver = cand + 1
                        while (
                            nxt := await self.get_checkpoint(
                                cursor.app_id, cursor.ledger_id, cursor.stream_key, probe_ver
                            )
                        ) is not None:
                            latest_rec = nxt
                            probe_ver += 1
                        break
            if latest_rec is None:
                return None
        return cursor.model_copy(
            update={
                "start_version": latest_rec.start_version,
                "last_version": latest_rec.entry.version,
                "last_entry_hash": latest_rec.entry_hash,
                "last_checkpoint_hash": latest_rec.checkpoint_hash,
                "updated_at": latest_rec.accepted_at,
            }
        )

    async def list_stream_cursors(self, app_id: str, ledger_id: str) -> list[StreamCursor]:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        cursors: list[StreamCursor] = []
        offset = 0
        limit = 1000
        while True:
            data = await self._get_json(
                "/checkpoints",
                params={
                    "app_id": app_clean,
                    "ledger_id": ledger_clean,
                    "limit": limit,
                    "offset": offset,
                },
            )
            page = StreamCursorPage.model_validate(data)
            cursors.extend(page.items)
            if not page.has_more or not page.items:
                break
            offset += len(page.items)
        sem = asyncio.Semaphore(_CURSOR_PROBE_CONCURRENCY)
        gathered = await asyncio.gather(*(self._fast_forward_cursor(c, sem) for c in cursors))
        return [c for c in gathered if c is not None]


def _synthesize_cursor(
    app_id: str,
    ledger_id: str,
    stream_key: str,
    recs_by_ver: Mapping[int, CheckpointRecord],
    halt_inc: SecurityIncident | None,
) -> StreamCursor | None:
    if not recs_by_ver and halt_inc is None:
        return None
    if not recs_by_ver and halt_inc is not None:
        return StreamCursor(
            app_id=app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            start_version=halt_inc.version or 1,
            last_version=0,
            last_entry_hash="",
            last_checkpoint_hash="",
            status="halted",
            halted_reason=halt_inc.reason,
            halted_at=halt_inc.detected_at,
            updated_at=halt_inc.detected_at,
        )
    tip = recs_by_ver[max(recs_by_ver)]
    return StreamCursor(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        start_version=tip.start_version,
        last_version=tip.entry.version,
        last_entry_hash=tip.entry_hash,
        last_checkpoint_hash=tip.checkpoint_hash,
        status="halted" if halt_inc is not None else "active",
        halted_reason=halt_inc.reason if halt_inc is not None else None,
        halted_at=halt_inc.detected_at if halt_inc is not None else None,
        updated_at=tip.accepted_at,
    )


class JsonlWormReader:
    """Offline WormLedgerReader reading append-only JSONL WORM logs directly."""

    def __init__(
        self,
        checkpoints_path: Path | str,
        *,
        incidents_path: Path | str | None = None,
    ) -> None:
        self.checkpoints_path = Path(checkpoints_path)
        self.incidents_path = (
            Path(incidents_path)
            if incidents_path is not None
            else (
                cand
                if (cand := self.checkpoints_path.with_name("incidents.jsonl")).is_file()
                else None
            )
        )
        self._records: dict[tuple[str, str, str], dict[int, CheckpointRecord]] = {}
        self._halts: dict[tuple[str, str, str], SecurityIncident] = {}
        self._loaded = False

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        if not self.checkpoints_path.is_file():
            raise FileNotFoundError(f"WORM checkpoints JSONL not found: {self.checkpoints_path}")
        for lineno, raw in enumerate(self.checkpoints_path.read_bytes().splitlines(), start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                rec = CheckpointRecord.model_validate_json(stripped)
            except (ValidationError, ValueError) as exc:
                raise LedgerTamperedError("__worm__", [f"corrupted_jsonl_line:{lineno}"]) from exc
            sid = (rec.entry.app_id, rec.entry.ledger_id, rec.entry.stream_key)
            by_ver = self._records.setdefault(sid, {})
            existing = by_ver.get(rec.entry.version)
            if existing is not None:
                reason = (
                    f"duplicate_version:v{rec.entry.version}"
                    if checkpoint_records_equivalent(existing, rec)
                    else f"fork_detected:v{rec.entry.version}"
                )
                raise LedgerTamperedError(rec.entry.stream_key, [reason])
            by_ver[rec.entry.version] = rec

        if self.incidents_path is not None and self.incidents_path.is_file():
            for lineno, raw in enumerate(self.incidents_path.read_bytes().splitlines(), start=1):
                stripped = raw.strip()
                if not stripped:
                    continue
                try:
                    inc = SecurityIncident.model_validate_json(stripped)
                except (ValidationError, ValueError) as exc:
                    raise LedgerTamperedError(
                        "__worm__", [f"corrupted_incident_jsonl_line:{lineno}"]
                    ) from exc
                if inc.halted and inc.app_id and inc.ledger_id and inc.stream_key:
                    self._halts.setdefault((inc.app_id, inc.ledger_id, inc.stream_key), inc)
        self._loaded = True

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        self._ensure_loaded()
        return self._records.get((app_id, ledger_id, stream_key), {}).get(version)

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        self._ensure_loaded()
        by_ver = self._records.get((app_id, ledger_id, stream_key))
        if not by_ver:
            return None
        return by_ver[max(by_ver)]

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        self._ensure_loaded()
        return self._halts.get((app_id, ledger_id, stream_key))

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        self._ensure_loaded()
        sid = (app_id, ledger_id, stream_key)
        cursor = _synthesize_cursor(
            app_id, ledger_id, stream_key, self._records.get(sid, {}), self._halts.get(sid)
        )
        return cursor, None

    async def list_stream_cursors(self, app_id: str, ledger_id: str) -> list[StreamCursor]:
        self._ensure_loaded()
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        keys = {
            sid
            for sid in (*self._records.keys(), *self._halts.keys())
            if sid[0] == app_clean and sid[1] == ledger_clean
        }
        cursors: list[StreamCursor] = []
        for sid in sorted(keys):
            cur = _synthesize_cursor(
                sid[0], sid[1], sid[2], self._records.get(sid, {}), self._halts.get(sid)
            )
            if cur is not None:
                cursors.append(cur)
        return cursors

    async def close(self) -> None:
        return None


class AzureBlobWormReader:
    """Read-only WormLedgerReader scanning Azure Blob WORM containers without cursors."""

    def __init__(
        self,
        *,
        connection_string: str | None = None,
        account_url: str | None = None,
        checkpoints_container: str = "checkpoints",
        incidents_container: str = "incidents",
        blob_service_client: Any = None,
    ) -> None:
        self._connection_string = connection_string
        self._account_url = account_url
        self._checkpoints_container = checkpoints_container
        self._incidents_container = incidents_container
        self._blob_service_client = blob_service_client
        self._loaded_ledgers: set[tuple[str, str]] = set()
        self._records: dict[tuple[str, str, str], dict[int, CheckpointRecord]] = {}
        self._halts: dict[tuple[str, str, str], SecurityIncident] = {}

    async def _ensure_ledger_loaded(self, app_id: str, ledger_id: str) -> None:
        pair = (app_id, ledger_id)
        if pair in self._loaded_ledgers:
            return
        cp_prefix = f"{_encode_seg(app_id)}/{_encode_seg(ledger_id)}/"
        cp_blobs = await download_blobs_with_prefix(
            container_name=self._checkpoints_container,
            prefix=cp_prefix,
            connection_string=self._connection_string,
            account_url=self._account_url,
            blob_service_client=self._blob_service_client,
            caller_name="AzureBlobWormReader",
        )
        for name, raw in cp_blobs:
            try:
                rec = CheckpointRecord.model_validate_json(raw)
            except (ValidationError, ValueError) as exc:
                raise LedgerTamperedError(
                    "__worm__", [f"corrupted_checkpoint_blob:{name}"]
                ) from exc
            expected_name = checkpoint_blob_name(
                rec.entry.app_id, rec.entry.ledger_id, rec.entry.stream_key, rec.entry.version
            )
            if name != expected_name:
                raise LedgerTamperedError(
                    rec.entry.stream_key, [f"blob_path_mismatch:expected_{expected_name}"]
                )
            sid = (rec.entry.app_id, rec.entry.ledger_id, rec.entry.stream_key)
            by_ver = self._records.setdefault(sid, {})
            existing = by_ver.get(rec.entry.version)
            if existing is not None:
                reason = (
                    f"duplicate_version:v{rec.entry.version}"
                    if checkpoint_records_equivalent(existing, rec)
                    else f"fork_detected:v{rec.entry.version}"
                )
                raise LedgerTamperedError(rec.entry.stream_key, [reason])
            by_ver[rec.entry.version] = rec

        halt_prefix = f"halts/{_encode_seg(app_id)}/{_encode_seg(ledger_id)}/"
        halt_blobs = await download_blobs_with_prefix(
            container_name=self._incidents_container,
            prefix=halt_prefix,
            connection_string=self._connection_string,
            account_url=self._account_url,
            blob_service_client=self._blob_service_client,
            caller_name="AzureBlobWormReader",
        )
        for name, raw in halt_blobs:
            try:
                inc = SecurityIncident.model_validate_json(raw)
            except (ValidationError, ValueError) as exc:
                raise LedgerTamperedError("__worm__", [f"corrupted_halt_blob:{name}"]) from exc
            if (
                not inc.halted
                or not (inc.app_id and inc.ledger_id and inc.stream_key)
                or name != halt_blob_name(inc.app_id, inc.ledger_id, inc.stream_key)
            ):
                raise LedgerTamperedError(
                    inc.stream_key or "__worm__", [f"invalid_halt_blob:{name}"]
                )
            self._halts.setdefault((inc.app_id, inc.ledger_id, inc.stream_key), inc)
        self._loaded_ledgers.add(pair)

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        await self._ensure_ledger_loaded(app_id, ledger_id)
        return self._records.get((app_id, ledger_id, stream_key), {}).get(version)

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        await self._ensure_ledger_loaded(app_id, ledger_id)
        by_ver = self._records.get((app_id, ledger_id, stream_key))
        if not by_ver:
            return None
        return by_ver[max(by_ver)]

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        await self._ensure_ledger_loaded(app_id, ledger_id)
        return self._halts.get((app_id, ledger_id, stream_key))

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        await self._ensure_ledger_loaded(app_id, ledger_id)
        sid = (app_id, ledger_id, stream_key)
        cursor = _synthesize_cursor(
            app_id, ledger_id, stream_key, self._records.get(sid, {}), self._halts.get(sid)
        )
        return cursor, None

    async def list_stream_cursors(self, app_id: str, ledger_id: str) -> list[StreamCursor]:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        await self._ensure_ledger_loaded(app_clean, ledger_clean)
        keys = {
            sid
            for sid in (*self._records.keys(), *self._halts.keys())
            if sid[0] == app_clean and sid[1] == ledger_clean
        }
        cursors: list[StreamCursor] = []
        for sid in sorted(keys):
            cur = _synthesize_cursor(
                sid[0], sid[1], sid[2], self._records.get(sid, {}), self._halts.get(sid)
            )
            if cur is not None:
                cursors.append(cur)
        return cursors

    async def close(self) -> None:
        return None


def _parse_bool(raw: str | None, *, default: bool = False) -> bool:
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _split_csv(raw: str | None) -> tuple[str, ...]:
    if not raw or not raw.strip():
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the CLI parser for the dapr-ledger-reconcile pre-start gate."""
    parser = argparse.ArgumentParser(
        prog="dapr-ledger-reconcile",
        description="Pre-start ledger verification and WORM disaster-recovery gate.",
    )
    parser.add_argument("--app-id", help="Producer app_id (default: DAPR_APP_ID / APP_ID)")
    parser.add_argument(
        "--ledger-id",
        action="append",
        dest="ledger_ids",
        help="Target ledger_id (repeatable; default: LEDGER_IDS or LEDGER_ID)",
    )
    parser.add_argument(
        "--stream",
        action="append",
        dest="streams",
        help="Optional stream_key filter (repeatable; default: RECONCILE_STREAMS)",
    )
    mode_grp = parser.add_mutually_exclusive_group()
    mode_grp.add_argument(
        "--mode",
        choices=("verify", "restore"),
        help="Gate mode: 'verify' (fail-closed default) or 'restore' (hydrate DB from WORM)",
    )
    mode_grp.add_argument(
        "--restore",
        action="store_true",
        help="Shortcut for --mode restore (run only with live producer replicas at 0)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview restore or ahead-replay actions without writing to storage or Pub/Sub",
    )
    parser.add_argument(
        "--no-replay-ahead",
        action="store_true",
        help="Skip re-publishing verified producer_ahead entries to Dapr Pub/Sub",
    )
    parser.add_argument(
        "--storage-backend",
        choices=("dapr", "postgres", "mongo"),
        help="Producer LedgerStorage backend (default: LEDGER_STORAGE_BACKEND or auto-detect)",
    )
    parser.add_argument("--dapr-url", help="Dapr sidecar HTTP URL (default: DAPR_HTTP_URL/PORT)")
    parser.add_argument("--dapr-api-token", help="Optional Dapr sidecar API token")
    parser.add_argument("--statestore", help="Dapr state store name (default: statestore)")
    parser.add_argument("--pubsub", help="Dapr pubsub component name (default: pubsub)")
    parser.add_argument("--topic", help="Dapr pubsub topic (default: ledger-entries)")
    parser.add_argument("--ordering-metadata-key", help="Optional Dapr ordering metadata key")
    parser.add_argument(
        "--dapr-wait-timeout",
        type=float,
        help="Seconds to wait for daprd outbound health (default: 30.0)",
    )
    parser.add_argument(
        "--shutdown-dapr-sidecar",
        action="store_true",
        default=None,
        help="POST /v1.0/shutdown to daprd when exiting (for one-shot Jobs)",
    )
    parser.add_argument("--postgres-dsn", help="PostgreSQL connection string")
    parser.add_argument("--postgres-schema", help="PostgreSQL schema (default: public)")
    parser.add_argument("--postgres-table-prefix", help="PostgreSQL table prefix")
    parser.add_argument(
        "--postgres-auto-create-tables",
        action="store_true",
        default=None,
        help="Allow PostgresLedgerStorage DDL creation (disabled by default)",
    )
    parser.add_argument("--mongo-uri", help="MongoDB connection URI")
    parser.add_argument("--mongo-db", help="MongoDB database name")
    parser.add_argument("--mongo-outbox-collection", help="MongoDB outbox collection name")
    parser.add_argument(
        "--mongo-auto-create-indexes",
        action="store_true",
        default=None,
        help="Allow MongoLedgerStorage index creation (disabled by default)",
    )
    parser.add_argument(
        "--worm-source",
        choices=("receiver", "azure", "jsonl"),
        help="Authoritative WORM source (default: WORM_SOURCE or receiver)",
    )
    parser.add_argument(
        "--receiver-url", help="CheckpointReceiver HTTP URL (default: RECEIVER_URL)"
    )
    parser.add_argument("--receiver-bearer-token", help="Static Bearer JWT for CheckpointReceiver")
    parser.add_argument("--receiver-entra-scope", help="Entra scope for DefaultAzureCredential")
    parser.add_argument("--receiver-actor", help="Dev X-Actor header when no token/scope is set")
    parser.add_argument("--receiver-roles", help="Dev X-Roles header when no token/scope is set")
    parser.add_argument("--http-timeout", type=float, help="Receiver HTTP timeout seconds")
    parser.add_argument("--http-retries", type=int, help="Receiver HTTP transient retries")
    parser.add_argument("--worm-jsonl", type=Path, help="Path to WORM checkpoints.jsonl")
    parser.add_argument("--incidents-jsonl", type=Path, help="Optional WORM incidents.jsonl")
    parser.add_argument("--azure-account-url", help="Azure Blob Storage account URL")
    parser.add_argument("--azure-connection-string", help="Azure Blob Storage connection string")
    parser.add_argument("--checkpoints-container", help="Azure WORM checkpoints container")
    parser.add_argument("--incidents-container", help="Azure WORM incidents container")
    parser.add_argument(
        "--key-resolver-backend",
        choices=("local", "azure"),
        help="KeyResolver backend (default: KEY_RESOLVER_BACKEND or auto-detect)",
    )
    parser.add_argument("--public-key-path", type=Path, help="Local public PEM file or directory")
    parser.add_argument("--signing-key-path", type=Path, help="Optional signing key PEM fallback")
    parser.add_argument("--key-vault-allowed-hosts", help="Comma-separated Key Vault hosts")
    parser.add_argument("--key-vault-allowed-key-names", help="Comma-separated Key Vault key names")
    parser.add_argument(
        "--allowed-key-id",
        action="append",
        dest="allowed_key_ids",
        help="Optional allowlisted key_id (repeatable)",
    )
    parser.add_argument("--allowlist-path", type=Path, help="Optional allowlist JSON file path")
    parser.add_argument(
        "--allow-chain-reset",
        action="store_true",
        default=None,
        help="Allow non-genesis entries/checkpoints with prev_hash=None (in-place continuation)",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    return parser


@dataclass(frozen=True)
class ReconcileGateConfig:
    """Resolved runtime configuration for the pre-start reconciliation gate."""

    app_id: str
    ledger_ids: tuple[str, ...]
    streams: tuple[str, ...]
    mode: Literal["verify", "restore"]
    dry_run: bool
    replay_ahead: bool
    storage_backend: Literal["dapr", "postgres", "mongo"]
    has_dapr_sidecar: bool
    dapr_http_url: str | None
    dapr_api_token: str | None
    statestore: str
    pubsub: str
    topic: str
    ordering_metadata_key: str | None
    dapr_wait_timeout: float
    shutdown_dapr_sidecar: bool
    postgres_dsn: str | None
    postgres_schema: str
    postgres_table_prefix: str
    postgres_auto_create_tables: bool
    mongo_uri: str | None
    mongo_db: str | None
    mongo_outbox_collection: str
    mongo_auto_create_indexes: bool
    worm_source: Literal["receiver", "azure", "jsonl"]
    receiver_url: str | None
    receiver_bearer_token: str | None
    receiver_entra_scope: str | None
    receiver_actor: str
    receiver_roles: str | None
    http_timeout: float
    http_retries: int
    worm_jsonl: Path | None
    incidents_jsonl: Path | None
    azure_account_url: str | None
    azure_connection_string: str | None
    checkpoints_container: str
    incidents_container: str
    key_resolver_backend: Literal["local", "azure"]
    public_key_path: Path | None
    signing_key_path: Path | None
    key_vault_allowed_hosts: tuple[str, ...]
    key_vault_allowed_key_names: tuple[str, ...]
    allowed_key_ids: tuple[str, ...] | None
    allowlist_path: Path | None
    json_output: bool
    _environ: dict[str, str]
    allow_chain_reset: bool = False

    @classmethod
    def from_env_and_args(
        cls,
        argv: Sequence[str] | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> ReconcileGateConfig:
        env = dict(os.environ if environ is None else environ)
        args = build_arg_parser().parse_args(list(argv) if argv is not None else None)

        raw_app = args.app_id or env.get("DAPR_APP_ID", "").strip() or env.get("APP_ID", "").strip()
        if not raw_app:
            raise ValueError("app_id is required (--app-id, DAPR_APP_ID, or APP_ID)")
        app_id = validate_identifier(raw_app.strip(), field_name="app_id")

        raw_ledgers = (
            tuple(args.ledger_ids)
            if args.ledger_ids
            else _split_csv(env.get("LEDGER_IDS") or env.get("LEDGER_ID"))
        )
        if not raw_ledgers:
            raise ValueError(
                "At least one ledger_id is required (--ledger-id, LEDGER_IDS, or LEDGER_ID)"
            )
        ledger_ids = tuple(
            validate_identifier(lid, field_name="ledger_id", is_ledger_id=True)
            for lid in raw_ledgers
        )

        raw_streams = (
            tuple(args.streams) if args.streams else _split_csv(env.get("RECONCILE_STREAMS"))
        )
        streams = tuple(validate_identifier(s, field_name="stream_key") for s in raw_streams)

        if args.restore:
            mode_raw = "restore"
        elif args.mode is not None:
            mode_raw = args.mode
        else:
            mode_raw = env.get("RECONCILE_MODE", "verify").strip().lower() or "verify"
        if mode_raw not in ("verify", "restore"):
            raise ValueError(f"Unsupported RECONCILE_MODE: {mode_raw!r} (expected verify/restore)")
        mode: Literal["verify", "restore"] = mode_raw  # type: ignore[assignment]

        dry_run = bool(args.dry_run or _parse_bool(env.get("RECONCILE_DRY_RUN"), default=False))
        replay_ahead = (
            False
            if args.no_replay_ahead
            else _parse_bool(env.get("RECONCILE_REPLAY_AHEAD"), default=True)
        )

        postgres_dsn = (
            args.postgres_dsn
            or env.get("POSTGRES_DSN", "").strip()
            or env.get("POSTGRES_URL", "").strip()
            or env.get("DATABASE_URL", "").strip()
            or None
        )
        mongo_uri = (
            args.mongo_uri
            or env.get("MONGO_URI", "").strip()
            or env.get("MONGO_URL", "").strip()
            or None
        )
        mongo_db = (
            args.mongo_db
            or env.get("MONGO_DB", "").strip()
            or env.get("MONGO_DATABASE", "").strip()
            or None
        )

        backend_raw = args.storage_backend or env.get("LEDGER_STORAGE_BACKEND", "").strip().lower()
        if not backend_raw:
            if postgres_dsn:
                backend_raw = "postgres"
            elif mongo_uri:
                backend_raw = "mongo"
            else:
                backend_raw = "dapr"
        if backend_raw not in ("dapr", "postgres", "mongo"):
            raise ValueError(f"Unsupported storage backend: {backend_raw!r}")
        storage_backend: Literal["dapr", "postgres", "mongo"] = backend_raw  # type: ignore[assignment]

        shutdown_dapr = (
            args.shutdown_dapr_sidecar
            if args.shutdown_dapr_sidecar is not None
            else _parse_bool(env.get("DAPR_SHUTDOWN_ON_EXIT"), default=False)
        )
        dapr_env_present = bool(
            args.dapr_url
            or env.get("DAPR_HTTP_URL", "").strip()
            or env.get("DAPR_HTTP_PORT", "").strip()
            or shutdown_dapr
        )
        has_dapr_sidecar = storage_backend == "dapr" or dapr_env_present
        dapr_http_url = (
            resolve_dapr_http_url(args.dapr_url, environ=env) if has_dapr_sidecar else None
        )
        dapr_api_token = (
            args.dapr_api_token.strip() or None
            if args.dapr_api_token is not None
            else (env.get("DAPR_API_TOKEN", "").strip() or None)
        )

        wait_timeout_raw = (
            args.dapr_wait_timeout
            if args.dapr_wait_timeout is not None
            else float(env.get("DAPR_WAIT_TIMEOUT_SECONDS", "30.0").strip() or "30.0")
        )
        if not math.isfinite(wait_timeout_raw) or wait_timeout_raw < 0:
            raise ValueError("dapr_wait_timeout must be finite and >= 0")

        worm_raw = args.worm_source or env.get("WORM_SOURCE", "receiver").strip().lower()
        if worm_raw not in ("receiver", "azure", "jsonl"):
            raise ValueError(f"Unsupported WORM_SOURCE: {worm_raw!r}")
        worm_source: Literal["receiver", "azure", "jsonl"] = worm_raw  # type: ignore[assignment]

        receiver_url = (
            validate_dapr_url(args.receiver_url)
            if args.receiver_url
            else (
                validate_dapr_url(env.get("RECEIVER_URL", "").strip() or "http://localhost:8000")
                if worm_source == "receiver"
                else None
            )
        )
        http_timeout = (
            args.http_timeout
            if args.http_timeout is not None
            else float(env.get("RECEIVER_HTTP_TIMEOUT_SECONDS", "10.0").strip() or "10.0")
        )
        if not math.isfinite(http_timeout) or http_timeout <= 0:
            raise ValueError("http_timeout must be finite and > 0")
        http_retries = (
            args.http_retries
            if args.http_retries is not None
            else int(env.get("RECEIVER_HTTP_RETRIES", "4").strip() or "4")
        )
        if http_retries < 1:
            raise ValueError("http_retries must be >= 1")

        worm_jsonl = args.worm_jsonl or (
            Path(raw) if (raw := env.get("CHECKPOINT_WORM_FILE", "").strip()) else None
        )
        incidents_jsonl = args.incidents_jsonl or (
            Path(raw) if (raw := env.get("CHECKPOINT_INCIDENTS_FILE", "").strip()) else None
        )
        azure_account_url = (
            args.azure_account_url or env.get("AZURE_STORAGE_ACCOUNT_URL", "").strip() or None
        )
        azure_conn_str = (
            args.azure_connection_string
            or env.get("AZURE_STORAGE_CONNECTION_STRING", "").strip()
            or None
        )

        kv_hosts = _split_csv(args.key_vault_allowed_hosts or env.get("KEY_VAULT_ALLOWED_HOSTS"))
        kv_names = _split_csv(
            args.key_vault_allowed_key_names or env.get("KEY_VAULT_ALLOWED_KEY_NAMES")
        )
        kr_raw = (
            args.key_resolver_backend
            or env.get("KEY_RESOLVER_BACKEND", "").strip().lower()
            or ("azure" if kv_hosts else "local")
        )
        if kr_raw not in ("local", "azure"):
            raise ValueError(f"Unsupported KEY_RESOLVER_BACKEND: {kr_raw!r}")
        key_resolver_backend: Literal["local", "azure"] = kr_raw  # type: ignore[assignment]

        pub_key_path = args.public_key_path or (
            Path(raw) if (raw := env.get("LOCAL_PUBLIC_KEY_PATH", "").strip()) else None
        )
        sig_key_path = args.signing_key_path or (
            Path(raw) if (raw := env.get("SIGNING_KEY_PATH", "").strip()) else None
        )
        allowed_kids = (
            tuple(args.allowed_key_ids)
            if args.allowed_key_ids
            else (_split_csv(env.get("ALLOWED_KEY_IDS")) or None)
        )
        allowlist_path = args.allowlist_path or (
            Path(raw) if (raw := env.get("ALLOWLIST_PATH", "").strip()) else None
        )

        json_output = bool(args.json or env.get("LOG_FORMAT", "").strip().lower() == "json")
        allow_chain_reset = (
            args.allow_chain_reset
            if args.allow_chain_reset is not None
            else _parse_bool(env.get("ALLOW_CHAIN_RESET"), default=False)
        )

        return cls(
            app_id=app_id,
            ledger_ids=ledger_ids,
            streams=streams,
            mode=mode,
            dry_run=dry_run,
            replay_ahead=replay_ahead,
            storage_backend=storage_backend,
            has_dapr_sidecar=has_dapr_sidecar,
            dapr_http_url=dapr_http_url,
            dapr_api_token=dapr_api_token,
            statestore=validate_path_segment(
                args.statestore or env.get("DAPR_STATESTORE_NAME", "").strip() or "statestore",
                "statestore",
            ),
            pubsub=validate_path_segment(
                args.pubsub or env.get("DAPR_PUBSUB_NAME", "").strip() or "pubsub",
                "pubsub",
            ),
            topic=validate_path_segment(
                args.topic or env.get("LEDGER_TOPIC", "").strip() or "ledger-entries",
                "topic",
            ),
            ordering_metadata_key=(
                args.ordering_metadata_key
                or env.get("DAPR_ORDERING_METADATA_KEY", "").strip()
                or None
            ),
            dapr_wait_timeout=wait_timeout_raw,
            shutdown_dapr_sidecar=shutdown_dapr,
            postgres_dsn=postgres_dsn,
            postgres_schema=(
                args.postgres_schema or env.get("POSTGRES_SCHEMA", "").strip() or "public"
            ),
            postgres_table_prefix=(
                args.postgres_table_prefix
                or env.get("POSTGRES_TABLE_PREFIX", "").strip()
                or "dapr_ledger"
            ),
            postgres_auto_create_tables=(
                args.postgres_auto_create_tables
                if args.postgres_auto_create_tables is not None
                else _parse_bool(env.get("POSTGRES_AUTO_CREATE_TABLES"), default=False)
            ),
            mongo_uri=mongo_uri,
            mongo_db=mongo_db,
            mongo_outbox_collection=(
                args.mongo_outbox_collection
                or env.get("MONGO_OUTBOX_COLLECTION", "").strip()
                or "dapr_ledger_outbox"
            ),
            mongo_auto_create_indexes=(
                args.mongo_auto_create_indexes
                if args.mongo_auto_create_indexes is not None
                else _parse_bool(env.get("MONGO_AUTO_CREATE_INDEXES"), default=False)
            ),
            worm_source=worm_source,
            receiver_url=receiver_url,
            receiver_bearer_token=(
                args.receiver_bearer_token or env.get("RECEIVER_BEARER_TOKEN", "").strip() or None
            ),
            receiver_entra_scope=(
                args.receiver_entra_scope or env.get("RECEIVER_ENTRA_SCOPE", "").strip() or None
            ),
            receiver_actor=(
                args.receiver_actor
                or env.get("RECEIVER_ACTOR", "").strip()
                or "dapr-ledger-reconcile"
            ),
            receiver_roles=(args.receiver_roles or env.get("RECEIVER_ROLES", "").strip() or None),
            http_timeout=http_timeout,
            http_retries=http_retries,
            worm_jsonl=worm_jsonl,
            incidents_jsonl=incidents_jsonl,
            azure_account_url=azure_account_url,
            azure_connection_string=azure_conn_str,
            checkpoints_container=(
                args.checkpoints_container
                or env.get("CHECKPOINTS_CONTAINER", "").strip()
                or "checkpoints"
            ),
            incidents_container=(
                args.incidents_container
                or env.get("INCIDENTS_CONTAINER", "").strip()
                or "incidents"
            ),
            key_resolver_backend=key_resolver_backend,
            public_key_path=pub_key_path,
            signing_key_path=sig_key_path,
            key_vault_allowed_hosts=kv_hosts,
            key_vault_allowed_key_names=kv_names,
            allowed_key_ids=allowed_kids,
            allowlist_path=allowlist_path,
            json_output=json_output,
            _environ=env,
            allow_chain_reset=allow_chain_reset,
        )


def _build_key_resolver(cfg: ReconcileGateConfig) -> KeyResolver:
    if cfg.key_resolver_backend == "azure":
        return AzureKeyVaultKeyResolver(
            allowed_vault_hosts=cfg.key_vault_allowed_hosts,
            allowed_key_names=cfg.key_vault_allowed_key_names or None,
        )
    if cfg.public_key_path is not None:
        return LocalPemKeyResolver(key_path=cfg.public_key_path)
    if cfg.signing_key_path is not None:
        signer = LocalSigner(cfg.signing_key_path)
        return LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
    raise ValueError(
        "KeyResolver requires --public-key-path / LOCAL_PUBLIC_KEY_PATH, "
        "--signing-key-path / SIGNING_KEY_PATH, or KEY_RESOLVER_BACKEND=azure"
    )


def _build_policy(cfg: ReconcileGateConfig) -> AllowlistPolicy | None:
    if cfg.allowlist_path is not None:
        return AllowlistPolicy.from_env({"ALLOWLIST_PATH": str(cfg.allowlist_path)})
    if cfg._environ.get("ALLOWLIST_JSON", "").strip():
        return AllowlistPolicy.from_env(cfg._environ)
    return None


@asynccontextmanager
async def open_gate_resources(
    cfg: ReconcileGateConfig,
) -> AsyncIterator[
    tuple[
        LedgerStorage,
        EventPublisher | None,
        WormLedgerReader,
        KeyResolver,
        AllowlistPolicy | None,
    ]
]:
    """Open configured storage, publisher, WORM reader, and key resolver, closing cleanly."""
    async with AsyncExitStack() as stack:
        if cfg.has_dapr_sidecar and cfg.dapr_http_url is not None:
            await wait_for_dapr_sidecar(
                cfg.dapr_http_url,
                api_token=cfg.dapr_api_token or "",
                timeout_seconds=cfg.dapr_wait_timeout,
            )

        try:
            storage: LedgerStorage
            if cfg.storage_backend == "postgres":
                if not cfg.postgres_dsn:
                    raise ValueError(
                        "Postgres DSN is required (--postgres-dsn, POSTGRES_DSN, or DATABASE_URL)"
                    )
                pg_storage = PostgresLedgerStorage(
                    cfg.postgres_dsn,
                    schema=cfg.postgres_schema,
                    table_prefix=cfg.postgres_table_prefix,
                    auto_create_tables=cfg.postgres_auto_create_tables,
                )
                stack.push_async_callback(_close_obj, pg_storage)
                storage = pg_storage
            elif cfg.storage_backend == "mongo":
                if not cfg.mongo_uri or not cfg.mongo_db:
                    raise ValueError(
                        "MongoDB requires --mongo-uri (MONGO_URI) and --mongo-db (MONGO_DB)"
                    )
                client_cls = _require_async_mongo_client()
                mongo_client = client_cls(cfg.mongo_uri)
                stack.push_async_callback(_close_obj, mongo_client)
                storage = MongoLedgerStorage(
                    mongo_client[cfg.mongo_db],
                    outbox_collection=cfg.mongo_outbox_collection,
                    auto_create_indexes=cfg.mongo_auto_create_indexes,
                )
            else:
                dapr_storage = DaprStateLedgerStorage(
                    store_name=cfg.statestore,
                    dapr_http_url=cfg.dapr_http_url,
                    api_token=cfg.dapr_api_token or "",
                )
                stack.push_async_callback(_close_obj, dapr_storage)
                storage = dapr_storage

            publisher: EventPublisher | None = None
            if cfg.has_dapr_sidecar and cfg.dapr_http_url is not None:
                dapr_pub = DaprEventPublisher(
                    dapr_http_url=cfg.dapr_http_url,
                    pubsub_name=cfg.pubsub,
                    api_token=cfg.dapr_api_token or "",
                    ordering_metadata_key=cfg.ordering_metadata_key,
                )
                stack.push_async_callback(_close_obj, dapr_pub)
                publisher = dapr_pub

            worm_reader: WormLedgerReader
            if cfg.worm_source == "jsonl":
                if cfg.worm_jsonl is None:
                    raise ValueError(
                        "WORM_SOURCE=jsonl requires --worm-jsonl or CHECKPOINT_WORM_FILE"
                    )
                worm_reader = JsonlWormReader(cfg.worm_jsonl, incidents_path=cfg.incidents_jsonl)
            elif cfg.worm_source == "azure":
                if not cfg.azure_account_url and not cfg.azure_connection_string:
                    raise ValueError(
                        "WORM_SOURCE=azure requires AZURE_STORAGE_ACCOUNT_URL or "
                        "AZURE_STORAGE_CONNECTION_STRING"
                    )
                worm_reader = AzureBlobWormReader(
                    connection_string=cfg.azure_connection_string,
                    account_url=cfg.azure_account_url,
                    checkpoints_container=cfg.checkpoints_container,
                    incidents_container=cfg.incidents_container,
                )
            else:
                if not cfg.receiver_url:
                    raise ValueError("WORM_SOURCE=receiver requires RECEIVER_URL")
                worm_reader = ReceiverHttpWormReader(
                    cfg.receiver_url,
                    bearer_token=cfg.receiver_bearer_token,
                    entra_scope=cfg.receiver_entra_scope,
                    actor=cfg.receiver_actor,
                    roles=cfg.receiver_roles,
                    timeout_seconds=cfg.http_timeout,
                    max_retries=cfg.http_retries,
                )
            stack.push_async_callback(_close_obj, worm_reader)

            key_resolver = _build_key_resolver(cfg)
            stack.push_async_callback(_close_obj, key_resolver)
            policy = _build_policy(cfg)

            yield storage, publisher, worm_reader, key_resolver, policy
        finally:
            if cfg.shutdown_dapr_sidecar and cfg.has_dapr_sidecar and cfg.dapr_http_url is not None:
                await shutdown_dapr_sidecar(
                    cfg.dapr_http_url,
                    api_token=cfg.dapr_api_token or "",
                )
