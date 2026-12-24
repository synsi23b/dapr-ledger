from __future__ import annotations

import asyncio
import json
import logging
import os
import threading
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Self, cast
from urllib.parse import unquote

import httpx2
from pydantic import ValidationError

from dapr_ledger._internal import close_resources
from dapr_ledger.azure import (
    _LIST_DOWNLOAD_CONCURRENCY,
    _is_azure_error,
    _open_blob_service_client,
)
from dapr_ledger.dapr_http import (
    ENV_API_TOKEN,
    ApiTokenArg,
    DaprHttpClient,
    _DaprClientMixin,
    validate_path_segment,
)
from dapr_ledger.errors import (
    LedgerTamperedError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.file_storage import (
    _flock_ex,
    _funlock,
    _needs_leading_newline,
    _open_append_fd,
    _read_slice,
    _write_all,
)
from dapr_ledger.models import (
    CheckpointRecord,
    HeadAttestationEvent,
    LedgerEntryAppendedEvent,
    SecurityIncident,
    StreamCursor,
    validate_identifier,
)
from dapr_ledger.publisher import PublishableEvent
from dapr_ledger.storage import (
    checkpoint_blob_name,
    encode_storage_segment,
    halt_blob_name,
    halt_stream_id,
    stream_blob_prefix,
)
from dapr_ledger.verification import checkpoint_records_equivalent, compute_checkpoint_hash
from dapr_ledger.worm_state import synthesize_cursor

logger = logging.getLogger(__name__)

DEFAULT_WORM_KEY_PREFIX = "dapr-ledger-worm"
_MAX_WORM_PROBES = 10_000


def worm_state_key(
    key_prefix: str, app_id: str, ledger_id: str, stream_key: str, version: int
) -> str:
    """Build the immutable write-once Dapr state key for one direct-WORM event."""
    app_clean = validate_identifier(app_id, field_name="app_id")
    ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    stream_clean = validate_identifier(stream_key, field_name="stream_key")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise ValueError("version must be >= 1")
    tail = (
        f"{encode_storage_segment(app_clean)}:{encode_storage_segment(ledger_clean)}"
        f":{encode_storage_segment(stream_clean)}:{version:010d}"
    )
    return f"{key_prefix}:{tail}" if key_prefix else tail


def events_equivalent(a: LedgerEntryAppendedEvent, b: LedgerEntryAppendedEvent) -> bool:
    """Return whether two direct-WORM events carry identical signed entry content."""
    return checkpoint_records_equivalent(cast(Any, a), b)


def parse_worm_record(
    raw: bytes | bytearray | str | Mapping[str, Any],
) -> CheckpointRecord | LedgerEntryAppendedEvent:
    """Parse a stored WORM JSON object as a direct LedgerEntryAppendedEvent or CheckpointRecord."""
    if isinstance(raw, (bytes, bytearray, str)):
        data = json.loads(raw)
    elif isinstance(raw, Mapping):
        data = raw
    else:
        raise ValueError(f"Unsupported WORM record type: {type(raw).__name__}")
    if not isinstance(data, Mapping):
        raise ValueError("WORM record JSON must be an object")
    if "event_type" in data and "checkpoint_hash" not in data:
        return LedgerEntryAppendedEvent.model_validate(data)
    return CheckpointRecord.model_validate(data)


def direct_event_to_checkpoint(
    event: LedgerEntryAppendedEvent,
    *,
    start_version: int,
    prev_checkpoint_hash: str | None,
    chain_reset: bool = False,
) -> CheckpointRecord:
    """Wrap a verified direct-WORM event in a synthesized CheckpointRecord."""
    cp_hash = compute_checkpoint_hash(
        entry_hash=event.entry_hash,
        prev_checkpoint_hash=prev_checkpoint_hash,
        start_version=start_version,
        key_id=event.key_id,
        algorithm=event.algorithm,
        signature=event.signature,
        chain_reset=chain_reset,
    )
    return CheckpointRecord(
        format_version=1,
        entry=event.entry,
        entry_hash=event.entry_hash,
        checkpoint_hash=cp_hash,
        prev_checkpoint_hash=prev_checkpoint_hash,
        start_version=start_version,
        chain_reset=chain_reset,
        key_id=event.key_id,
        algorithm=event.algorithm,
        signature=event.signature,
        accepted_at=event.entry.timestamp,
    )


def _validate_outgoing_event(event: LedgerEntryAppendedEvent) -> None:
    if event.event_version != 1:
        raise ValueError(f"Unsupported event_version: {event.event_version}")


def _validate_direct_event_match(existing_raw: Any, incoming: LedgerEntryAppendedEvent) -> None:
    e = incoming.entry
    try:
        existing = (
            existing_raw
            if isinstance(existing_raw, LedgerEntryAppendedEvent)
            else LedgerEntryAppendedEvent.model_validate(
                json.loads(existing_raw)
                if isinstance(existing_raw, (bytes, bytearray, str))
                else existing_raw
            )
        )
    except (ValidationError, ValueError, TypeError) as exc:
        raise LedgerTamperedError(e.stream_key, [f"fork_detected:v{e.version}"]) from exc
    ex = existing.entry
    if (ex.app_id, ex.ledger_id, ex.stream_key, ex.version) != (
        e.app_id,
        e.ledger_id,
        e.stream_key,
        e.version,
    ) or not events_equivalent(existing, incoming):
        raise LedgerTamperedError(e.stream_key, [f"fork_detected:v{e.version}"])


def _is_blob_conflict(exc: Exception) -> bool:
    return _is_azure_error(exc, "ResourceExistsError", "ResourceModifiedError") or (
        _is_azure_error(exc, "HttpResponseError")
        and getattr(exc, "status_code", None) in (409, 412)
    )


class AzureBlobWormPublisher:
    """Direct-to-WORM EventPublisher writing immutable event blobs with if_none_match='*'."""

    def __init__(
        self,
        *,
        connection_string: str | None = None,
        account_url: str | None = None,
        container_name: str = "checkpoints",
        blob_service_client: Any = None,
    ) -> None:
        clean_container = container_name.strip()
        if not clean_container:
            raise ValueError("container_name is required")
        self._service, self._credential, self._owns_service = _open_blob_service_client(
            connection_string=connection_string,
            account_url=account_url,
            blob_service_client=blob_service_client,
            caller_name="AzureBlobWormPublisher",
        )
        self._container_name = clean_container

    async def ensure_container(self) -> None:
        container = self._service.get_container_client(self._container_name)
        try:
            await container.create_container()
        except Exception as exc:
            if not _is_azure_error(exc, "ResourceExistsError"):
                raise StorageUnavailableError(f"Azure container create failed: {exc}") from exc

    async def publish(self, topic: str, event: PublishableEvent) -> None:
        if isinstance(event, HeadAttestationEvent):
            return None
        _validate_outgoing_event(event)
        e = event.entry
        blob_name = checkpoint_blob_name(e.app_id, e.ledger_id, e.stream_key, e.version)
        blob = self._service.get_blob_client(self._container_name, blob_name)
        data = event.model_dump_json().encode("utf-8")
        try:
            await blob.upload_blob(data, overwrite=False, if_none_match="*")
        except Exception as exc:
            if not _is_blob_conflict(exc):
                raise StorageUnavailableError(f"Azure WORM blob upload failed: {exc}") from exc
            try:
                stream = await blob.download_blob()
                existing_bytes = await stream.readall()
            except Exception as read_exc:
                raise StorageUnavailableError(
                    f"Azure WORM blob read-after-conflict failed: {read_exc}"
                ) from read_exc
            _validate_direct_event_match(existing_bytes, event)

    async def close(self) -> None:
        await close_resources(self._service if self._owns_service else None, self._credential)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()


class DaprStateWormPublisher(_DaprClientMixin):
    """Direct-to-WORM EventPublisher writing strictly write-once keys to a Dapr State Store."""

    def __init__(
        self,
        store_name: str = "worm-statestore",
        *,
        dapr_http_url: str | None = None,
        api_token: ApiTokenArg = ENV_API_TOKEN,
        key_prefix: str = DEFAULT_WORM_KEY_PREFIX,
        timeout_seconds: float = 5.0,
        client: httpx2.AsyncClient | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
        http: DaprHttpClient | None = None,
    ) -> None:
        self.store_name = validate_path_segment(store_name, "store_name")
        self.key_prefix = key_prefix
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

    async def publish(self, topic: str, event: PublishableEvent) -> None:
        if isinstance(event, HeadAttestationEvent):
            return None
        _validate_outgoing_event(event)
        e = event.entry
        key = worm_state_key(self.key_prefix, e.app_id, e.ledger_id, e.stream_key, e.version)
        existing, _ = await self._http.state_get(self.store_name, key)
        if existing is not None:
            _validate_direct_event_match(existing, event)
            return None
        item: dict[str, Any] = {
            "key": key,
            "value": event.model_dump(mode="json"),
            "options": {"concurrency": "first-write", "consistency": "strong"},
        }
        try:
            await self._http.state_save(self.store_name, [item])
        except PreconditionFailedError:
            existing, _ = await self._http.state_get(self.store_name, key)
            if existing is None:
                raise StorageUnavailableError(
                    f"Dapr WORM state key vanished after conflict: {key}"
                ) from None
            _validate_direct_event_match(existing, event)


class FileWormPublisher:
    """Direct-to-WORM EventPublisher appending events to a local append-only JSONL log."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._offsets: dict[tuple[str, str, str, int], tuple[int, int]] = {}
        self._indexed_size = 0
        self._inode: int | None = None

    def _sync_locked(self) -> None:
        st = self.path.stat()
        if self._inode is not None and (
            st.st_ino != self._inode or st.st_size < self._indexed_size
        ):
            raise StorageUnavailableError(f"WORM event log was truncated or replaced: {self.path}")
        self._inode = st.st_ino
        if st.st_size == self._indexed_size:
            return
        pos = self._indexed_size
        with self.path.open("rb") as fh:
            fh.seek(pos)
            while True:
                line = fh.readline()
                if not line or not line.endswith(b"\n"):
                    break
                stripped = line.strip()
                if stripped:
                    lead = len(line) - len(line.lstrip())
                    try:
                        rec = parse_worm_record(stripped)
                    except (ValidationError, ValueError):
                        logger.warning(
                            "Skipping corrupted/torn line at offset %d in %s", pos, self.path
                        )
                    else:
                        e = rec.entry
                        key = (e.app_id, e.ledger_id, e.stream_key, e.version)
                        self._offsets.setdefault(key, (pos + lead, len(stripped)))
                pos += len(line)
        self._indexed_size = pos

    def _publish_sync(self, event: LedgerEntryAppendedEvent) -> None:
        e = event.entry
        key = (e.app_id, e.ledger_id, e.stream_key, e.version)
        payload = event.model_dump_json().encode("utf-8")
        with self._lock:
            fd = _open_append_fd(self.path)
            try:
                _flock_ex(fd)
                try:
                    self._sync_locked()
                    if key in self._offsets:
                        off, length = self._offsets[key]
                        _validate_direct_event_match(_read_slice(self.path, off, length), event)
                        return
                    size = self.path.stat().st_size
                    prefix = b"\n" if _needs_leading_newline(self.path, size) else b""
                    _write_all(fd, prefix + payload + b"\n")
                    st = self.path.stat()
                    self._inode = st.st_ino
                    self._offsets[key] = (size + len(prefix), len(payload))
                    self._indexed_size = st.st_size
                finally:
                    _funlock(fd)
            finally:
                os.close(fd)

    async def publish(self, topic: str, event: PublishableEvent) -> None:
        if isinstance(event, HeadAttestationEvent):
            return None
        _validate_outgoing_event(event)
        await asyncio.to_thread(self._publish_sync, event)

    async def close(self) -> None:
        return None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()


class InMemoryWormPublisher:
    """In-memory direct-WORM EventPublisher and WormLedgerReader for tests."""

    def __init__(self) -> None:
        self.events: dict[tuple[str, str, str, int], LedgerEntryAppendedEvent] = {}

    async def publish(self, topic: str, event: PublishableEvent) -> None:
        if isinstance(event, HeadAttestationEvent):
            return None
        _validate_outgoing_event(event)
        e = event.entry
        key = (e.app_id, e.ledger_id, e.stream_key, e.version)
        existing = self.events.get(key)
        if existing is not None:
            _validate_direct_event_match(existing, event)
            return None
        self.events[key] = event

    async def get_event(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> LedgerEntryAppendedEvent | None:
        return self.events.get((app_id, ledger_id, stream_key, version))

    async def load_stream_events(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Iterable[int] = (1,),
        max_probes: int = _MAX_WORM_PROBES,
    ) -> tuple[list[LedgerEntryAppendedEvent], list[int]]:
        sid = (app_id, ledger_id, stream_key)
        ev_map = {k[3]: ev for k, ev in self.events.items() if k[:3] == sid}
        if not ev_map:
            return [], []
        start_ver, end_ver = min(ev_map), max(ev_map)
        events = [ev_map[v] for v in sorted(ev_map)]
        missing = [v for v in range(start_ver, end_ver + 1) if v not in ev_map]
        return events, missing

    async def load_stream_tail(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        after_version: int,
        through_version: int,
        max_probes: int = _MAX_WORM_PROBES,
    ) -> tuple[list[CheckpointRecord | LedgerEntryAppendedEvent], list[int]]:
        """Return direct events after after_version plus missing gaps up to highest found."""
        _validate_tail_bounds(after_version, through_version, max_probes)
        sid = (app_id, ledger_id, stream_key)
        fetched: dict[int, CheckpointRecord | LedgerEntryAppendedEvent] = {}
        for ver in range(after_version + 1, through_version + 1):
            ev = self.events.get((*sid, ver))
            if ev is not None:
                fetched[ver] = ev
        end_probe = through_version
        for _ in range(max_probes):
            ev = self.events.get((*sid, end_probe + 1))
            if ev is None:
                break
            end_probe += 1
            fetched[end_probe] = ev
        if not fetched:
            return [], []
        end_ver = max(fetched)
        missing = [v for v in range(after_version + 1, end_ver + 1) if v not in fetched]
        return [fetched[v] for v in sorted(fetched)], missing

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        ev = await self.get_event(app_id, ledger_id, stream_key, version)
        return (
            direct_event_to_checkpoint(ev, start_version=1, prev_checkpoint_hash=None)
            if ev is not None
            else None
        )

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        sid = (app_id, ledger_id, stream_key)
        vers = [k[3] for k in self.events if k[:3] == sid]
        return await self.get_checkpoint(*sid, max(vers)) if vers else None

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        tip = await self.get_latest_checkpoint(app_id, ledger_id, stream_key)
        return (
            synthesize_cursor(app_id=app_id, ledger_id=ledger_id, stream_key=stream_key, tip=tip),
            None,
        )

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        return None

    async def list_stream_cursors(self, app_id: str, ledger_id: str) -> list[StreamCursor]:
        streams = sorted({k[2] for k in self.events if k[0] == app_id and k[1] == ledger_id})
        cursors: list[StreamCursor] = []
        for sk in streams:
            cur, _ = await self.get_cursor(app_id, ledger_id, sk)
            if cur is not None:
                cursors.append(cur)
        return cursors

    async def close(self) -> None:
        return None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()


class DaprStateWormReader(_DaprClientMixin):
    """Read-only WormLedgerReader for direct-WORM events in a Dapr State Store."""

    def __init__(
        self,
        store_name: str = "worm-statestore",
        *,
        dapr_http_url: str | None = None,
        api_token: ApiTokenArg = ENV_API_TOKEN,
        key_prefix: str = DEFAULT_WORM_KEY_PREFIX,
        timeout_seconds: float = 5.0,
        client: httpx2.AsyncClient | None = None,
        transport: httpx2.AsyncBaseTransport | None = None,
        http: DaprHttpClient | None = None,
    ) -> None:
        self.store_name = validate_path_segment(store_name, "store_name")
        self.key_prefix = key_prefix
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

    async def get_event(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> LedgerEntryAppendedEvent | None:
        key = worm_state_key(self.key_prefix, app_id, ledger_id, stream_key, version)
        data, _ = await self._http.state_get(self.store_name, key)
        if data is None:
            return None
        try:
            ev = LedgerEntryAppendedEvent.model_validate(data)
        except ValidationError as exc:
            raise StorageUnavailableError(f"Corrupted direct-WORM state event: {exc}") from exc
        e = ev.entry
        if (e.app_id, e.ledger_id, e.stream_key, e.version) != (
            app_id,
            ledger_id,
            stream_key,
            version,
        ):
            raise StorageUnavailableError("Direct-WORM state event identity mismatch")
        return ev

    async def load_stream_events(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Iterable[int] = (1,),
        max_probes: int = _MAX_WORM_PROBES,
    ) -> tuple[list[LedgerEntryAppendedEvent], list[int]]:
        """Probe direct-WORM events for one stream with a strict probe budget."""
        probes_left = max_probes
        fetched: dict[int, LedgerEntryAppendedEvent] = {}
        probed_absent: set[int] = set()

        async def _probe(ver: int) -> LedgerEntryAppendedEvent | None:
            nonlocal probes_left
            if ver in fetched:
                return fetched[ver]
            if ver in probed_absent:
                return None
            if probes_left < 1:
                raise StorageUnavailableError(
                    f"Direct-WORM probe limit exceeded for {ledger_id}/{stream_key}"
                )
            probes_left -= 1
            ev = await self.get_event(app_id, ledger_id, stream_key, ver)
            if ev is None:
                probed_absent.add(ver)
            else:
                fetched[ver] = ev
            return ev

        unique_probes = sorted({v for v in probe_versions if isinstance(v, int) and v >= 1})
        for ver in unique_probes:
            await _probe(ver)
        if not fetched:
            return [], []

        end_ver = max(fetched)
        while await _probe(end_ver + 1) is not None:
            end_ver += 1

        start_ver = min(fetched)
        missing: list[int] = []
        for ver in range(start_ver, end_ver + 1):
            if await _probe(ver) is None:
                missing.append(ver)
        return [fetched[v] for v in sorted(fetched)], missing

    async def load_stream_tail(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        after_version: int,
        through_version: int,
        max_probes: int = _MAX_WORM_PROBES,
    ) -> tuple[list[CheckpointRecord | LedgerEntryAppendedEvent], list[int]]:
        """Fetch direct-WORM events after after_version and probe upward for rollbacks."""
        _validate_tail_bounds(after_version, through_version, max_probes)
        fetched: dict[int, CheckpointRecord | LedgerEntryAppendedEvent] = {}
        for ver in range(after_version + 1, through_version + 1):
            ev = await self.get_event(app_id, ledger_id, stream_key, ver)
            if ev is not None:
                fetched[ver] = ev
        end_probe = through_version
        for _ in range(max_probes):
            ev = await self.get_event(app_id, ledger_id, stream_key, end_probe + 1)
            if ev is None:
                break
            end_probe += 1
            fetched[end_probe] = ev
        if not fetched:
            return [], []
        end_ver = max(fetched)
        missing = [v for v in range(after_version + 1, end_ver + 1) if v not in fetched]
        return [fetched[v] for v in sorted(fetched)], missing

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        ev = await self.get_event(app_id, ledger_id, stream_key, version)
        return (
            direct_event_to_checkpoint(ev, start_version=1, prev_checkpoint_hash=None)
            if ev is not None
            else None
        )

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        return None

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        return None, None

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        return None

    async def list_stream_cursors(self, app_id: str, ledger_id: str) -> list[StreamCursor]:
        return []


def _validate_tail_bounds(after_version: int, through_version: int, max_probes: int) -> None:
    if isinstance(after_version, bool) or not isinstance(after_version, int) or after_version < 0:
        raise ValueError("after_version must be >= 0")
    if (
        isinstance(through_version, bool)
        or not isinstance(through_version, int)
        or through_version < after_version
    ):
        raise ValueError("through_version must be >= after_version")
    if isinstance(max_probes, bool) or not isinstance(max_probes, int) or max_probes < 1:
        raise ValueError("max_probes must be >= 1")


class AzureBlobWormReader:
    """Targeted read-only WormLedgerReader for incremental Azure Blob WORM verification."""

    def __init__(
        self,
        *,
        connection_string: str | None = None,
        account_url: str | None = None,
        checkpoints_container: str = "checkpoints",
        incidents_container: str = "incidents",
        blob_service_client: Any = None,
        concurrency: int = _LIST_DOWNLOAD_CONCURRENCY,
    ) -> None:
        clean_cp = checkpoints_container.strip()
        clean_inc = incidents_container.strip()
        if not clean_cp:
            raise ValueError("checkpoints_container is required")
        if not clean_inc:
            raise ValueError("incidents_container is required")
        if concurrency < 1:
            raise ValueError("concurrency must be >= 1")
        self._service, self._credential, self._owns_service = _open_blob_service_client(
            connection_string=connection_string,
            account_url=account_url,
            blob_service_client=blob_service_client,
            caller_name="AzureBlobWormReader",
        )
        self._checkpoints_container = clean_cp
        self._incidents_container = clean_inc
        self._concurrency = concurrency
        self._halts_cache: dict[tuple[str, str], dict[str, SecurityIncident]] = {}

    async def _load_halts(self, app_id: str, ledger_id: str) -> dict[str, SecurityIncident]:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        cache_key = (app_clean, ledger_clean)
        if cache_key in self._halts_cache:
            return self._halts_cache[cache_key]
        prefix = stream_blob_prefix(
            app_clean, ledger_clean, namespace="halts", leaf=True, validate=True
        )
        container = self._service.get_container_client(self._incidents_container)
        names: list[str] = []
        try:
            async for props in container.list_blobs(name_starts_with=prefix):
                names.append(props.name)
        except Exception as exc:
            if _is_azure_error(exc, "ResourceNotFoundError"):
                self._halts_cache[cache_key] = {}
                return {}
            raise StorageUnavailableError(f"Azure halt list failed: {exc}") from exc
        halts: dict[str, SecurityIncident] = {}
        if names:
            sem = asyncio.Semaphore(self._concurrency)

            async def _fetch_halt(name: str) -> tuple[str, bytes]:
                blob = self._service.get_blob_client(self._incidents_container, name)
                async with sem:
                    stream = await blob.download_blob()
                    return name, await stream.readall()

            try:
                pairs = await asyncio.gather(*(_fetch_halt(n) for n in sorted(names)))
            except Exception as exc:
                raise StorageUnavailableError(f"Azure halt download failed: {exc}") from exc
            for name, raw in pairs:
                try:
                    inc = SecurityIncident.model_validate_json(raw)
                except (ValidationError, ValueError) as exc:
                    raise LedgerTamperedError("_halt", [f"corrupted_halt_blob:{name}"]) from exc
                sid = halt_stream_id(inc)
                if sid is None or name != halt_blob_name(*sid):
                    raise LedgerTamperedError(
                        inc.stream_key or "_halt", [f"invalid_halt_blob:{name}"]
                    )
                halts.setdefault(sid[2], inc)
        self._halts_cache[cache_key] = halts
        return halts

    async def list_stream_keys(self, app_id: str, ledger_id: str) -> list[str]:
        """Discover stream keys via walk_blobs (or list_blobs fallback) without downloading data."""
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        prefix = stream_blob_prefix(app_clean, ledger_clean, validate=True)
        container = self._service.get_container_client(self._checkpoints_container)
        streams: set[str] = set()
        walk_fn = getattr(container, "walk_blobs", None)
        try:
            if callable(walk_fn):
                async for item in walk_fn(name_starts_with=prefix, delimiter="/"):
                    rel = item.name[len(prefix) :].strip("/")
                    if rel and "/" not in rel:
                        streams.add(validate_identifier(unquote(rel), field_name="stream_key"))
            else:
                async for props in container.list_blobs(name_starts_with=prefix):
                    rel = props.name[len(prefix) :]
                    if "/" in rel:
                        seg = rel.split("/", 1)[0]
                        if seg:
                            streams.add(validate_identifier(unquote(seg), field_name="stream_key"))
        except Exception as exc:
            if _is_azure_error(exc, "ResourceNotFoundError"):
                pass
            else:
                raise StorageUnavailableError(f"Azure WORM stream listing failed: {exc}") from exc
        self._halts_cache.pop((app_clean, ledger_clean), None)
        halts = await self._load_halts(app_clean, ledger_clean)
        streams.update(halts.keys())
        return sorted(streams)

    async def get_record(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | LedgerEntryAppendedEvent | None:
        """Download and identity-check one WORM blob by exact version."""
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_clean = validate_identifier(stream_key, field_name="stream_key")
        blob_name = checkpoint_blob_name(app_clean, ledger_clean, stream_clean, version)
        blob = self._service.get_blob_client(self._checkpoints_container, blob_name)
        try:
            stream = await blob.download_blob()
            raw = await stream.readall()
        except Exception as exc:
            if _is_azure_error(exc, "ResourceNotFoundError"):
                return None
            raise StorageUnavailableError(f"Azure WORM blob read failed: {exc}") from exc
        try:
            rec = parse_worm_record(raw)
        except (ValidationError, ValueError) as exc:
            raise LedgerTamperedError(stream_clean, [f"corrupted_worm_record:v{version}"]) from exc
        e = rec.entry
        if (e.app_id, e.ledger_id, e.stream_key, e.version) != (
            app_clean,
            ledger_clean,
            stream_clean,
            version,
        ):
            raise LedgerTamperedError(stream_clean, [f"corrupted_worm_record:v{version}"])
        return rec

    async def load_stream_tail(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        after_version: int,
        through_version: int,
        max_probes: int = _MAX_WORM_PROBES,
    ) -> tuple[list[CheckpointRecord | LedgerEntryAppendedEvent], list[int]]:
        """Fetch WORM blobs in (after_version, through_version] and probe upward for rollbacks."""
        _validate_tail_bounds(after_version, through_version, max_probes)
        fetched: dict[int, CheckpointRecord | LedgerEntryAppendedEvent] = {}
        target_vers = range(after_version + 1, through_version + 1)
        if target_vers:
            sem = asyncio.Semaphore(self._concurrency)

            async def _fetch(
                ver: int,
            ) -> tuple[int, CheckpointRecord | LedgerEntryAppendedEvent | None]:
                async with sem:
                    return ver, await self.get_record(app_id, ledger_id, stream_key, ver)

            for ver, rec in await asyncio.gather(*(_fetch(v) for v in target_vers)):
                if rec is not None:
                    fetched[ver] = rec
        end_probe = through_version
        for _ in range(max_probes):
            rec = await self.get_record(app_id, ledger_id, stream_key, end_probe + 1)
            if rec is None:
                break
            end_probe += 1
            fetched[end_probe] = rec
        if not fetched:
            return [], []
        end_ver = max(fetched)
        missing = [v for v in range(after_version + 1, end_ver + 1) if v not in fetched]
        return [fetched[v] for v in sorted(fetched)], missing

    async def load_stream_records(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> list[CheckpointRecord | LedgerEntryAppendedEvent]:
        """Download and strictly index all WORM blobs for a single stream (first-run fallback)."""
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_clean = validate_identifier(stream_key, field_name="stream_key")
        prefix = stream_blob_prefix(app_clean, ledger_clean, stream_clean, validate=True)
        container = self._service.get_container_client(self._checkpoints_container)
        names: list[str] = []
        try:
            async for props in container.list_blobs(name_starts_with=prefix):
                names.append(props.name)
        except Exception as exc:
            if _is_azure_error(exc, "ResourceNotFoundError"):
                return []
            raise StorageUnavailableError(f"Azure WORM stream blob list failed: {exc}") from exc
        if not names:
            return []
        sem = asyncio.Semaphore(self._concurrency)

        async def _download(name: str) -> tuple[str, bytes]:
            blob = self._service.get_blob_client(self._checkpoints_container, name)
            async with sem:
                stream = await blob.download_blob()
                return name, await stream.readall()

        try:
            pairs = await asyncio.gather(*(_download(n) for n in sorted(names)))
        except Exception as exc:
            raise StorageUnavailableError(f"Azure WORM stream download failed: {exc}") from exc

        by_ver: dict[int, CheckpointRecord | LedgerEntryAppendedEvent] = {}
        for name, raw in pairs:
            try:
                rec = parse_worm_record(raw)
            except (ValidationError, ValueError) as exc:
                raise LedgerTamperedError(stream_clean, ["corrupted_checkpoint_blob"]) from exc
            expected = checkpoint_blob_name(
                rec.entry.app_id, rec.entry.ledger_id, rec.entry.stream_key, rec.entry.version
            )
            if name != expected:
                raise LedgerTamperedError(stream_clean, [f"blob_path_mismatch:expected_{expected}"])
            if by_ver and type(next(iter(by_ver.values()))) is not type(rec):
                raise LedgerTamperedError(stream_clean, ["mixed_worm_record_formats"])
            by_ver[rec.entry.version] = rec
        return [by_ver[v] for v in sorted(by_ver)]

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        rec = await self.get_record(app_id, ledger_id, stream_key, version)
        if rec is None:
            return None
        return (
            direct_event_to_checkpoint(rec, start_version=1, prev_checkpoint_hash=None)
            if isinstance(rec, LedgerEntryAppendedEvent)
            else rec
        )

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        return None

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        return None, None

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        halts = await self._load_halts(app_id, ledger_id)
        return halts.get(stream_key)

    async def list_stream_cursors(self, app_id: str, ledger_id: str) -> list[StreamCursor]:
        return []

    async def close(self) -> None:
        await close_resources(self._service if self._owns_service else None, self._credential)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()
