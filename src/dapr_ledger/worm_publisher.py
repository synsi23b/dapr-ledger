from __future__ import annotations

import asyncio
import json
import logging
import threading
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any, ClassVar, Self, cast

import httpx2
from pydantic import ValidationError

from dapr_ledger.azure import AzureBlobClient
from dapr_ledger.dapr_http import (
    ENV_API_TOKEN,
    ApiTokenArg,
    DaprClientMixin,
    DaprHttpClient,
    first_write_item,
    validate_path_segment,
)
from dapr_ledger.errors import (
    BlobAlreadyExistsError,
    LedgerTamperedError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.file_storage import IndexedJsonlLog
from dapr_ledger.models import (
    CheckpointRecord,
    HeadAttestationEvent,
    LedgerEntryAppendedEvent,
    StreamCursor,
)
from dapr_ledger.publisher import PublishableEvent
from dapr_ledger.storage import checkpoint_blob_name
from dapr_ledger.verification import checkpoint_records_equivalent
from dapr_ledger.worm import (
    DEFAULT_WORM_KEY_PREFIX,
    MAX_WORM_PROBES,
    LoadedWormStream,
    WormReader,
    WormReaderCapabilities,
    direct_event_to_checkpoint,
    parse_worm_record,
    probe_stream_tail,
    worm_state_key,
)
from dapr_ledger.worm_state import synthesize_cursor

logger = logging.getLogger(__name__)


def events_equivalent(a: LedgerEntryAppendedEvent, b: LedgerEntryAppendedEvent) -> bool:
    """Return whether two direct-WORM events carry identical signed entry content."""
    return checkpoint_records_equivalent(cast(Any, a), b)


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


class AzureBlobWormPublisher:
    """Direct-to-WORM EventPublisher writing immutable event blobs with if_none_match='*'."""

    def __init__(
        self,
        *,
        connection_string: str | None = None,
        account_url: str | None = None,
        container_name: str = "checkpoints",
        blob_service_client: Any = None,
        blobs: AzureBlobClient | None = None,
    ) -> None:
        clean_container = container_name.strip()
        if not clean_container:
            raise ValueError("container_name is required")
        self._owns_blobs = blobs is None
        self._blobs = (
            blobs
            if blobs is not None
            else AzureBlobClient(
                connection_string=connection_string,
                account_url=account_url,
                blob_service_client=blob_service_client,
                caller_name="AzureBlobWormPublisher",
            )
        )
        self._container_name = clean_container

    async def ensure_container(self) -> None:
        await self._blobs.ensure_container(self._container_name)

    async def publish(self, topic: str, event: PublishableEvent) -> None:
        if isinstance(event, HeadAttestationEvent):
            return None
        _validate_outgoing_event(event)
        e = event.entry
        blob_name = checkpoint_blob_name(e.app_id, e.ledger_id, e.stream_key, e.version)
        data = event.model_dump_json().encode("utf-8")
        try:
            await self._blobs.upload_blob_if_absent(
                self._container_name, blob_name, data, label="Azure WORM blob"
            )
        except BlobAlreadyExistsError:
            existing_bytes = await self._blobs.download_blob(
                self._container_name, blob_name, label="Azure WORM blob"
            )
            if existing_bytes is None:
                raise StorageUnavailableError(
                    f"Azure WORM blob vanished after conflict: {blob_name}"
                ) from None
            _validate_direct_event_match(existing_bytes, event)

    async def close(self) -> None:
        if self._owns_blobs:
            await self._blobs.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()


class DaprStateWormPublisher(DaprClientMixin):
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
        self._init_dapr_client(
            dapr_http_url=dapr_http_url,
            api_token=api_token,
            timeout_seconds=timeout_seconds,
            client=client,
            transport=transport,
            http=http,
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
        item = first_write_item(key, event.model_dump(mode="json"))
        try:
            await self._http.state_save(self.store_name, [item])
        except PreconditionFailedError:
            existing, _ = await self._http.state_get(self.store_name, key)
            if existing is None:
                raise StorageUnavailableError(
                    f"Dapr WORM state key vanished after conflict: {key}"
                ) from None
            _validate_direct_event_match(existing, event)


class _DuplicateWormEvent(Exception):
    pass


class FileWormPublisher:
    """Direct-to-WORM EventPublisher appending events to a local append-only JSONL log."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._offsets: dict[tuple[str, str, str, int], tuple[int, int]] = {}
        self._log = IndexedJsonlLog(
            self.path,
            label="WORM event",
            parse=parse_worm_record,
            on_record=self._on_record,
            on_reset=self._offsets.clear,
        )

    def _on_record(
        self, rec: CheckpointRecord | LedgerEntryAppendedEvent, pos: int, length: int
    ) -> None:
        e = rec.entry
        self._offsets.setdefault((e.app_id, e.ledger_id, e.stream_key, e.version), (pos, length))

    def _publish_sync(self, event: LedgerEntryAppendedEvent) -> None:
        e = event.entry
        key = (e.app_id, e.ledger_id, e.stream_key, e.version)
        payload = event.model_dump_json().encode("utf-8")

        def _check_duplicate() -> None:
            if key in self._offsets:
                off, length = self._offsets[key]
                _validate_direct_event_match(self._log.read_slice(off, length), event)
                raise _DuplicateWormEvent

        with self._lock:
            try:
                off, length = self._log.append(payload, precheck=_check_duplicate)
            except _DuplicateWormEvent:
                return
            self._offsets[key] = (off, length)

    async def publish(self, topic: str, event: PublishableEvent) -> None:
        if isinstance(event, HeadAttestationEvent):
            return None
        _validate_outgoing_event(event)
        try:
            await asyncio.to_thread(self._publish_sync, event)
        except OSError as exc:
            raise StorageUnavailableError(f"Failed publishing WORM event: {exc}") from exc

    async def close(self) -> None:
        return None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()


class InMemoryWormPublisher(WormReader):
    """In-memory direct-WORM EventPublisher and WormReader for tests."""

    capabilities: ClassVar[WormReaderCapabilities] = WormReaderCapabilities(
        supports_tail=True, prefers_full_load=True, can_run_gate=True
    )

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
        max_probes: int = MAX_WORM_PROBES,
    ) -> tuple[list[LedgerEntryAppendedEvent], list[int]]:
        sid = (app_id, ledger_id, stream_key)
        ev_map = {k[3]: ev for k, ev in self.events.items() if k[:3] == sid}
        if not ev_map:
            return [], []
        start_ver, end_ver = min(ev_map), max(ev_map)
        events = [ev_map[v] for v in sorted(ev_map)]
        missing = [v for v in range(start_ver, end_ver + 1) if v not in ev_map]
        return events, missing

    async def load_stream(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Sequence[int] = (),
    ) -> LoadedWormStream:
        events, missing_list = await self.load_stream_events(
            app_id, ledger_id, stream_key, probe_versions=(1, *probe_versions)
        )
        cursor: StreamCursor | None = None
        if events:
            last_ev = events[-1]
            cursor = StreamCursor(
                app_id=last_ev.entry.app_id,
                ledger_id=last_ev.entry.ledger_id,
                stream_key=last_ev.entry.stream_key,
                start_version=events[0].entry.version,
                last_version=last_ev.entry.version,
                last_entry_hash=last_ev.entry_hash,
                last_checkpoint_hash="",
                status="active",
                updated_at=last_ev.entry.timestamp,
            )
        return LoadedWormStream(
            records=list(events), cursor=cursor, halt=None, missing_versions=missing_list
        )

    async def load_stream_tail(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        after_version: int,
        through_version: int,
        max_probes: int = MAX_WORM_PROBES,
    ) -> tuple[list[CheckpointRecord | LedgerEntryAppendedEvent], list[int]]:
        """Return direct events after after_version plus missing gaps up to highest found."""
        return await probe_stream_tail(
            lambda ver: self.get_event(app_id, ledger_id, stream_key, ver),
            after_version=after_version,
            through_version=through_version,
            max_probes=max_probes,
        )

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

    async def list_stream_cursors(self, app_id: str, ledger_id: str) -> list[StreamCursor]:
        streams = sorted({k[2] for k in self.events if k[0] == app_id and k[1] == ledger_id})
        return [
            cast(StreamCursor, (await self.get_cursor(app_id, ledger_id, sk))[0]) for sk in streams
        ]
