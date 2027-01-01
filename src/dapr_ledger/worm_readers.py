from __future__ import annotations

import asyncio
from collections.abc import Collection, Mapping, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import httpx2
from pydantic import ValidationError

from dapr_ledger.azure import (
    DEFAULT_BLOB_CONCURRENCY,
    AzureBlobClient,
    is_azure_error,
)
from dapr_ledger.dapr_http import (
    ENV_API_TOKEN,
    ApiTokenArg,
    DaprClientMixin,
    DaprHttpClient,
    validate_path_segment,
)
from dapr_ledger.errors import LedgerTamperedError, StorageUnavailableError
from dapr_ledger.models import (
    LedgerEntryAppendedEvent,
    SecurityIncident,
    validate_identifier,
)
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import (
    checkpoint_blob_name,
    halt_blob_name,
    halt_stream_id,
    stream_blob_prefix,
)
from dapr_ledger.worm import (
    DEFAULT_WORM_KEY_PREFIX,
    MAX_WORM_PROBES,
    DecodedWormBatch,
    DiscoveredStreams,
    LoadedWormStream,
    LoadedWormTail,
    WormReader,
    WormRecord,
    WormRecordIssue,
    WormStreamReport,
    WormVerificationReport,
    matches_worm_filter,
    missing_gap_starts,
    parse_worm_record,
    probe_full_stream,
    probe_stream_tail,
    verify_decoded_batch,
    verify_stream_checkpoints,
    worm_state_key,
)

# ---------------------------------------------------------------------------
# JSONL storage decoder, FileWormReader, and offline verifier
# ---------------------------------------------------------------------------


def decode_worm_jsonl(
    checkpoints_path: Path | str,
    *,
    incidents_path: Path | str | None = None,
    app_id: str | None = None,
    ledger_id: str | None = None,
    stream_key: str | None = None,
    include_halts: bool = False,
) -> DecodedWormBatch:
    """Decode Checkpoints or direct events (and optional Halt Markers) from JSONL."""
    log_path = Path(checkpoints_path)
    if not log_path.is_file():
        raise FileNotFoundError(f"WORM checkpoints JSONL not found: {log_path}")

    records: list[tuple[str, WormRecord]] = []
    parse_issues: list[WormRecordIssue] = []
    corrupted_count = 0

    for lineno, line in enumerate(log_path.read_bytes().splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        src = f"{log_path}:line:{lineno}"
        try:
            rec = parse_worm_record(stripped)
        except (ValidationError, ValueError, RecursionError):
            parse_issues.append(WormRecordIssue(source=src, reasons=["corrupted_jsonl_line"]))
            corrupted_count += 1
            continue
        if matches_worm_filter(rec, app_id, ledger_id, stream_key):
            records.append((src, rec))

    halts: dict[tuple[str, str, str], SecurityIncident] = {}
    if include_halts:
        if incidents_path is not None:
            explicit_inc = Path(incidents_path)
            if not explicit_inc.is_file():
                raise FileNotFoundError(f"Incidents JSONL file not found: {explicit_inc}")
            inc_path: Path | None = explicit_inc
        else:
            inc_path = cand if (cand := log_path.with_name("incidents.jsonl")).is_file() else None
        if inc_path is not None and inc_path.is_file():
            for lineno, line in enumerate(inc_path.read_bytes().splitlines(), start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    inc = SecurityIncident.model_validate_json(stripped)
                except (ValidationError, ValueError, RecursionError):
                    parse_issues.append(
                        WormRecordIssue(
                            source=f"{inc_path}:line:{lineno}",
                            reasons=[f"corrupted_incident_jsonl_line:{lineno}"],
                        )
                    )
                    continue
                if sid := halt_stream_id(inc):
                    halts.setdefault(sid, inc)

    return DecodedWormBatch(
        records=records,
        halts=halts,
        parse_issues=parse_issues,
        misplaced_issues=[],
        stream_issues={},
        corrupted_count=corrupted_count,
    )


class FileWormReader(WormReader):
    """Fail-closed WormReader over local append-only JSONL WORM files."""

    def __init__(
        self,
        checkpoints_path: Path | str,
        *,
        incidents_path: Path | str | None = None,
    ) -> None:
        self._checkpoints_path = Path(checkpoints_path)
        self._incidents_path = Path(incidents_path) if incidents_path is not None else None
        self._loaded = False
        self._load_lock = asyncio.Lock()
        self._records: dict[tuple[str, str, str], dict[int, WormRecord]] = {}
        self._halts: dict[tuple[str, str, str], SecurityIncident] = {}

    def _load_sync(
        self,
    ) -> tuple[
        dict[tuple[str, str, str], dict[int, WormRecord]],
        dict[tuple[str, str, str], SecurityIncident],
    ]:
        batch = decode_worm_jsonl(
            self._checkpoints_path,
            incidents_path=self._incidents_path,
            include_halts=True,
        )
        return batch.index_strict(), dict(batch.halts)

    async def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        async with self._load_lock:
            if self._loaded:
                return
            records, halts = await asyncio.to_thread(self._load_sync)
            self._records = records
            self._halts = halts
            self._loaded = True

    async def discover_streams(self, app_id: str, ledger_id: str) -> DiscoveredStreams:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        await self._ensure_loaded()
        keys = {
            sid[2]
            for sid in (*self._records.keys(), *self._halts.keys())
            if sid[0] == app_clean and sid[1] == ledger_clean
        }
        return DiscoveredStreams.from_keys(keys)

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        await self._ensure_loaded()
        return self._halts.get((app_id, ledger_id, stream_key))

    async def load_stream(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Sequence[int] = (),
    ) -> LoadedWormStream:
        await self._ensure_loaded()
        sid = (app_id, ledger_id, stream_key)
        by_ver = self._records.get(sid, {})
        records = tuple(by_ver[v] for v in sorted(by_ver))
        return LoadedWormStream(
            records=records,
            cursor=None,
            halt=self._halts.get(sid),
            missing_versions=missing_gap_starts(records),
        )


async def verify_worm_jsonl(
    path: Path | str,
    *,
    key_resolver: KeyResolver,
    policy: Any = None,
    app_id: str | None = None,
    ledger_id: str | None = None,
    stream_key: str | None = None,
    allowed_key_ids: Collection[str] | None = None,
) -> WormVerificationReport:
    """Verify a FileCheckpointStorage `checkpoints.jsonl` WORM log offline."""
    batch = await asyncio.to_thread(
        decode_worm_jsonl, path, app_id=app_id, ledger_id=ledger_id, stream_key=stream_key
    )
    return await verify_decoded_batch(
        batch,
        key_resolver=key_resolver,
        policy=policy,
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        allowed_key_ids=allowed_key_ids,
    )


# ---------------------------------------------------------------------------
# Azure Blob storage decoder, AzureBlobWormReader, and offline verifier
# ---------------------------------------------------------------------------


def _decode_azure_record_blob(
    name: str,
    raw: bytes | None,
) -> tuple[WormRecord | None, WormRecordIssue | None]:
    """Decode one Azure WORM blob and validate its canonical path."""
    try:
        rec = parse_worm_record(raw or b"")
    except (ValidationError, ValueError, RecursionError):
        return None, WormRecordIssue(source=name, reasons=["corrupted_checkpoint_blob"])
    expected_name = checkpoint_blob_name(
        rec.entry.app_id, rec.entry.ledger_id, rec.entry.stream_key, rec.entry.version
    )
    if name != expected_name:
        return rec, WormRecordIssue(
            source=name,
            app_id=rec.entry.app_id,
            ledger_id=rec.entry.ledger_id,
            stream_key=rec.entry.stream_key,
            version=rec.entry.version,
            reasons=[f"blob_path_mismatch:expected_{expected_name}"],
        )
    return rec, None


def _decode_azure_halt_blob(
    name: str,
    raw: bytes | None,
    *,
    expected_sid: tuple[str, str, str] | None = None,
) -> tuple[SecurityIncident | None, tuple[str, str, str] | None, WormRecordIssue | None]:
    """Decode one Azure Halt Marker blob and validate its stream identity and path."""
    try:
        inc = SecurityIncident.model_validate_json(raw or b"")
    except (ValidationError, ValueError, RecursionError):
        return (
            None,
            None,
            WormRecordIssue(
                source=name,
                stream_key=expected_sid[2] if expected_sid is not None else None,
                reasons=[f"corrupted_halt_blob:{name}"],
            ),
        )
    sid = halt_stream_id(inc)
    if (
        sid is None
        or name != halt_blob_name(*sid)
        or (expected_sid is not None and sid != expected_sid)
    ):
        return (
            None,
            None,
            WormRecordIssue(
                source=name,
                stream_key=expected_sid[2] if expected_sid is not None else inc.stream_key,
                reasons=[f"invalid_halt_blob:{name}"],
            ),
        )
    return inc, sid, None


async def decode_worm_azure_blobs(
    blobs: AzureBlobClient,
    *,
    checkpoints_container: str = "checkpoints",
    incidents_container: str = "incidents",
    app_id: str | None = None,
    ledger_id: str | None = None,
    stream_key: str | None = None,
    include_halts: bool = False,
    ignore_missing_container: bool = False,
) -> DecodedWormBatch:
    """Decode Checkpoints (and optional Halt Markers) from Azure Blob without short-circuiting."""
    prefix = stream_blob_prefix(app_id, ledger_id, stream_key, validate=True)
    downloaded = await blobs.download_blobs_with_prefix(
        checkpoints_container,
        prefix,
        label="Azure WORM stream blobs",
        sort=True,
        ignore_missing_container=ignore_missing_container,
    )

    records: list[tuple[str, WormRecord]] = []
    parse_issues: list[WormRecordIssue] = []
    misplaced_issues: list[WormRecordIssue] = []
    stream_issues: dict[tuple[str, str, str], list[WormRecordIssue]] = {}
    corrupted_count = 0

    for name, raw in downloaded:
        rec, issue = _decode_azure_record_blob(name, raw)
        if rec is None:
            if issue is not None:
                parse_issues.append(issue)
            corrupted_count += 1
            continue
        if not matches_worm_filter(rec, app_id, ledger_id, stream_key):
            if issue is not None:
                misplaced_issues.append(issue)
            continue
        if issue is not None:
            sid = (rec.entry.app_id, rec.entry.ledger_id, rec.entry.stream_key)
            stream_issues.setdefault(sid, []).append(issue)
        records.append((name, rec))

    halts: dict[tuple[str, str, str], SecurityIncident] = {}
    if include_halts:
        if app_id is not None and ledger_id is not None and stream_key is not None:
            expected_sid = (app_id, ledger_id, stream_key)
            name = halt_blob_name(*expected_sid)
            raw_halt = await blobs.download_blob(incidents_container, name, label="Azure WORM halt")
            if raw_halt is not None:
                inc, halt_sid, issue = _decode_azure_halt_blob(
                    name, raw_halt, expected_sid=expected_sid
                )
                if issue is not None:
                    parse_issues.append(issue)
                elif inc is not None and halt_sid is not None:
                    halts[halt_sid] = inc
        else:
            halt_prefix = stream_blob_prefix(
                app_id, ledger_id, stream_key, namespace="halts", leaf=True, validate=True
            )
            halt_blobs = await blobs.download_blobs_with_prefix(
                incidents_container,
                halt_prefix,
                label="halts",
                sort=True,
                ignore_missing_container=ignore_missing_container,
            )
            for name, raw_halt in halt_blobs:
                inc, halt_sid, issue = _decode_azure_halt_blob(name, raw_halt)
                if issue is not None:
                    parse_issues.append(issue)
                elif inc is not None and halt_sid is not None:
                    halts.setdefault(halt_sid, inc)

    return DecodedWormBatch(
        records=records,
        halts=halts,
        parse_issues=parse_issues,
        misplaced_issues=misplaced_issues,
        stream_issues=stream_issues,
        corrupted_count=corrupted_count,
    )


@asynccontextmanager
async def _borrow_or_open_blobs(
    blobs: AzureBlobClient | None,
    *,
    connection_string: str | None = None,
    account_url: str | None = None,
    blob_service_client: Any = None,
    caller_name: str,
):
    if blobs is not None:
        yield blobs
        return
    client = AzureBlobClient(
        connection_string=connection_string,
        account_url=account_url,
        blob_service_client=blob_service_client,
        caller_name=caller_name,
    )
    try:
        yield client
    finally:
        await client.close()


class AzureBlobWormReader(WormReader):
    """Unified read-only WormReader for Azure Blob WORM verification (incremental and full)."""

    def __init__(
        self,
        *,
        connection_string: str | None = None,
        account_url: str | None = None,
        checkpoints_container: str = "checkpoints",
        incidents_container: str = "incidents",
        blob_service_client: Any = None,
        blobs: AzureBlobClient | None = None,
        concurrency: int = DEFAULT_BLOB_CONCURRENCY,
    ) -> None:
        clean_cp = checkpoints_container.strip()
        clean_inc = incidents_container.strip()
        if not clean_cp:
            raise ValueError("checkpoints_container is required")
        if not clean_inc:
            raise ValueError("incidents_container is required")
        self._owns_blobs = blobs is None
        self._blobs = (
            blobs
            if blobs is not None
            else AzureBlobClient(
                connection_string=connection_string,
                account_url=account_url,
                blob_service_client=blob_service_client,
                concurrency=concurrency,
                caller_name="AzureBlobWormReader",
            )
        )
        self._checkpoints_container = clean_cp
        self._incidents_container = clean_inc
        self._concurrency = self._blobs.concurrency

    async def discover_streams(self, app_id: str, ledger_id: str) -> DiscoveredStreams:
        """Discover stream keys via walk_blobs (or list_blobs fallback) plus fresh Halt Markers."""
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        prefix = stream_blob_prefix(app_clean, ledger_clean, validate=True)
        container = self._blobs.service.get_container_client(self._checkpoints_container)
        streams: set[str] = set()
        walk_fn = getattr(container, "walk_blobs", None)
        try:
            if callable(walk_fn):
                async for item in walk_fn(name_starts_with=prefix, delimiter="/"):
                    if not item.name.endswith("/"):
                        continue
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
            if not is_azure_error(exc, "ResourceNotFoundError"):
                raise StorageUnavailableError(f"Azure WORM stream listing failed: {exc}") from exc

        halt_prefix = stream_blob_prefix(
            app_clean, ledger_clean, namespace="halts", leaf=True, validate=True
        )
        halt_blobs = await self._blobs.download_blobs_with_prefix(
            self._incidents_container,
            halt_prefix,
            label="halts",
            sort=True,
            ignore_missing_container=True,
        )
        for name, raw in halt_blobs:
            _, sid, issue = _decode_azure_halt_blob(name, raw)
            if issue is not None:
                raise LedgerTamperedError(issue.stream_key or "_halt", issue.reasons)
            if sid is not None:
                streams.add(sid[2])
        return DiscoveredStreams.from_keys(streams)

    async def _get_record(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> WormRecord | None:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_clean = validate_identifier(stream_key, field_name="stream_key")
        blob_name = checkpoint_blob_name(app_clean, ledger_clean, stream_clean, version)
        raw = await self._blobs.download_blob(
            self._checkpoints_container, blob_name, label="Azure WORM blob"
        )
        if raw is None:
            return None
        rec, issue = _decode_azure_record_blob(blob_name, raw)
        if rec is None or issue is not None:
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
        max_probes: int = MAX_WORM_PROBES,
    ) -> LoadedWormTail:
        """Fetch WORM blobs in (after_version, through_version] and probe upward for rollbacks."""
        return await probe_stream_tail(
            lambda ver: self._get_record(app_id, ledger_id, stream_key, ver),
            after_version=after_version,
            through_version=through_version,
            max_probes=max_probes,
            concurrency=self._concurrency,
        )

    async def load_stream(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Sequence[int] = (),
    ) -> LoadedWormStream:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_clean = validate_identifier(stream_key, field_name="stream_key")
        batch = await decode_worm_azure_blobs(
            self._blobs,
            checkpoints_container=self._checkpoints_container,
            incidents_container=self._incidents_container,
            app_id=app_clean,
            ledger_id=ledger_clean,
            stream_key=stream_clean,
            include_halts=True,
            ignore_missing_container=True,
        )
        indexed = batch.index_strict()
        sid = (app_clean, ledger_clean, stream_clean)
        by_ver = indexed.get(sid, {})
        records = tuple(by_ver[v] for v in sorted(by_ver))
        return LoadedWormStream(
            records=records,
            cursor=None,
            halt=batch.halts.get(sid),
            missing_versions=missing_gap_starts(records),
        )

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_clean = validate_identifier(stream_key, field_name="stream_key")
        name = halt_blob_name(app_clean, ledger_clean, stream_clean)
        raw = await self._blobs.download_blob(
            self._incidents_container, name, label="Azure WORM halt"
        )
        if raw is None:
            return None
        inc, _, issue = _decode_azure_halt_blob(
            name, raw, expected_sid=(app_clean, ledger_clean, stream_clean)
        )
        if issue is not None:
            raise LedgerTamperedError(stream_clean, issue.reasons)
        return inc

    async def close(self) -> None:
        if self._owns_blobs:
            await self._blobs.close()


async def verify_worm_azure_blob(
    *,
    connection_string: str | None = None,
    account_url: str | None = None,
    checkpoints_container: str = "checkpoints",
    blob_service_client: Any = None,
    blobs: AzureBlobClient | None = None,
    key_resolver: KeyResolver,
    policy: Any = None,
    app_id: str | None = None,
    ledger_id: str | None = None,
    stream_key: str | None = None,
    allowed_key_ids: Collection[str] | None = None,
) -> WormVerificationReport:
    """Verify an Azure Blob WORM `checkpoints` container offline using only public keys."""
    async with _borrow_or_open_blobs(
        blobs,
        connection_string=connection_string,
        account_url=account_url,
        blob_service_client=blob_service_client,
        caller_name="verify_worm_azure_blob",
    ) as client:
        batch = await decode_worm_azure_blobs(
            client,
            checkpoints_container=checkpoints_container,
            app_id=app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            include_halts=False,
            ignore_missing_container=False,
        )
    return await verify_decoded_batch(
        batch,
        key_resolver=key_resolver,
        policy=policy,
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        allowed_key_ids=allowed_key_ids,
    )


# ---------------------------------------------------------------------------
# Dapr State direct-WORM decoder, DaprStateWormReader, and offline verifier
# ---------------------------------------------------------------------------


def decode_dapr_state_event(
    data: Any,
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    version: int,
) -> LedgerEntryAppendedEvent:
    """Validate a raw Dapr State direct-WORM payload and enforce stream/version identity."""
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


class DaprStateWormReader(DaprClientMixin, WormReader):
    """Read-only WormReader for direct-WORM events in a Dapr State Store."""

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

    async def discover_streams(self, app_id: str, ledger_id: str) -> DiscoveredStreams:
        return DiscoveredStreams.empty()

    async def _get_event(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> LedgerEntryAppendedEvent | None:
        key = worm_state_key(self.key_prefix, app_id, ledger_id, stream_key, version)
        data, _ = await self._http.state_get(self.store_name, key)
        if data is None:
            return None
        return decode_dapr_state_event(
            data, app_id=app_id, ledger_id=ledger_id, stream_key=stream_key, version=version
        )

    async def load_stream(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Sequence[int] = (),
    ) -> LoadedWormStream:
        records, missing = await probe_full_stream(
            lambda ver: self._get_event(app_id, ledger_id, stream_key, ver),
            app_id=app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            seed_versions=(1, *probe_versions),
        )
        return LoadedWormStream(
            records=records,
            cursor=None,
            halt=None,
            missing_versions=missing,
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
    ) -> LoadedWormTail:
        """Fetch direct-WORM events after after_version and probe upward for rollbacks."""
        return await probe_stream_tail(
            lambda ver: self._get_event(app_id, ledger_id, stream_key, ver),
            after_version=after_version,
            through_version=through_version,
            max_probes=max_probes,
        )


async def verify_worm_dapr_state(
    *,
    store_name: str = "worm-statestore",
    app_id: str,
    ledger_id: str,
    stream_keys: Sequence[str],
    key_resolver: KeyResolver,
    policy: Any = None,
    allowed_key_ids: Collection[str] | None = None,
    key_prefix: str = DEFAULT_WORM_KEY_PREFIX,
    dapr_http_url: str | None = None,
    api_token: ApiTokenArg = ENV_API_TOKEN,
    timeout_seconds: float = 5.0,
    client: httpx2.AsyncClient | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
    http: DaprHttpClient | None = None,
    start_versions: Mapping[str, int] | None = None,
) -> WormVerificationReport:
    """Verify direct-WORM events stored in a Dapr State Store offline."""
    app_clean = validate_identifier(app_id, field_name="app_id")
    ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    clean_streams = sorted(
        {validate_identifier(raw_sk, field_name="stream_key") for raw_sk in stream_keys}
    )
    if not clean_streams:
        raise ValueError("stream_keys must contain at least one stream_key")
    async with DaprStateWormReader(
        store_name=store_name,
        dapr_http_url=dapr_http_url,
        api_token=api_token,
        key_prefix=key_prefix,
        timeout_seconds=timeout_seconds,
        client=client,
        transport=transport,
        http=http,
    ) as reader:
        streams: list[WormStreamReport] = []
        total_records = 0
        for sk in clean_streams:
            pinned = policy.expected_start_version(app_clean, ledger_clean, sk) if policy else None
            probes = [1]
            if pinned is not None:
                probes.append(pinned)
            if start_versions and sk in start_versions:
                probes.append(start_versions[sk])
            loaded = await reader.load_stream(app_clean, ledger_clean, sk, probe_versions=probes)
            total_records += len(loaded.records)
            res = await verify_stream_checkpoints(
                loaded.records,
                app_id=app_clean,
                ledger_id=ledger_clean,
                stream_key=sk,
                key_resolver=key_resolver,
                policy=policy,
                allowed_key_ids=allowed_key_ids,
            )
            report = res.report
            extra = [
                WormRecordIssue(
                    source=f"dapr:{store_name}:{sk}:v{v}",
                    app_id=app_clean,
                    ledger_id=ledger_clean,
                    stream_key=sk,
                    version=v,
                    reasons=["missing_worm_checkpoint"],
                )
                for v in loaded.missing_versions
            ]
            if not loaded.records:
                extra.insert(
                    0,
                    WormRecordIssue(
                        source=f"dapr:{store_name}:{sk}",
                        app_id=app_clean,
                        ledger_id=ledger_clean,
                        stream_key=sk,
                        reasons=["no_worm_records_found"],
                    ),
                )
            if extra:
                report = report.model_copy(
                    update={"valid": False, "issues": [*report.issues, *extra]}
                )
            streams.append(report)
        return WormVerificationReport(
            valid=all(s.valid for s in streams),
            total_records=total_records,
            total_streams=len(streams),
            corrupted_records=0,
            streams=streams,
        )
