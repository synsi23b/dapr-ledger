from __future__ import annotations

import asyncio
import json
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import pairwise
from typing import Any, Protocol, Self, cast, runtime_checkable

from pydantic import BaseModel, Field, ValidationError

from dapr_ledger._internal import close_resource, normalize_timestamp
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.errors import LedgerTamperedError, StorageUnavailableError
from dapr_ledger.models import (
    CheckpointRecord,
    LedgerEntryAppendedEvent,
    SecurityIncident,
    StreamCursor,
    validate_identifier,
)
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import (
    CheckpointStorage,
    WormStreamReader,
    encode_storage_segment,
)
from dapr_ledger.verification import (
    checkpoint_records_equivalent,
    compute_checkpoint_hash,
    safe_compute_checkpoint_hash,
    verify_entry,
)
from dapr_ledger.worm_state import (
    HaltedStream,
    WormStreamCoordinator,
    WormStreamView,
)

WormRecord = CheckpointRecord | LedgerEntryAppendedEvent

DEFAULT_WORM_KEY_PREFIX = "dapr-ledger-worm"
MAX_WORM_PROBES = 10_000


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


def parse_worm_record(raw: bytes | bytearray | str | Mapping[str, Any]) -> WormRecord:
    """Parse a stored WORM JSON object as a direct LedgerEntryAppendedEvent or CheckpointRecord."""
    if isinstance(raw, (bytes, bytearray, str)):
        try:
            data = json.loads(raw)
        except RecursionError as exc:
            raise ValueError("WORM record JSON exceeds maximum nesting depth") from exc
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


def missing_gap_starts(records: Sequence[WormRecord]) -> tuple[int, ...]:
    """Return one missing-version marker per gap (plus missing pre-version start if applicable)."""
    versions = sorted(rec.entry.version for rec in records)
    missing_starts = [a + 1 for a, b in pairwise(versions) if b > a + 1]
    if (
        records
        and isinstance(records[0], CheckpointRecord)
        and (start := min(r.start_version for r in records if isinstance(r, CheckpointRecord)))
        < versions[0]
    ):
        missing_starts.insert(0, start)
    return tuple(missing_starts)


@dataclass(frozen=True, slots=True)
class DiscoveredStreams:
    """Sorted Stream keys and optional authoritative Stream Cursors for one Ledger."""

    stream_keys: tuple[str, ...] = ()
    cursors: Mapping[str, StreamCursor] = field(default_factory=dict)

    @classmethod
    def empty(cls) -> DiscoveredStreams:
        return cls()

    @classmethod
    def from_keys(cls, keys: Iterable[str]) -> DiscoveredStreams:
        return cls(stream_keys=tuple(sorted(set(keys))))

    @classmethod
    def from_cursors(cls, cursors: Iterable[StreamCursor]) -> DiscoveredStreams:
        by_key = {c.stream_key: c for c in cursors}
        return cls(stream_keys=tuple(sorted(by_key)), cursors=by_key)


@dataclass(frozen=True, slots=True)
class LoadedWormStream:
    """Loaded authoritative WORM records, optional cursor, halt marker, and missing versions."""

    records: tuple[WormRecord, ...] = ()
    cursor: StreamCursor | None = None
    halt: SecurityIncident | None = None
    missing_versions: tuple[int, ...] = ()

    @property
    def is_direct(self) -> bool:
        return bool(self.records) and isinstance(self.records[0], LedgerEntryAppendedEvent)


@dataclass(frozen=True, slots=True)
class LoadedWormTail:
    """Incremental WORM Stream records after a Verification Watermark plus missing versions."""

    records: tuple[WormRecord, ...] = ()
    missing_versions: tuple[int, ...] = ()


@dataclass(frozen=True, slots=True)
class WormStreamTip:
    """Authoritative Stream Cursor and Halt Marker resolved for cursor-tip verification."""

    cursor: StreamCursor | None = None
    halt: SecurityIncident | None = None


def _validate_strict_non_neg_int(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be >= 0")


def _validate_strict_pos_int(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be >= 1")


class _BoundedVersionProber:
    """Single-budget memoized version prober enforcing ADR 0002's MAX_WORM_PROBES limit."""

    def __init__(
        self,
        fetch_one: Callable[[int], Awaitable[WormRecord | None]],
        *,
        max_probes: int = MAX_WORM_PROBES,
        concurrency: int = 1,
        budget_message: str = "WORM probe limit exceeded",
        validate_record: Callable[[int, WormRecord], None] | None = None,
    ) -> None:
        _validate_strict_pos_int("max_probes", max_probes)
        self._fetch_one = fetch_one
        self._probes_left = max_probes
        self._concurrency = max(1, concurrency)
        self._budget_message = budget_message
        self._validate_record = validate_record
        self.fetched: dict[int, WormRecord] = {}
        self.absent: set[int] = set()

    def _consume(self, count: int = 1) -> None:
        if count > self._probes_left:
            raise StorageUnavailableError(self._budget_message)
        self._probes_left -= count

    def seed(self, rec: WormRecord) -> None:
        ver = rec.entry.version
        if self._validate_record is not None:
            self._validate_record(ver, rec)
        self.fetched[ver] = rec

    async def probe(self, ver: int) -> WormRecord | None:
        if ver in self.fetched:
            return self.fetched[ver]
        if ver in self.absent:
            return None
        self._consume(1)
        rec = await self._fetch_one(ver)
        if rec is None:
            self.absent.add(ver)
            return None
        if self._validate_record is not None:
            self._validate_record(ver, rec)
        self.fetched[ver] = rec
        return rec

    async def probe_many(self, versions: Iterable[int]) -> None:
        pending = sorted(
            {v for v in versions if v >= 1 and v not in self.fetched and v not in self.absent}
        )
        if not pending:
            return
        if self._concurrency <= 1 or len(pending) == 1:
            for ver in pending:
                await self.probe(ver)
            return
        self._consume(len(pending))
        sem = asyncio.Semaphore(self._concurrency)

        async def _fetch(ver: int) -> tuple[int, WormRecord | None]:
            async with sem:
                return ver, await self._fetch_one(ver)

        for ver, rec in await asyncio.gather(*(_fetch(v) for v in pending)):
            if rec is None:
                self.absent.add(ver)
            else:
                if self._validate_record is not None:
                    self._validate_record(ver, rec)
                self.fetched[ver] = rec

    async def scan_upward(self, after_version: int) -> int:
        end_ver = after_version
        while await self.probe(end_ver + 1) is not None:
            end_ver += 1
        return end_ver


async def probe_stream_tail(
    fetch_one: Callable[[int], Awaitable[WormRecord | None]],
    *,
    after_version: int,
    through_version: int,
    max_probes: int = MAX_WORM_PROBES,
    concurrency: int = 1,
) -> LoadedWormTail:
    """Fetch WORM records in (after_version, through_version] and probe upward for rollbacks.

    Enforces a single strict total `max_probes` budget across both the target range and the
    upward rollback scan, raising StorageUnavailableError if exceeded (ADR 0002).
    """
    _validate_strict_non_neg_int("after_version", after_version)
    if (
        isinstance(through_version, bool)
        or not isinstance(through_version, int)
        or through_version < after_version
    ):
        raise ValueError("through_version must be >= after_version")
    _validate_strict_pos_int("max_probes", max_probes)
    prober = _BoundedVersionProber(
        fetch_one,
        max_probes=max_probes,
        concurrency=concurrency,
        budget_message=f"WORM tail probe limit exceeded (max_probes={max_probes})",
    )
    target_vers = range(after_version + 1, through_version + 1)
    if len(target_vers) > max_probes:
        raise StorageUnavailableError(
            f"WORM tail probe limit exceeded ({len(target_vers)} > {max_probes})"
        )
    await prober.probe_many(target_vers)
    await prober.scan_upward(through_version)
    if not prober.fetched:
        return LoadedWormTail()
    end_ver = max(prober.fetched)
    missing = tuple(v for v in range(after_version + 1, end_ver + 1) if v not in prober.fetched)
    return LoadedWormTail(
        records=tuple(prober.fetched[v] for v in sorted(prober.fetched)),
        missing_versions=missing,
    )


async def _fill_probe_span(
    prober: _BoundedVersionProber, start: int, stop: int, missing: set[int]
) -> None:
    cached = sum(start <= v < stop for v in prober.fetched)
    cached += sum(start <= v < stop for v in prober.absent)
    if stop - start - cached > prober._probes_left:
        raise StorageUnavailableError(prober._budget_message)
    for ver in range(start, stop):
        if await prober.probe(ver) is None:
            missing.add(ver)


async def _probe_version_candidates(
    prober: _BoundedVersionProber,
    versions: Iterable[int],
    *,
    start_ver: int | None,
    end_ver: int,
    missing: set[int] | None,
) -> tuple[int | None, int]:
    for ver in versions:
        if not (isinstance(ver, int) and not isinstance(ver, bool) and ver >= 1):
            continue
        if start_ver is not None and start_ver <= ver <= end_ver:
            continue
        found = await prober.probe(ver)
        if found is not None:
            rec_start = (
                found.start_version if isinstance(found, CheckpointRecord) else found.entry.version
            )
            start_ver = rec_start if start_ver is None else min(start_ver, rec_start)
            end_ver = max(end_ver, found.entry.version)
        elif missing is not None:
            missing.add(ver)
    return start_ver, end_ver


async def probe_full_stream(
    fetch_one: Callable[[int], Awaitable[WormRecord | None]],
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    seed_versions: Iterable[int] = (1,),
    initial_records: Iterable[WormRecord] = (),
    required_versions: Iterable[int] = (),
    max_probes: int = MAX_WORM_PROBES,
    concurrency: int = 1,
    check_checkpoint_bounds: bool = False,
) -> tuple[tuple[WormRecord, ...], tuple[int, ...]]:
    """Probe a full WORM Stream with a single strict ADR 0002 probe budget."""
    sid = (app_id, ledger_id, stream_key)

    def _validate(ver: int, rec: WormRecord) -> None:
        e = rec.entry
        if (e.app_id, e.ledger_id, e.stream_key, e.version) != (*sid, ver):
            raise StorageUnavailableError("WORM checkpoint identity does not match request")
        if check_checkpoint_bounds and isinstance(rec, CheckpointRecord):
            if not 1 <= rec.start_version <= e.version:
                raise StorageUnavailableError("Invalid WORM checkpoint bounds or stream identity")

    prober = _BoundedVersionProber(
        fetch_one,
        max_probes=max_probes,
        concurrency=concurrency,
        budget_message=(
            f"WORM checkpoint probe limit exceeded for {ledger_id}/{stream_key}; "
            "use offline JSONL or Azure evidence for full reconciliation"
        ),
        validate_record=_validate,
    )
    missing: set[int] = set()
    start_ver: int | None = None
    end_ver = 0

    for rec in initial_records:
        prober.seed(rec)
        rec_start = rec.start_version if isinstance(rec, CheckpointRecord) else rec.entry.version
        start_ver = rec_start if start_ver is None else min(start_ver, rec_start)
        end_ver = max(end_ver, rec.entry.version)

    start_ver, end_ver = await _probe_version_candidates(
        prober, required_versions, start_ver=start_ver, end_ver=end_ver, missing=missing
    )
    start_ver, end_ver = await _probe_version_candidates(
        prober, seed_versions, start_ver=start_ver, end_ver=end_ver, missing=None
    )

    if start_ver is None or not prober.fetched:
        return (), tuple(sorted(missing))

    end_ver = await prober.scan_upward(end_ver)
    # Fail fast before issuing gap probes if the remaining budget cannot cover the span.
    await _fill_probe_span(prober, start_ver, end_ver + 1, missing)

    if check_checkpoint_bounds:
        min_rec_start = min(
            max(1, r.start_version)
            for r in prober.fetched.values()
            if isinstance(r, CheckpointRecord)
        )
        if min_rec_start < start_ver:
            if await prober.probe(min_rec_start) is not None:
                await _fill_probe_span(prober, min_rec_start, start_ver, missing)
            else:
                missing.add(min_rec_start)

    ordered = tuple(prober.fetched[v] for v in sorted(prober.fetched))
    return ordered, tuple(sorted(missing))


class WormReader(ABC):
    """Minimal Reconciliation seam implemented by every WORM Stream adapter."""

    @abstractmethod
    async def load_stream(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Sequence[int] = (),
    ) -> LoadedWormStream:
        """Load one authoritative WORM Stream in full."""

    async def discover_streams(self, app_id: str, ledger_id: str) -> DiscoveredStreams:
        """Discover known WORM Stream keys and optional authoritative Stream Cursors."""
        raise NotImplementedError(f"{type(self).__name__} does not support stream discovery")

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        return None

    async def close(self) -> None:
        return None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()


@runtime_checkable
class TailWormReader(Protocol):
    """Structural seam for WORM readers supporting bounded incremental tail loads."""

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None: ...

    async def load_stream_tail(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        after_version: int,
        through_version: int,
        max_probes: int = MAX_WORM_PROBES,
    ) -> LoadedWormTail: ...


class CursorTipWormReader(WormReader):
    """Extension seam for adapters backed by authoritative Stream Cursors and Checkpoints."""

    @abstractmethod
    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None: ...

    @abstractmethod
    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]: ...

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        return None

    async def resolve_tip(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Sequence[int] = (),
    ) -> WormStreamTip:
        """Resolve authoritative Stream Cursor and Halt Marker read-only."""
        state = await WormStreamView(self).inspect(
            app_id, ledger_id, stream_key, probe_versions=probe_versions
        )
        halt = state.halt_incident if isinstance(state, HaltedStream) else None
        return WormStreamTip(cursor=state.cursor, halt=halt)

    async def load_stream(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Sequence[int] = (),
    ) -> LoadedWormStream:
        """Load one WORM Stream using bounded point-reads (ADR 0002)."""
        sid = (app_id, ledger_id, stream_key)
        cursor, _ = await self.get_cursor(*sid)
        halt = await self.get_halt(*sid)
        latest = await self.get_latest_checkpoint(*sid)
        initial: list[WormRecord] = [latest] if latest is not None else []
        required = [cursor.last_version] if cursor is not None and cursor.last_version >= 1 else []
        seeds: list[int] = [1, *(v for v in probe_versions if v > 1)]
        if cursor is not None:
            seeds.append(cursor.start_version)
        if halt is not None and halt.version is not None:
            seeds.append(halt.version)
        records, missing = await probe_full_stream(
            lambda ver: self.get_checkpoint(*sid, ver),
            app_id=app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            seed_versions=seeds,
            initial_records=initial,
            required_versions=required,
            max_probes=MAX_WORM_PROBES,
            check_checkpoint_bounds=True,
        )
        tip = cast(CheckpointRecord, records[-1]) if records else None
        synth = WormStreamView.from_records(
            app_id,
            ledger_id,
            stream_key,
            tip=tip,
            halt=halt,
        ).cursor
        return LoadedWormStream(
            records=records,
            cursor=synth,
            halt=halt,
            missing_versions=missing,
        )


class CheckpointStreamWormReader(CursorTipWormReader):
    """Adapts a bare single-Stream WormStreamReader to the CursorTipWormReader seam."""

    def __init__(self, storage: WormStreamReader) -> None:
        self._storage = storage

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        return await self._storage.get_checkpoint(app_id, ledger_id, stream_key, version)

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        return await self._storage.get_latest_checkpoint(app_id, ledger_id, stream_key)

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        return await self._storage.get_cursor(app_id, ledger_id, stream_key)

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        return await self._storage.get_halt(app_id, ledger_id, stream_key)

    async def close(self) -> None:
        await close_resource(self._storage)


class CheckpointStorageWormReader(CheckpointStreamWormReader):
    """Adapts a full CheckpointStorage or stream-listing reader with Ledger discovery."""

    async def discover_streams(self, app_id: str, ledger_id: str) -> DiscoveredStreams:
        list_fn = getattr(self._storage, "list_stream_cursors", None)
        if callable(list_fn):
            cursors = await list_fn(app_id, ledger_id)
        else:
            cursors = await WormStreamCoordinator(
                cast(CheckpointStorage, self._storage)
            ).list_cursors(app_id=app_id, ledger_id=ledger_id)
        refreshed = await WormStreamView(self).refresh_cursors(cursors)
        return DiscoveredStreams.from_cursors(refreshed)


def as_worm_reader(source: WormReader | WormStreamReader) -> WormReader:
    """Return `source` unchanged if a WormReader, else wrap with the matching cursor adapter."""
    if isinstance(source, WormReader):
        return source
    if callable(getattr(source, "list_stream_cursors", None)) or (
        callable(getattr(source, "list_cursors", None))
        and callable(getattr(source, "list_halts", None))
    ):
        return CheckpointStorageWormReader(source)
    return CheckpointStreamWormReader(source)


class WormRecordIssue(BaseModel):
    """Single verification failure found in an offline WORM record or stream."""

    source: str
    app_id: str | None = None
    ledger_id: str | None = None
    stream_key: str | None = None
    version: int | None = None
    reasons: list[str]


class WormStreamReport(BaseModel):
    """Offline WORM verification result for one ledger stream."""

    app_id: str
    ledger_id: str
    stream_key: str
    valid: bool
    record_count: int
    start_version: int | None = None
    last_version: int | None = None
    last_entry_hash: str | None = None
    last_checkpoint_hash: str | None = None
    issues: list[WormRecordIssue] = Field(default_factory=list)


class WormVerificationReport(BaseModel):
    """Aggregate offline verification report across WORM checkpoints."""

    valid: bool
    total_records: int
    total_streams: int
    corrupted_records: int
    streams: list[WormStreamReport]
    global_issues: list[WormRecordIssue] = Field(default_factory=list)


@dataclass(frozen=True)
class StreamVerificationResult:
    """Single-stream WORM checkpoint-chain verification outcome."""

    report: WormStreamReport
    records_by_version: dict[int, CheckpointRecord]
    reasons_by_version: dict[int, list[str]]
    all_reasons: list[str]


def _records_equivalent(a: WormRecord, b: WormRecord) -> bool:
    return checkpoint_records_equivalent(a, b)  # type: ignore[arg-type]


def _validate_verify_anchor(
    anchor: tuple[int, str, str | None],
    records: Sequence[WormRecord],
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
) -> StreamVerificationResult | None:
    a_ver, a_eh, a_cp = anchor
    if isinstance(a_ver, bool) or not isinstance(a_ver, int) or a_ver < 1:
        raise ValueError("anchor version must be an int >= 1")
    if not isinstance(a_eh, str) or not a_eh:
        raise ValueError("anchor entry_hash must be a non-empty string")
    if not records:
        return StreamVerificationResult(
            report=WormStreamReport(
                app_id=app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                valid=True,
                record_count=0,
                start_version=None,
                last_version=a_ver,
                last_entry_hash=a_eh,
                last_checkpoint_hash=a_cp,
                issues=[],
            ),
            records_by_version={},
            reasons_by_version={},
            all_reasons=[],
        )
    return None


def _dedupe_worm_records(
    records: Sequence[WormRecord],
    sources: Sequence[str] | None,
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
) -> tuple[
    list[tuple[str, WormRecord]],
    list[WormRecordIssue],
    dict[int, list[str]],
    list[str],
]:
    items_sorted = sorted(
        (
            (idx, sources[idx] if sources is not None else f"record:{idx}", rec)
            for idx, rec in enumerate(records)
        ),
        key=lambda triple: (triple[2].entry.version, triple[0]),
    )
    issues: list[WormRecordIssue] = []
    reasons_by_version: dict[int, list[str]] = {}
    all_reasons: list[str] = []
    seen_raw: dict[int, WormRecord] = {}
    unique_items: list[tuple[str, WormRecord]] = []
    for _, src, rec in items_sorted:
        ver = rec.entry.version
        existing = seen_raw.get(ver)
        if existing is not None:
            reason = (
                f"duplicate_version:v{ver}"
                if _records_equivalent(existing, rec)
                else f"fork_detected:v{ver}"
            )
            reasons_by_version.setdefault(ver, []).append(reason)
            all_reasons.append(f"v{ver}:{reason}")
            issues.append(
                WormRecordIssue(
                    source=src,
                    app_id=app_id,
                    ledger_id=ledger_id,
                    stream_key=stream_key,
                    version=ver,
                    reasons=[reason],
                )
            )
            continue
        seen_raw[ver] = rec
        unique_items.append((src, rec))
    return unique_items, issues, reasons_by_version, all_reasons


def _verify_direct_record(
    raw_rec: LedgerEntryAppendedEvent,
    *,
    idx: int,
    anchor: tuple[int, str, str | None] | None,
    stream_start_version: int | None,
    prev_version: int | None,
    prev_entry_hash: str | None,
    prev_checkpoint_hash: str | None,
    policy: AllowlistPolicy | None,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    reasons: list[str],
) -> tuple[CheckpointRecord, int | None]:
    entry = raw_rec.entry
    ver = entry.version
    if raw_rec.event_version != 1:
        reasons.append(f"unsupported_event_version:{raw_rec.event_version}")
    is_reset = False
    if idx == 0 and anchor is None:
        stream_start_version = ver
        if ver == 1 and entry.prev_hash is not None:
            reasons.append("invalid_genesis_prev_hash")
        elif ver > 1 and not entry.prev_hash:
            reasons.append("invalid_non_genesis_prev_hash")
        if policy is not None:
            pinned = policy.expected_start_version(app_id, ledger_id, stream_key)
            if pinned is not None and ver != pinned:
                reasons.append(f"start_version_below_pin:expected_{pinned}_got_{ver}")
    else:
        if idx == 0:
            stream_start_version = 1
            if anchor is not None and anchor[2] is not None:
                reasons.append("mixed_worm_record_formats")
        expected_ver = (prev_version + 1) if prev_version is not None else ver
        if ver != expected_ver:
            reasons.append(f"version_gap:expected_{expected_ver}_got_{ver}")
        if entry.prev_hash is None and entry.allow_chain_reset:
            is_reset = policy is None or policy.allows_direct_reset(
                app_id, ledger_id, raw_rec.entry_hash
            )
            if not is_reset:
                reasons.append("chain_reset_not_allowed")
        elif entry.prev_hash != prev_entry_hash:
            reasons.append("prev_hash_mismatch")
    rec = direct_event_to_checkpoint(
        raw_rec,
        start_version=stream_start_version or ver,
        prev_checkpoint_hash=prev_checkpoint_hash,
        chain_reset=is_reset,
    )
    return rec, stream_start_version


def _verify_checkpoint_genesis(
    rec: CheckpointRecord,
    *,
    policy: AllowlistPolicy | None,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    reasons: list[str],
) -> int:
    entry = rec.entry
    ver = entry.version
    if rec.chain_reset:
        reasons.append("invalid_genesis_chain_reset")
    if ver != rec.start_version:
        reasons.append(f"start_version_mismatch:expected_{rec.start_version}_got_{ver}")
    if rec.prev_checkpoint_hash is not None:
        reasons.append("invalid_genesis_prev_checkpoint_hash")
    if ver == 1 and entry.prev_hash is not None:
        reasons.append("invalid_genesis_prev_hash")
    elif ver > 1 and not entry.prev_hash:
        reasons.append("invalid_non_genesis_prev_hash")
    if policy is not None:
        pinned = policy.expected_start_version(app_id, ledger_id, stream_key)
        if pinned is not None and rec.start_version != pinned:
            reasons.append(f"start_version_below_pin:expected_{pinned}_got_{rec.start_version}")
    return rec.start_version


def _verify_checkpoint_link(
    rec: CheckpointRecord,
    *,
    idx: int,
    anchor: tuple[int, str, str | None] | None,
    stream_start_version: int | None,
    prev_version: int | None,
    prev_entry_hash: str | None,
    prev_checkpoint_hash: str | None,
    reasons: list[str],
) -> int | None:
    entry = rec.entry
    ver = entry.version
    if idx == 0:
        stream_start_version = rec.start_version
        if anchor is not None and rec.start_version > anchor[0]:
            reasons.append(f"start_version_changed:expected_{anchor[0]}_got_{rec.start_version}")
    elif rec.start_version != stream_start_version:
        reasons.append(
            f"start_version_changed:expected_{stream_start_version}_got_{rec.start_version}"
        )
    expected_ver = (prev_version + 1) if prev_version is not None else ver
    if ver != expected_ver:
        reasons.append(f"version_gap:expected_{expected_ver}_got_{ver}")
    if rec.chain_reset:
        if entry.prev_hash is not None:
            reasons.append("invalid_chain_reset_prev_hash")
        if not entry.allow_chain_reset:
            reasons.append("chain_reset_not_opted_in")
    elif entry.prev_hash != prev_entry_hash:
        reasons.append("prev_hash_mismatch")
    if anchor is not None and idx == 0 and anchor[2] is None:
        reasons.append("missing_anchor_checkpoint_hash")
    elif rec.prev_checkpoint_hash != prev_checkpoint_hash:
        reasons.append("prev_checkpoint_hash_mismatch")
    return stream_start_version


def _verify_checkpoint_record(
    rec: CheckpointRecord,
    *,
    idx: int,
    anchor: tuple[int, str, str | None] | None,
    stream_start_version: int | None,
    prev_version: int | None,
    prev_entry_hash: str | None,
    prev_checkpoint_hash: str | None,
    policy: AllowlistPolicy | None,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    reasons: list[str],
) -> int | None:
    if rec.format_version != 1:
        reasons.append(f"unsupported_format_version:{rec.format_version}")
    if idx == 0 and anchor is None:
        stream_start_version = _verify_checkpoint_genesis(
            rec,
            policy=policy,
            app_id=app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            reasons=reasons,
        )
    else:
        stream_start_version = _verify_checkpoint_link(
            rec,
            idx=idx,
            anchor=anchor,
            stream_start_version=stream_start_version,
            prev_version=prev_version,
            prev_entry_hash=prev_entry_hash,
            prev_checkpoint_hash=prev_checkpoint_hash,
            reasons=reasons,
        )
    expected_cp_hash = safe_compute_checkpoint_hash(
        entry_hash=rec.entry_hash,
        prev_checkpoint_hash=rec.prev_checkpoint_hash,
        start_version=rec.start_version,
        key_id=rec.key_id,
        algorithm=rec.algorithm,
        signature=rec.signature,
        chain_reset=rec.chain_reset,
    )
    if expected_cp_hash is None or rec.checkpoint_hash != expected_cp_hash:
        reasons.append("checkpoint_hash_mismatch")
    return stream_start_version


async def _verify_record_metadata_and_sig(
    rec: CheckpointRecord,
    *,
    has_direct: bool,
    policy: AllowlistPolicy | None,
    app_id: str,
    ledger_id: str,
    key_resolver: KeyResolver,
    allowed_set: frozenset[str] | None,
    reasons: list[str],
) -> None:
    entry = rec.entry
    if not entry.actor.strip():
        reasons.append("actor_missing_or_invalid")
    if not entry.notes.strip():
        reasons.append("notes_missing_or_invalid")
    ts_checks = (
        ((entry.timestamp, "timestamp"),)
        if has_direct
        else ((entry.timestamp, "timestamp"), (rec.accepted_at, "accepted_at"))
    )
    for ts_val, label in ts_checks:
        try:
            normalize_timestamp(ts_val)
        except (TypeError, ValueError):
            reasons.append(f"{label}_missing_or_invalid")

    if policy is not None:
        decision = policy.is_authorized(app_id, ledger_id, rec.key_id)
        if not decision:
            reasons.append(decision.detail or "unauthorized_producer")

    check = await verify_entry(
        entry,
        entry_hash=rec.entry_hash,
        key_id=rec.key_id,
        algorithm=rec.algorithm,
        signature=rec.signature,
        key_resolver=key_resolver,
        allowed_key_ids=allowed_set,
    )
    reasons.extend(check.tamper_reasons)


async def verify_stream_checkpoints(
    records: Sequence[WormRecord],
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy | None = None,
    expected_app_id: str | None = None,
    expected_ledger_id: str | None = None,
    expected_stream_key: str | None = None,
    allowed_key_ids: Collection[str] | None = None,
    sources: Sequence[str] | None = None,
    anchor: tuple[int, str, str | None] | None = None,
) -> StreamVerificationResult:
    """Verify all WORM checkpoints or direct events for a single stream."""
    if sources is not None and len(sources) != len(records):
        raise ValueError("sources length must match records length")
    if anchor is not None:
        empty_anchored = _validate_verify_anchor(
            anchor, records, app_id=app_id, ledger_id=ledger_id, stream_key=stream_key
        )
        if empty_anchored is not None:
            return empty_anchored

    has_direct = any(isinstance(r, LedgerEntryAppendedEvent) for r in records)
    has_cp = any(isinstance(r, CheckpointRecord) for r in records)
    if has_direct and has_cp:
        issue = WormRecordIssue(
            source=sources[0] if sources else "stream",
            app_id=app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            reasons=["mixed_worm_record_formats"],
        )
        return StreamVerificationResult(
            report=WormStreamReport(
                app_id=app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                valid=False,
                record_count=len(records),
                issues=[issue],
            ),
            records_by_version={},
            reasons_by_version={},
            all_reasons=["mixed_worm_record_formats"],
        )

    allowed_set = frozenset(allowed_key_ids) if allowed_key_ids is not None else None
    unique_items, issues, reasons_by_version, all_reasons = _dedupe_worm_records(
        records, sources, app_id=app_id, ledger_id=ledger_id, stream_key=stream_key
    )
    seen_by_version: dict[int, CheckpointRecord] = {}

    eff_app = expected_app_id if expected_app_id is not None else app_id
    eff_ledger = expected_ledger_id if expected_ledger_id is not None else ledger_id
    eff_stream = expected_stream_key if expected_stream_key is not None else stream_key

    stream_start_version: int | None = None
    prev_version: int | None = anchor[0] if anchor is not None else None
    prev_entry_hash: str | None = anchor[1] if anchor is not None else None
    prev_checkpoint_hash: str | None = anchor[2] if anchor is not None else None
    last_record: CheckpointRecord | None = None

    for idx, (src, raw_rec) in enumerate(unique_items):
        entry = raw_rec.entry
        ver = entry.version
        expected_context = (
            ("app_id", entry.app_id, eff_app),
            ("ledger_id", entry.ledger_id, eff_ledger),
            ("stream_key", entry.stream_key, eff_stream),
        )
        reasons: list[str] = [
            f"context_mismatch:{field}"
            for field, actual, expected in expected_context
            if actual != expected
        ]

        if isinstance(raw_rec, LedgerEntryAppendedEvent):
            rec, stream_start_version = _verify_direct_record(
                raw_rec,
                idx=idx,
                anchor=anchor,
                stream_start_version=stream_start_version,
                prev_version=prev_version,
                prev_entry_hash=prev_entry_hash,
                prev_checkpoint_hash=prev_checkpoint_hash,
                policy=policy,
                app_id=app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                reasons=reasons,
            )
        else:
            rec = raw_rec
            stream_start_version = _verify_checkpoint_record(
                rec,
                idx=idx,
                anchor=anchor,
                stream_start_version=stream_start_version,
                prev_version=prev_version,
                prev_entry_hash=prev_entry_hash,
                prev_checkpoint_hash=prev_checkpoint_hash,
                policy=policy,
                app_id=app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                reasons=reasons,
            )

        seen_by_version[ver] = rec
        await _verify_record_metadata_and_sig(
            rec,
            has_direct=has_direct,
            policy=policy,
            app_id=app_id,
            ledger_id=ledger_id,
            key_resolver=key_resolver,
            allowed_set=allowed_set,
            reasons=reasons,
        )

        if reasons:
            reasons_by_version.setdefault(ver, []).extend(reasons)
            all_reasons.extend(f"v{ver}:{r}" for r in reasons)
            issues.append(
                WormRecordIssue(
                    source=src,
                    app_id=app_id,
                    ledger_id=ledger_id,
                    stream_key=stream_key,
                    version=ver,
                    reasons=reasons,
                )
            )

        prev_version = ver
        prev_entry_hash = rec.entry_hash
        prev_checkpoint_hash = rec.checkpoint_hash
        last_record = rec

    report = WormStreamReport(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        valid=not issues,
        record_count=len(records),
        start_version=stream_start_version,
        last_version=last_record.entry.version if last_record is not None else None,
        last_entry_hash=last_record.entry_hash if last_record is not None else None,
        last_checkpoint_hash=(
            None if has_direct else (last_record.checkpoint_hash if last_record else None)
        ),
        issues=issues,
    )
    return StreamVerificationResult(
        report=report,
        records_by_version=seen_by_version,
        reasons_by_version=reasons_by_version,
        all_reasons=all_reasons,
    )


async def verify_checkpoint_chain(
    records: Sequence[WormRecord | Mapping[str, Any]],
    *,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy | None = None,
    expected_app_id: str | None = None,
    expected_ledger_id: str | None = None,
    expected_stream_key: str | None = None,
    allowed_key_ids: Collection[str] | None = None,
    sources: Sequence[str] | None = None,
) -> WormVerificationReport:
    """Verify stored WORM checkpoints or direct events offline without receiver state."""
    if sources is not None and len(sources) != len(records):
        raise ValueError("sources length must match records length")

    grouped: dict[tuple[str, str, str], tuple[list[WormRecord], list[str]]] = {}
    global_issues: list[WormRecordIssue] = []
    corrupted = 0

    for idx, raw in enumerate(records):
        src = sources[idx] if sources is not None else f"record:{idx}"
        try:
            rec = (
                raw
                if isinstance(raw, (CheckpointRecord, LedgerEntryAppendedEvent))
                else parse_worm_record(raw)
            )
        except (ValidationError, TypeError, ValueError):
            corrupted += 1
            global_issues.append(WormRecordIssue(source=src, reasons=["invalid_checkpoint_record"]))
            continue
        key = (rec.entry.app_id, rec.entry.ledger_id, rec.entry.stream_key)
        stream_recs, stream_srcs = grouped.setdefault(key, ([], []))
        stream_recs.append(rec)
        stream_srcs.append(src)

    streams: list[WormStreamReport] = []
    for stream_id in sorted(grouped):
        stream_recs, stream_srcs = grouped[stream_id]
        result = await verify_stream_checkpoints(
            stream_recs,
            app_id=stream_id[0],
            ledger_id=stream_id[1],
            stream_key=stream_id[2],
            key_resolver=key_resolver,
            policy=policy,
            expected_app_id=expected_app_id,
            expected_ledger_id=expected_ledger_id,
            expected_stream_key=expected_stream_key,
            allowed_key_ids=allowed_key_ids,
            sources=stream_srcs,
        )
        streams.append(result.report)

    all_valid = not global_issues and all(s.valid for s in streams)
    return WormVerificationReport(
        valid=all_valid,
        total_records=len(records),
        total_streams=len(streams),
        corrupted_records=corrupted,
        streams=streams,
        global_issues=global_issues,
    )


def matches_worm_filter(
    rec: WormRecord,
    app_id: str | None,
    ledger_id: str | None,
    stream_key: str | None,
) -> bool:
    """Return True iff `rec` matches all non-None filter identifiers."""
    if app_id is not None and rec.entry.app_id != app_id:
        return False
    if ledger_id is not None and rec.entry.ledger_id != ledger_id:
        return False
    if stream_key is not None and rec.entry.stream_key != stream_key:
        return False
    return True


@dataclass(frozen=True, slots=True)
class DecodedWormBatch:
    """Non-short-circuiting decoded WORM records, Halt Markers, and structural issues."""

    records: list[tuple[str, WormRecord]]
    halts: dict[tuple[str, str, str], SecurityIncident]
    parse_issues: list[WormRecordIssue]
    misplaced_issues: list[WormRecordIssue]
    stream_issues: dict[tuple[str, str, str], list[WormRecordIssue]]
    corrupted_count: int = 0

    def index_strict(self) -> dict[tuple[str, str, str], dict[int, WormRecord]]:
        """Fail closed on any structural issue, mixed format, duplicate version, or fork."""

        def _raise_issue(issue: WormRecordIssue) -> None:
            reason = issue.reasons[0]
            if reason == "corrupted_jsonl_line":
                formatted = f"corrupted_jsonl_line:{issue.source.rsplit(':line:', 1)[-1]}"
            elif reason == "corrupted_checkpoint_blob":
                formatted = f"corrupted_checkpoint_blob:{issue.source}"
            else:
                formatted = reason
            raise LedgerTamperedError(issue.stream_key or "__worm__", [formatted])

        halt_prefixes = (
            "corrupted_incident_jsonl_line:",
            "corrupted_halt_blob:",
            "invalid_halt_blob:",
        )
        cp_issues = [
            *(i for i in self.parse_issues if not i.reasons[0].startswith(halt_prefixes)),
            *self.misplaced_issues,
            *(item for items in self.stream_issues.values() for item in items),
        ]
        if cp_issues:
            _raise_issue(cp_issues[0])

        indexed: dict[tuple[str, str, str], dict[int, WormRecord]] = {}
        for _, rec in self.records:
            sid = (rec.entry.app_id, rec.entry.ledger_id, rec.entry.stream_key)
            by_ver = indexed.setdefault(sid, {})
            if by_ver and type(next(iter(by_ver.values()))) is not type(rec):
                raise LedgerTamperedError(rec.entry.stream_key, ["mixed_worm_record_formats"])
            existing = by_ver.get(rec.entry.version)
            if existing is not None:
                reason = (
                    f"duplicate_version:v{rec.entry.version}"
                    if _records_equivalent(existing, rec)
                    else f"fork_detected:v{rec.entry.version}"
                )
                raise LedgerTamperedError(rec.entry.stream_key, [reason])
            by_ver[rec.entry.version] = rec

        for issue in self.parse_issues:
            if issue.reasons[0].startswith(halt_prefixes):
                _raise_issue(issue)
        return indexed


async def verify_decoded_batch(
    batch: DecodedWormBatch,
    *,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy | None = None,
    app_id: str | None = None,
    ledger_id: str | None = None,
    stream_key: str | None = None,
    allowed_key_ids: Collection[str] | None = None,
) -> WormVerificationReport:
    """Verify a DecodedWormBatch offline without short-circuiting on structural issues."""
    report = await verify_checkpoint_chain(
        [rec for _, rec in batch.records],
        key_resolver=key_resolver,
        policy=policy,
        expected_app_id=app_id,
        expected_ledger_id=ledger_id,
        expected_stream_key=stream_key,
        allowed_key_ids=allowed_key_ids,
        sources=[src for src, _ in batch.records],
    )
    extra_global = [*batch.parse_issues, *batch.misplaced_issues]
    if not extra_global and not batch.stream_issues:
        return report
    updated_streams = [
        s.model_copy(update={"valid": False, "issues": [*s.issues, *extra]})
        if (extra := batch.stream_issues.get((s.app_id, s.ledger_id, s.stream_key)))
        else s
        for s in report.streams
    ]
    all_valid = (
        not extra_global and not report.global_issues and all(s.valid for s in updated_streams)
    )
    return report.model_copy(
        update={
            "valid": all_valid,
            "total_records": report.total_records + len(extra_global),
            "corrupted_records": report.corrupted_records + batch.corrupted_count,
            "streams": updated_streams,
            "global_issues": [*extra_global, *report.global_issues],
        }
    )
