from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path
from typing import Any, ClassVar, Self
from urllib.parse import unquote

import httpx2
from pydantic import BaseModel, Field, ValidationError

from dapr_ledger._internal import close_resource, normalize_timestamp
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.azure import (
    DEFAULT_BLOB_CONCURRENCY,
    AzureBlobClient,
    download_blobs_with_prefix,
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
    CheckpointRecord,
    LedgerEntryAppendedEvent,
    SecurityIncident,
    StreamCursor,
    validate_identifier,
)
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import (
    WormStreamReader,
    checkpoint_blob_name,
    encode_storage_segment,
    halt_blob_name,
    halt_stream_id,
    stream_blob_prefix,
)
from dapr_ledger.verification import (
    checkpoint_records_equivalent,
    compute_checkpoint_hash,
    safe_compute_checkpoint_hash,
    verify_entry,
)
from dapr_ledger.worm_state import synthesize_cursor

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


def parse_worm_record(
    raw: bytes | bytearray | str | Mapping[str, Any],
) -> CheckpointRecord | LedgerEntryAppendedEvent:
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


async def probe_stream_tail(
    fetch_one: Callable[[int], Awaitable[CheckpointRecord | LedgerEntryAppendedEvent | None]],
    *,
    after_version: int,
    through_version: int,
    max_probes: int = MAX_WORM_PROBES,
    concurrency: int = 1,
) -> tuple[list[CheckpointRecord | LedgerEntryAppendedEvent], list[int]]:
    """Fetch WORM records in (after_version, through_version] and probe upward for rollbacks."""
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
    fetched: dict[int, CheckpointRecord | LedgerEntryAppendedEvent] = {}
    target_vers = range(after_version + 1, through_version + 1)
    if len(target_vers) > max_probes:
        raise StorageUnavailableError(
            f"WORM tail probe limit exceeded ({len(target_vers)} > {max_probes})"
        )
    if target_vers:
        if concurrency > 1:
            sem = asyncio.Semaphore(concurrency)

            async def _fetch(
                ver: int,
            ) -> tuple[int, CheckpointRecord | LedgerEntryAppendedEvent | None]:
                async with sem:
                    return ver, await fetch_one(ver)

            for ver, rec in await asyncio.gather(*(_fetch(v) for v in target_vers)):
                if rec is not None:
                    fetched[ver] = rec
        else:
            for ver in target_vers:
                rec = await fetch_one(ver)
                if rec is not None:
                    fetched[ver] = rec
    end_probe = through_version
    for _ in range(max_probes):
        rec = await fetch_one(end_probe + 1)
        if rec is None:
            break
        end_probe += 1
        fetched[end_probe] = rec
    if not fetched:
        return [], []
    end_ver = max(fetched)
    missing = [v for v in range(after_version + 1, end_ver + 1) if v not in fetched]
    return [fetched[v] for v in sorted(fetched)], missing


def _missing_gap_starts(
    records: Sequence[CheckpointRecord | LedgerEntryAppendedEvent],
) -> list[int]:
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
    return missing_starts


@dataclass(frozen=True, slots=True)
class WormReaderCapabilities:
    """Static capability declaration for a WORM Stream reader."""

    supports_tail: bool = False
    prefers_full_load: bool = False
    can_run_gate: bool = True


@dataclass(frozen=True, slots=True)
class LoadedWormStream:
    """Loaded authoritative WORM records, optional cursor, halt marker, and missing versions."""

    records: list[CheckpointRecord | LedgerEntryAppendedEvent]
    cursor: StreamCursor | None
    halt: SecurityIncident | None
    missing_versions: list[int]


class WormReader:
    """Base seam for WORM Stream readers used by Reconciliation and verification."""

    capabilities: ClassVar[WormReaderCapabilities] = WormReaderCapabilities()

    def prefers_full_load_for(self, app_id: str, ledger_id: str, stream_key: str) -> bool:
        """Return whether this reader prefers full-stream loading over cursor-tip fast path."""
        return self.capabilities.prefers_full_load

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        return None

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

    async def discover_streams(
        self, app_id: str, ledger_id: str
    ) -> tuple[list[str], dict[str, StreamCursor]]:
        """Discover known WORM stream keys and optional authoritative cursors."""
        cursors = await self.list_stream_cursors(app_id, ledger_id)
        return [c.stream_key for c in cursors], {c.stream_key: c for c in cursors}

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
        fetched: dict[int, CheckpointRecord] = {}
        missing: set[int] = set()
        start_ver: int | None = None
        end_ver = 0
        probes_left = MAX_WORM_PROBES

        def _check_budget(probes: int) -> None:
            if probes > probes_left:
                raise StorageUnavailableError(
                    f"WORM checkpoint probe limit exceeded for {ledger_id}/{stream_key}; "
                    "use offline JSONL or Azure evidence for full reconciliation"
                )

        async def _probe(ver: int) -> CheckpointRecord | None:
            nonlocal probes_left
            if ver in fetched:
                return fetched[ver]
            _check_budget(1)
            probes_left -= 1
            rec = await self.get_checkpoint(*sid, ver)
            if rec is not None:
                e = rec.entry
                if (e.app_id, e.ledger_id, e.stream_key, e.version) != (*sid, ver):
                    raise StorageUnavailableError("WORM checkpoint identity does not match request")
                fetched[ver] = rec
            return rec

        def _adopt(rec: CheckpointRecord) -> None:
            nonlocal start_ver, end_ver
            e = rec.entry
            if (
                e.app_id,
                e.ledger_id,
                e.stream_key,
            ) != sid or not 1 <= rec.start_version <= e.version:
                raise StorageUnavailableError("Invalid WORM checkpoint bounds or stream identity")
            rec_start = rec.start_version
            start_ver = rec_start if start_ver is None else min(start_ver, rec_start)
            end_ver = max(end_ver, rec.entry.version)

        latest = await self.get_latest_checkpoint(*sid)
        if latest is not None:
            fetched[latest.entry.version] = latest
            _adopt(latest)
        if cursor is not None and cursor.last_version >= 1:
            if not (start_ver is not None and start_ver <= cursor.last_version <= end_ver):
                last_rec = await _probe(cursor.last_version)
                if last_rec is not None:
                    _adopt(last_rec)
                else:
                    missing.add(cursor.last_version)
        candidates = [1, *(v for v in probe_versions if v > 1)]
        if cursor is not None:
            candidates.append(cursor.start_version)
        if halt is not None and halt.version is not None:
            candidates.append(halt.version)
        for cand in candidates:
            if cand >= 1 and not (start_ver is not None and start_ver <= cand <= end_ver):
                if (rec := await _probe(cand)) is not None:
                    _adopt(rec)
        if start_ver is not None:
            _check_budget(end_ver - start_ver + 1 - len(fetched))
            while await _probe(end_ver + 1) is not None:
                end_ver += 1
                _check_budget(end_ver - start_ver + 1 - len(fetched))
            for ver in range(start_ver, end_ver + 1):
                if await _probe(ver) is None:
                    missing.add(ver)
            min_rec_start = min(max(1, r.start_version) for r in fetched.values())
            if min_rec_start < start_ver:
                if await _probe(min_rec_start) is not None:
                    _check_budget(start_ver - min_rec_start - 1)
                    for ver in range(min_rec_start, start_ver):
                        if await _probe(ver) is None:
                            missing.add(ver)
                else:
                    missing.add(min_rec_start)
        cursor = synthesize_cursor(
            app_id=app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            tip=fetched[max(fetched)] if fetched else None,
            halt=halt,
        )
        return LoadedWormStream(
            records=list(sorted(fetched.values(), key=lambda r: r.entry.version)),
            cursor=cursor,
            halt=halt,
            missing_versions=sorted(missing),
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
        """Load incremental WORM tail records after `after_version`."""
        raise NotImplementedError(f"{type(self).__name__} does not support load_stream_tail")

    async def close(self) -> None:
        return None

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()


class CheckpointStorageWormReader(WormReader):
    """Adapts a raw CheckpointStorage or custom WormStreamReader to the WormReader seam."""

    def __init__(self, storage: WormStreamReader) -> None:
        self._storage = storage
        self.capabilities = WormReaderCapabilities(  # type: ignore[misc]
            supports_tail=False,
            prefers_full_load=False,
            can_run_gate=callable(getattr(storage, "list_stream_cursors", None)),
        )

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

    async def list_stream_cursors(self, app_id: str, ledger_id: str) -> list[StreamCursor]:
        fn = getattr(self._storage, "list_stream_cursors", None)
        return await fn(app_id, ledger_id) if callable(fn) else []

    async def close(self) -> None:
        await close_resource(self._storage)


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


def _records_equivalent(
    a: CheckpointRecord | LedgerEntryAppendedEvent,
    b: CheckpointRecord | LedgerEntryAppendedEvent,
) -> bool:
    return checkpoint_records_equivalent(a, b)  # type: ignore[arg-type]


async def verify_stream_checkpoints(
    records: Sequence[CheckpointRecord | LedgerEntryAppendedEvent],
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

    items_sorted = sorted(
        (
            (idx, sources[idx] if sources is not None else f"record:{idx}", rec)
            for idx, rec in enumerate(records)
        ),
        key=lambda triple: (triple[2].entry.version, triple[0]),
    )
    allowed_set = frozenset(allowed_key_ids) if allowed_key_ids is not None else None
    issues: list[WormRecordIssue] = []
    reasons_by_version: dict[int, list[str]] = {}
    all_reasons: list[str] = []

    seen_by_version: dict[int, CheckpointRecord] = {}
    seen_raw: dict[int, CheckpointRecord | LedgerEntryAppendedEvent] = {}
    unique_items: list[tuple[str, CheckpointRecord | LedgerEntryAppendedEvent]] = []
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
                    if policy is not None and not policy.allows_chain_reset(app_id, ledger_id):
                        reasons.append("chain_reset_not_allowed")
                    else:
                        is_reset = True
                elif entry.prev_hash != prev_entry_hash:
                    reasons.append("prev_hash_mismatch")
            rec = direct_event_to_checkpoint(
                raw_rec,
                start_version=stream_start_version or ver,
                prev_checkpoint_hash=prev_checkpoint_hash,
                chain_reset=is_reset,
            )
        else:
            rec = raw_rec
            if rec.format_version != 1:
                reasons.append(f"unsupported_format_version:{rec.format_version}")
            if idx == 0 and anchor is None:
                stream_start_version = rec.start_version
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
                        reasons.append(
                            f"start_version_below_pin:expected_{pinned}_got_{rec.start_version}"
                        )
            else:
                if idx == 0:
                    stream_start_version = rec.start_version
                    if anchor is not None and rec.start_version > anchor[0]:
                        reasons.append(
                            f"start_version_changed:expected_{anchor[0]}_got_{rec.start_version}"
                        )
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

        seen_by_version[ver] = rec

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
    records: Sequence[CheckpointRecord | LedgerEntryAppendedEvent | Mapping[str, Any]],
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

    grouped: dict[
        tuple[str, str, str], tuple[list[CheckpointRecord | LedgerEntryAppendedEvent], list[str]]
    ] = {}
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


def _matches_filter(
    rec: CheckpointRecord | LedgerEntryAppendedEvent,
    app_id: str | None,
    ledger_id: str | None,
    stream_key: str | None,
) -> bool:
    if app_id is not None and rec.entry.app_id != app_id:
        return False
    if ledger_id is not None and rec.entry.ledger_id != ledger_id:
        return False
    if stream_key is not None and rec.entry.stream_key != stream_key:
        return False
    return True


@dataclass(frozen=True, slots=True)
class OfflineWormBatch:
    """Structured raw Checkpoints, direct events, Halt Markers, and structural issues."""

    records: list[tuple[str, CheckpointRecord | LedgerEntryAppendedEvent]]
    halts: dict[tuple[str, str, str], SecurityIncident]
    parse_issues: list[WormRecordIssue]
    misplaced_issues: list[WormRecordIssue]
    stream_issues: dict[tuple[str, str, str], list[WormRecordIssue]]
    corrupted_count: int = 0

    def index_strict(
        self,
    ) -> dict[tuple[str, str, str], dict[int, CheckpointRecord | LedgerEntryAppendedEvent]]:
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

        indexed: dict[
            tuple[str, str, str], dict[int, CheckpointRecord | LedgerEntryAppendedEvent]
        ] = {}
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


def _load_worm_jsonl(
    checkpoints_path: Path | str,
    *,
    incidents_path: Path | str | None = None,
    app_id: str | None = None,
    ledger_id: str | None = None,
    stream_key: str | None = None,
    include_halts: bool = False,
) -> OfflineWormBatch:
    """Load Checkpoints or direct events (and optional Halt Markers) from JSONL."""
    log_path = Path(checkpoints_path)
    if not log_path.is_file():
        raise FileNotFoundError(f"WORM checkpoints JSONL not found: {log_path}")

    records: list[tuple[str, CheckpointRecord | LedgerEntryAppendedEvent]] = []
    parse_issues: list[WormRecordIssue] = []
    corrupted_count = 0

    for lineno, line in enumerate(log_path.read_bytes().splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        src = f"{log_path}:line:{lineno}"
        try:
            rec = parse_worm_record(stripped)
        except (ValidationError, ValueError):
            parse_issues.append(WormRecordIssue(source=src, reasons=["corrupted_jsonl_line"]))
            corrupted_count += 1
            continue
        if _matches_filter(rec, app_id, ledger_id, stream_key):
            records.append((src, rec))

    halts: dict[tuple[str, str, str], SecurityIncident] = {}
    if include_halts:
        if incidents_path is not None:
            inc_path: Path | None = Path(incidents_path)
            if not inc_path.is_file():
                raise FileNotFoundError(f"Incidents JSONL file not found: {inc_path}")
        else:
            inc_path = cand if (cand := log_path.with_name("incidents.jsonl")).is_file() else None
        if inc_path is not None and inc_path.is_file():
            for lineno, line in enumerate(inc_path.read_bytes().splitlines(), start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    inc = SecurityIncident.model_validate_json(stripped)
                except (ValidationError, ValueError):
                    parse_issues.append(
                        WormRecordIssue(
                            source=f"{inc_path}:line:{lineno}",
                            reasons=[f"corrupted_incident_jsonl_line:{lineno}"],
                        )
                    )
                    continue
                if sid := halt_stream_id(inc):
                    halts.setdefault(sid, inc)

    return OfflineWormBatch(
        records=records,
        halts=halts,
        parse_issues=parse_issues,
        misplaced_issues=[],
        stream_issues={},
        corrupted_count=corrupted_count,
    )


async def _load_worm_azure_blob(
    *,
    connection_string: str | None = None,
    account_url: str | None = None,
    checkpoints_container: str = "checkpoints",
    incidents_container: str = "incidents",
    blob_service_client: Any = None,
    app_id: str | None = None,
    ledger_id: str | None = None,
    stream_key: str | None = None,
    include_halts: bool = False,
    caller_name: str = "load_worm_azure_blob",
) -> OfflineWormBatch:
    """Load Checkpoints (and optional Halt Markers) from Azure Blob without short-circuiting."""
    prefix = stream_blob_prefix(app_id, ledger_id, stream_key, validate=True)
    downloaded = await download_blobs_with_prefix(
        container_name=checkpoints_container,
        prefix=prefix,
        connection_string=connection_string,
        account_url=account_url,
        blob_service_client=blob_service_client,
        caller_name=caller_name,
    )

    records: list[tuple[str, CheckpointRecord | LedgerEntryAppendedEvent]] = []
    parse_issues: list[WormRecordIssue] = []
    misplaced_issues: list[WormRecordIssue] = []
    stream_issues: dict[tuple[str, str, str], list[WormRecordIssue]] = {}
    corrupted_count = 0

    for name, raw in downloaded:
        try:
            rec = parse_worm_record(raw)
        except (ValidationError, ValueError):
            parse_issues.append(WormRecordIssue(source=name, reasons=["corrupted_checkpoint_blob"]))
            corrupted_count += 1
            continue
        expected_name = checkpoint_blob_name(
            rec.entry.app_id, rec.entry.ledger_id, rec.entry.stream_key, rec.entry.version
        )
        mismatch_issue = (
            WormRecordIssue(
                source=name,
                app_id=rec.entry.app_id,
                ledger_id=rec.entry.ledger_id,
                stream_key=rec.entry.stream_key,
                version=rec.entry.version,
                reasons=[f"blob_path_mismatch:expected_{expected_name}"],
            )
            if name != expected_name
            else None
        )
        if not _matches_filter(rec, app_id, ledger_id, stream_key):
            if mismatch_issue is not None:
                misplaced_issues.append(mismatch_issue)
            continue
        if mismatch_issue is not None:
            sid = (rec.entry.app_id, rec.entry.ledger_id, rec.entry.stream_key)
            stream_issues.setdefault(sid, []).append(mismatch_issue)
        records.append((name, rec))

    halts: dict[tuple[str, str, str], SecurityIncident] = {}
    if include_halts:
        halt_prefix = stream_blob_prefix(
            app_id, ledger_id, stream_key, namespace="halts", leaf=True, validate=True
        )
        halt_blobs = await download_blobs_with_prefix(
            container_name=incidents_container,
            prefix=halt_prefix,
            connection_string=connection_string,
            account_url=account_url,
            blob_service_client=blob_service_client,
            caller_name=caller_name,
        )
        for name, raw in halt_blobs:
            try:
                inc = SecurityIncident.model_validate_json(raw)
            except (ValidationError, ValueError):
                parse_issues.append(
                    WormRecordIssue(source=name, reasons=[f"corrupted_halt_blob:{name}"])
                )
                continue
            sid = halt_stream_id(inc)
            if sid is None or name != halt_blob_name(*sid):
                parse_issues.append(
                    WormRecordIssue(
                        source=name,
                        stream_key=inc.stream_key,
                        reasons=[f"invalid_halt_blob:{name}"],
                    )
                )
                continue
            halts.setdefault(sid, inc)

    return OfflineWormBatch(
        records=records,
        halts=halts,
        parse_issues=parse_issues,
        misplaced_issues=misplaced_issues,
        stream_issues=stream_issues,
        corrupted_count=corrupted_count,
    )


async def _verify_offline_batch(
    batch: OfflineWormBatch,
    *,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy | None,
    app_id: str | None,
    ledger_id: str | None,
    stream_key: str | None,
    allowed_key_ids: Collection[str] | None,
) -> WormVerificationReport:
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


async def verify_worm_jsonl(
    path: Path | str,
    *,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy | None = None,
    app_id: str | None = None,
    ledger_id: str | None = None,
    stream_key: str | None = None,
    allowed_key_ids: Collection[str] | None = None,
) -> WormVerificationReport:
    """Verify a FileCheckpointStorage `checkpoints.jsonl` WORM log offline."""
    batch = _load_worm_jsonl(path, app_id=app_id, ledger_id=ledger_id, stream_key=stream_key)
    return await _verify_offline_batch(
        batch,
        key_resolver=key_resolver,
        policy=policy,
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        allowed_key_ids=allowed_key_ids,
    )


async def verify_worm_azure_blob(
    *,
    connection_string: str | None = None,
    account_url: str | None = None,
    checkpoints_container: str = "checkpoints",
    blob_service_client: Any = None,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy | None = None,
    app_id: str | None = None,
    ledger_id: str | None = None,
    stream_key: str | None = None,
    allowed_key_ids: Collection[str] | None = None,
) -> WormVerificationReport:
    """Verify an Azure Blob WORM `checkpoints` container offline using only public keys."""
    batch = await _load_worm_azure_blob(
        connection_string=connection_string,
        account_url=account_url,
        checkpoints_container=checkpoints_container,
        blob_service_client=blob_service_client,
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        caller_name="verify_worm_azure_blob",
    )
    return await _verify_offline_batch(
        batch,
        key_resolver=key_resolver,
        policy=policy,
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        allowed_key_ids=allowed_key_ids,
    )


async def verify_worm_dapr_state(
    *,
    store_name: str = "worm-statestore",
    app_id: str,
    ledger_id: str,
    stream_keys: Sequence[str],
    key_resolver: KeyResolver,
    policy: AllowlistPolicy | None = None,
    allowed_key_ids: Collection[str] | None = None,
    key_prefix: str = DEFAULT_WORM_KEY_PREFIX,
    dapr_http_url: str | None = None,
    api_token: ApiTokenArg = ENV_API_TOKEN,
    client: httpx2.AsyncClient | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
    http: DaprHttpClient | None = None,
    start_versions: Mapping[str, int] | None = None,
) -> WormVerificationReport:
    """Verify direct-WORM events stored in a Dapr State Store offline."""
    app_clean = validate_identifier(app_id, field_name="app_id")
    ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    reader = DaprStateWormReader(
        store_name=store_name,
        dapr_http_url=dapr_http_url,
        api_token=api_token,
        key_prefix=key_prefix,
        client=client,
        transport=transport,
        http=http,
    )
    try:
        streams: list[WormStreamReport] = []
        total_records = 0
        for raw_sk in sorted(set(stream_keys)):
            sk = validate_identifier(raw_sk, field_name="stream_key")
            pinned = policy.expected_start_version(app_clean, ledger_clean, sk) if policy else None
            probes = [1]
            if pinned is not None:
                probes.append(pinned)
            if start_versions and sk in start_versions:
                probes.append(start_versions[sk])
            events, missing = await reader.load_stream_events(
                app_clean, ledger_clean, sk, probe_versions=probes
            )
            total_records += len(events)
            res = await verify_stream_checkpoints(
                events,
                app_id=app_clean,
                ledger_id=ledger_clean,
                stream_key=sk,
                key_resolver=key_resolver,
                policy=policy,
                allowed_key_ids=allowed_key_ids,
            )
            report = res.report
            if missing:
                extra = [
                    WormRecordIssue(
                        source=f"dapr:{store_name}:{sk}:v{v}",
                        app_id=app_clean,
                        ledger_id=ledger_clean,
                        stream_key=sk,
                        version=v,
                        reasons=["missing_worm_checkpoint"],
                    )
                    for v in missing
                ]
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
    finally:
        await close_resource(reader)


class DaprStateWormReader(DaprClientMixin, WormReader):
    """Read-only WormReader for direct-WORM events in a Dapr State Store."""

    capabilities: ClassVar[WormReaderCapabilities] = WormReaderCapabilities(
        supports_tail=True, prefers_full_load=True, can_run_gate=True
    )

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

    async def discover_streams(
        self, app_id: str, ledger_id: str
    ) -> tuple[list[str], dict[str, StreamCursor]]:
        return [], {}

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
        max_probes: int = MAX_WORM_PROBES,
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
        """Fetch direct-WORM events after after_version and probe upward for rollbacks."""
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


class AzureBlobWormReader(WormReader):
    """Unified read-only WormReader for Azure Blob WORM verification (incremental and full)."""

    capabilities: ClassVar[WormReaderCapabilities] = WormReaderCapabilities(
        supports_tail=True, prefers_full_load=True, can_run_gate=True
    )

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
        pairs = await self._blobs.download_blobs_with_prefix(
            self._incidents_container,
            prefix,
            label="halts",
            sort=True,
            ignore_missing_container=True,
        )
        halts: dict[str, SecurityIncident] = {}
        for name, raw in pairs:
            try:
                inc = SecurityIncident.model_validate_json(raw or b"")
            except (ValidationError, ValueError) as exc:
                raise LedgerTamperedError("_halt", [f"corrupted_halt_blob:{name}"]) from exc
            sid = halt_stream_id(inc)
            if sid is None or name != halt_blob_name(*sid):
                raise LedgerTamperedError(inc.stream_key or "_halt", [f"invalid_halt_blob:{name}"])
            halts.setdefault(sid[2], inc)
        self._halts_cache[cache_key] = halts
        return halts

    async def list_stream_keys(self, app_id: str, ledger_id: str) -> list[str]:
        """Discover stream keys via walk_blobs (or list_blobs fallback) without downloading data."""
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        prefix = stream_blob_prefix(app_clean, ledger_clean, validate=True)
        container = self._blobs.service.get_container_client(self._checkpoints_container)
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
            if not is_azure_error(exc, "ResourceNotFoundError"):
                raise StorageUnavailableError(f"Azure WORM stream listing failed: {exc}") from exc
        self._halts_cache.pop((app_clean, ledger_clean), None)
        halts = await self._load_halts(app_clean, ledger_clean)
        streams.update(halts.keys())
        return sorted(streams)

    async def discover_streams(
        self, app_id: str, ledger_id: str
    ) -> tuple[list[str], dict[str, StreamCursor]]:
        return await self.list_stream_keys(app_id, ledger_id), {}

    async def get_record(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | LedgerEntryAppendedEvent | None:
        """Download and identity-check one WORM blob by exact version."""
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_clean = validate_identifier(stream_key, field_name="stream_key")
        blob_name = checkpoint_blob_name(app_clean, ledger_clean, stream_clean, version)
        raw = await self._blobs.download_blob(
            self._checkpoints_container, blob_name, label="Azure WORM blob"
        )
        if raw is None:
            return None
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
        max_probes: int = MAX_WORM_PROBES,
    ) -> tuple[list[CheckpointRecord | LedgerEntryAppendedEvent], list[int]]:
        """Fetch WORM blobs in (after_version, through_version] and probe upward for rollbacks."""
        return await probe_stream_tail(
            lambda ver: self.get_record(app_id, ledger_id, stream_key, ver),
            after_version=after_version,
            through_version=through_version,
            max_probes=max_probes,
            concurrency=self._concurrency,
        )

    async def load_stream_records(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> list[CheckpointRecord | LedgerEntryAppendedEvent]:
        """Download and strictly index all WORM blobs for a single stream."""
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_clean = validate_identifier(stream_key, field_name="stream_key")
        prefix = stream_blob_prefix(app_clean, ledger_clean, stream_clean, validate=True)
        pairs = await self._blobs.download_blobs_with_prefix(
            self._checkpoints_container,
            prefix,
            label="Azure WORM stream blobs",
            sort=True,
            ignore_missing_container=True,
        )
        by_ver: dict[int, CheckpointRecord | LedgerEntryAppendedEvent] = {}
        for name, raw in pairs:
            try:
                rec = parse_worm_record(raw or b"")
            except (ValidationError, ValueError) as exc:
                raise LedgerTamperedError(stream_clean, ["corrupted_checkpoint_blob"]) from exc
            expected = checkpoint_blob_name(
                rec.entry.app_id, rec.entry.ledger_id, rec.entry.stream_key, rec.entry.version
            )
            if name != expected:
                raise LedgerTamperedError(stream_clean, [f"blob_path_mismatch:expected_{expected}"])
            ver = rec.entry.version
            if ver in by_ver:
                raise LedgerTamperedError(stream_clean, [f"duplicate_version:v{ver}"])
            if by_ver and type(next(iter(by_ver.values()))) is not type(rec):
                raise LedgerTamperedError(stream_clean, ["mixed_worm_record_formats"])
            by_ver[ver] = rec
        return [by_ver[v] for v in sorted(by_ver)]

    async def load_stream(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Sequence[int] = (),
    ) -> LoadedWormStream:
        halt = await self.get_halt(app_id, ledger_id, stream_key)
        records = await self.load_stream_records(app_id, ledger_id, stream_key)
        return LoadedWormStream(
            records=records,
            cursor=None,
            halt=halt,
            missing_versions=_missing_gap_starts(records),
        )

    @staticmethod
    def _as_checkpoint(
        rec: CheckpointRecord | LedgerEntryAppendedEvent,
    ) -> CheckpointRecord:
        return (
            direct_event_to_checkpoint(rec, start_version=1, prev_checkpoint_hash=None)
            if isinstance(rec, LedgerEntryAppendedEvent)
            else rec
        )

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        rec = await self.get_record(app_id, ledger_id, stream_key, version)
        return self._as_checkpoint(rec) if rec is not None else None

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        records = await self.load_stream_records(app_id, ledger_id, stream_key)
        return self._as_checkpoint(records[-1]) if records else None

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
        try:
            inc = SecurityIncident.model_validate_json(raw)
        except (ValidationError, ValueError) as exc:
            raise LedgerTamperedError(stream_clean, [f"corrupted_halt_blob:{name}"]) from exc
        if halt_stream_id(inc) != (app_clean, ledger_clean, stream_clean):
            raise LedgerTamperedError(stream_clean, [f"invalid_halt_blob:{name}"])
        return inc

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        tip = await self.get_latest_checkpoint(app_id, ledger_id, stream_key)
        halt = await self.get_halt(app_id, ledger_id, stream_key)
        return (
            synthesize_cursor(
                app_id=app_id, ledger_id=ledger_id, stream_key=stream_key, tip=tip, halt=halt
            ),
            None,
        )

    async def list_stream_cursors(self, app_id: str, ledger_id: str) -> list[StreamCursor]:
        keys = await self.list_stream_keys(app_id, ledger_id)
        cursors: list[StreamCursor] = []
        for sk in keys:
            cur, _ = await self.get_cursor(app_id, ledger_id, sk)
            if cur is not None:
                cursors.append(cur)
        return cursors

    async def close(self) -> None:
        if self._owns_blobs:
            await self._blobs.close()


class OfflineWormReader(WormReader):
    """Fail-closed WormReader over offline JSONL WORM storage."""

    capabilities: ClassVar[WormReaderCapabilities] = WormReaderCapabilities(
        supports_tail=False, prefers_full_load=True, can_run_gate=True
    )

    def __init__(self, loader: Callable[[str, str], Awaitable[None]]) -> None:
        self._records: dict[
            tuple[str, str, str], dict[int, CheckpointRecord | LedgerEntryAppendedEvent]
        ] = {}
        self._halts: dict[tuple[str, str, str], SecurityIncident] = {}
        self._loader = loader

    @classmethod
    def from_jsonl(
        cls,
        checkpoints_path: Path | str,
        *,
        incidents_path: Path | str | None = None,
    ) -> OfflineWormReader:
        """Create a fail-closed OfflineWormReader from append-only JSONL files."""
        loaded = False

        async def _load(_app_id: str, _ledger_id: str) -> None:
            nonlocal loaded
            if loaded:
                return
            batch = _load_worm_jsonl(
                checkpoints_path, incidents_path=incidents_path, include_halts=True
            )
            reader._records = batch.index_strict()
            reader._halts = dict(batch.halts)
            loaded = True

        reader = cls(_load)
        return reader

    @staticmethod
    def _as_checkpoint(
        rec: CheckpointRecord | LedgerEntryAppendedEvent,
    ) -> CheckpointRecord:
        return (
            direct_event_to_checkpoint(rec, start_version=1, prev_checkpoint_hash=None)
            if isinstance(rec, LedgerEntryAppendedEvent)
            else rec
        )

    def _cursor_for(self, sid: tuple[str, str, str]) -> StreamCursor | None:
        by_ver = self._records.get(sid)
        tip = self._as_checkpoint(by_ver[max(by_ver)]) if by_ver else None
        return synthesize_cursor(
            app_id=sid[0],
            ledger_id=sid[1],
            stream_key=sid[2],
            tip=tip,
            halt=self._halts.get(sid),
        )

    def is_direct_stream(self, app_id: str, ledger_id: str, stream_key: str) -> bool:
        """Return True iff loaded records for this stream are direct LedgerEntryAppendedEvents."""
        by_ver = self._records.get((app_id, ledger_id, stream_key))
        return bool(by_ver) and isinstance(next(iter(by_ver.values())), LedgerEntryAppendedEvent)

    async def get_stream_records(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> list[CheckpointRecord | LedgerEntryAppendedEvent]:
        """Return available raw records (CheckpointRecord or direct event) for one stream."""
        await self._loader(app_id, ledger_id)
        return list(self._records.get((app_id, ledger_id, stream_key), {}).values())

    async def load_stream(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Sequence[int] = (),
    ) -> LoadedWormStream:
        sid = (app_id, ledger_id, stream_key)
        cursor, _ = await self.get_cursor(*sid)
        halt = await self.get_halt(*sid)
        records = await self.get_stream_records(*sid)
        return LoadedWormStream(
            records=records,
            cursor=cursor,
            halt=halt,
            missing_versions=_missing_gap_starts(records),
        )

    async def get_stream_checkpoints(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> list[CheckpointRecord]:
        """Return the available records without walking the claimed version interval."""
        return [
            self._as_checkpoint(r)
            for r in await self.get_stream_records(app_id, ledger_id, stream_key)
        ]

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        await self._loader(app_id, ledger_id)
        rec = self._records.get((app_id, ledger_id, stream_key), {}).get(version)
        return self._as_checkpoint(rec) if rec is not None else None

    async def get_latest_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> CheckpointRecord | None:
        await self._loader(app_id, ledger_id)
        by_ver = self._records.get((app_id, ledger_id, stream_key))
        return self._as_checkpoint(by_ver[max(by_ver)]) if by_ver else None

    async def get_halt(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> SecurityIncident | None:
        await self._loader(app_id, ledger_id)
        return self._halts.get((app_id, ledger_id, stream_key))

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        await self._loader(app_id, ledger_id)
        return self._cursor_for((app_id, ledger_id, stream_key)), None

    async def list_stream_cursors(self, app_id: str, ledger_id: str) -> list[StreamCursor]:
        app_clean = validate_identifier(app_id, field_name="app_id")
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        await self._loader(app_clean, ledger_clean)
        keys = {
            sid
            for sid in (*self._records.keys(), *self._halts.keys())
            if sid[0] == app_clean and sid[1] == ledger_clean
        }
        return [cur for sid in sorted(keys) if (cur := self._cursor_for(sid)) is not None]
