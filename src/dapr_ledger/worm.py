from __future__ import annotations

from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx2
from pydantic import BaseModel, Field, ValidationError

from dapr_ledger._internal import close_resource, normalize_timestamp
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.azure import download_blobs_with_prefix
from dapr_ledger.dapr_http import ENV_API_TOKEN, ApiTokenArg, DaprHttpClient
from dapr_ledger.errors import LedgerTamperedError
from dapr_ledger.models import (
    CheckpointRecord,
    LedgerEntryAppendedEvent,
    SecurityIncident,
    StreamCursor,
    validate_identifier,
)
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import (
    checkpoint_blob_name,
    halt_blob_name,
    halt_stream_id,
    stream_blob_prefix,
)
from dapr_ledger.verification import (
    checkpoint_records_equivalent,
    safe_compute_checkpoint_hash,
    verify_entry,
)
from dapr_ledger.worm_publisher import (
    DEFAULT_WORM_KEY_PREFIX,
    DaprStateWormReader,
    direct_event_to_checkpoint,
    parse_worm_record,
)
from dapr_ledger.worm_state import synthesize_cursor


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


class OfflineWormReader:
    """Fail-closed WormLedgerReader over offline JSONL or Azure Blob WORM storage."""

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

    @classmethod
    def from_azure_blob(
        cls,
        *,
        connection_string: str | None = None,
        account_url: str | None = None,
        checkpoints_container: str = "checkpoints",
        incidents_container: str = "incidents",
        blob_service_client: Any = None,
    ) -> OfflineWormReader:
        """Create a fail-closed OfflineWormReader scanning Azure Blob WORM containers."""
        loaded_ledgers: set[tuple[str, str]] = set()

        async def _load(app_id: str, ledger_id: str) -> None:
            pair = (app_id, ledger_id)
            if pair in loaded_ledgers:
                return
            batch = await _load_worm_azure_blob(
                connection_string=connection_string,
                account_url=account_url,
                checkpoints_container=checkpoints_container,
                incidents_container=incidents_container,
                blob_service_client=blob_service_client,
                app_id=app_id,
                ledger_id=ledger_id,
                include_halts=True,
                caller_name="OfflineWormReader",
            )
            indexed = batch.index_strict()
            for sid, by_ver in indexed.items():
                reader._records.setdefault(sid, {}).update(by_ver)
            for sid, inc in batch.halts.items():
                reader._halts.setdefault(sid, inc)
            loaded_ledgers.add(pair)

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

    async def close(self) -> None:
        return None

    async def __aenter__(self) -> OfflineWormReader:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()
