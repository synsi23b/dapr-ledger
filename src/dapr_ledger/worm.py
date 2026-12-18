from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, ValidationError

from dapr_ledger._internal import normalize_timestamp
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.azure import download_blobs_with_prefix
from dapr_ledger.models import CheckpointRecord, validate_identifier
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import _encode_seg, checkpoint_blob_name
from dapr_ledger.verification import (
    checkpoint_records_equivalent,
    safe_compute_checkpoint_hash,
    verify_entry,
)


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


async def verify_stream_checkpoints(
    records: Sequence[CheckpointRecord],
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
    allow_chain_reset: bool = False,
) -> StreamVerificationResult:
    """Verify all WORM checkpoints for a single stream and return indexed records and issues."""
    if sources is not None and len(sources) != len(records):
        raise ValueError("sources length must match records length")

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
    unique_items: list[tuple[str, CheckpointRecord]] = []
    for _, src, rec in items_sorted:
        ver = rec.entry.version
        existing = seen_by_version.get(ver)
        if existing is not None:
            reason = (
                f"duplicate_version:v{ver}"
                if checkpoint_records_equivalent(existing, rec)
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
        seen_by_version[ver] = rec
        unique_items.append((src, rec))

    eff_app = expected_app_id if expected_app_id is not None else app_id
    eff_ledger = expected_ledger_id if expected_ledger_id is not None else ledger_id
    eff_stream = expected_stream_key if expected_stream_key is not None else stream_key

    stream_start_version: int | None = None
    prev_version: int | None = None
    prev_entry_hash: str | None = None
    prev_checkpoint_hash: str | None = None
    last_record: CheckpointRecord | None = None

    for idx, (src, rec) in enumerate(unique_items):
        entry = rec.entry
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

        if rec.format_version != 1:
            reasons.append(f"unsupported_format_version:{rec.format_version}")

        if idx == 0:
            stream_start_version = rec.start_version
            if ver != rec.start_version:
                reasons.append(f"start_version_mismatch:expected_{rec.start_version}_got_{ver}")
            if rec.prev_checkpoint_hash is not None:
                reasons.append("invalid_genesis_prev_checkpoint_hash")
            if ver == 1 and entry.prev_hash is not None:
                reasons.append("invalid_genesis_prev_hash")
            elif ver > 1 and not entry.prev_hash and not allow_chain_reset:
                reasons.append("invalid_non_genesis_prev_hash")
            if policy is not None:
                pinned = policy.expected_start_version(app_id, ledger_id, stream_key)
                if pinned is not None and rec.start_version != pinned:
                    reasons.append(
                        f"start_version_below_pin:expected_{pinned}_got_{rec.start_version}"
                    )
        else:
            if rec.start_version != stream_start_version:
                reasons.append(
                    f"start_version_changed:expected_{stream_start_version}_got_{rec.start_version}"
                )
            expected_ver = (prev_version + 1) if prev_version is not None else ver
            if ver != expected_ver:
                reasons.append(f"version_gap:expected_{expected_ver}_got_{ver}")
            if entry.prev_hash != prev_entry_hash and not (
                allow_chain_reset and entry.prev_hash is None
            ):
                reasons.append("prev_hash_mismatch")
            if rec.prev_checkpoint_hash != prev_checkpoint_hash:
                reasons.append("prev_checkpoint_hash_mismatch")

        expected_cp_hash = safe_compute_checkpoint_hash(
            entry_hash=rec.entry_hash,
            prev_checkpoint_hash=rec.prev_checkpoint_hash,
            start_version=rec.start_version,
            key_id=rec.key_id,
            algorithm=rec.algorithm,
            signature=rec.signature,
        )
        if expected_cp_hash is None or rec.checkpoint_hash != expected_cp_hash:
            reasons.append("checkpoint_hash_mismatch")

        if not entry.actor.strip():
            reasons.append("actor_missing_or_invalid")
        if not entry.notes.strip():
            reasons.append("notes_missing_or_invalid")
        for ts_val, label in ((entry.timestamp, "timestamp"), (rec.accepted_at, "accepted_at")):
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
        last_checkpoint_hash=last_record.checkpoint_hash if last_record is not None else None,
        issues=issues,
    )
    return StreamVerificationResult(
        report=report,
        records_by_version=seen_by_version,
        reasons_by_version=reasons_by_version,
        all_reasons=all_reasons,
    )


async def verify_checkpoint_chain(
    records: Sequence[CheckpointRecord | Mapping[str, Any]],
    *,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy | None = None,
    expected_app_id: str | None = None,
    expected_ledger_id: str | None = None,
    expected_stream_key: str | None = None,
    allowed_key_ids: Collection[str] | None = None,
    sources: Sequence[str] | None = None,
    allow_chain_reset: bool = False,
) -> WormVerificationReport:
    """Verify stored WORM checkpoints offline without trusting receiver state or cursors."""
    if sources is not None and len(sources) != len(records):
        raise ValueError("sources length must match records length")

    grouped: dict[tuple[str, str, str], tuple[list[CheckpointRecord], list[str]]] = {}
    global_issues: list[WormRecordIssue] = []
    corrupted = 0

    for idx, raw in enumerate(records):
        src = sources[idx] if sources is not None else f"record:{idx}"
        try:
            rec = raw if isinstance(raw, CheckpointRecord) else CheckpointRecord.model_validate(raw)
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
            allow_chain_reset=allow_chain_reset,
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
    rec: CheckpointRecord,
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


async def verify_worm_jsonl(
    path: Path | str,
    *,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy | None = None,
    app_id: str | None = None,
    ledger_id: str | None = None,
    stream_key: str | None = None,
    allowed_key_ids: Collection[str] | None = None,
    allow_chain_reset: bool = False,
) -> WormVerificationReport:
    """Verify a FileCheckpointStorage `checkpoints.jsonl` WORM log offline."""
    log_path = Path(path)
    raw_lines = log_path.read_bytes().splitlines()

    records: list[CheckpointRecord] = []
    sources: list[str] = []
    parse_issues: list[WormRecordIssue] = []

    for lineno, line in enumerate(raw_lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        src = f"{log_path}:line:{lineno}"
        try:
            rec = CheckpointRecord.model_validate_json(stripped)
        except (ValidationError, ValueError):
            parse_issues.append(WormRecordIssue(source=src, reasons=["corrupted_jsonl_line"]))
            continue
        if _matches_filter(rec, app_id, ledger_id, stream_key):
            records.append(rec)
            sources.append(src)

    report = await verify_checkpoint_chain(
        records,
        key_resolver=key_resolver,
        policy=policy,
        expected_app_id=app_id,
        expected_ledger_id=ledger_id,
        expected_stream_key=stream_key,
        allowed_key_ids=allowed_key_ids,
        sources=sources,
        allow_chain_reset=allow_chain_reset,
    )
    if not parse_issues:
        return report
    return report.model_copy(
        update={
            "valid": False,
            "total_records": report.total_records + len(parse_issues),
            "corrupted_records": report.corrupted_records + len(parse_issues),
            "global_issues": [*parse_issues, *report.global_issues],
        }
    )


def _blob_prefix(app_id: str | None, ledger_id: str | None, stream_key: str | None) -> str:
    if app_id is None:
        return ""
    parts = [_encode_seg(validate_identifier(app_id, field_name="app_id"))]
    if ledger_id is not None:
        parts.append(
            _encode_seg(validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True))
        )
        if stream_key is not None:
            parts.append(_encode_seg(validate_identifier(stream_key, field_name="stream_key")))
    return "/".join(parts) + "/"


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
    allow_chain_reset: bool = False,
) -> WormVerificationReport:
    """Verify an Azure Blob WORM `checkpoints` container offline using only public keys."""
    prefix = _blob_prefix(app_id, ledger_id, stream_key)
    downloaded = await download_blobs_with_prefix(
        container_name=checkpoints_container,
        prefix=prefix,
        connection_string=connection_string,
        account_url=account_url,
        blob_service_client=blob_service_client,
        caller_name="verify_worm_azure_blob",
    )

    records: list[CheckpointRecord] = []
    sources: list[str] = []
    parse_issues: list[WormRecordIssue] = []
    misplaced_issues: list[WormRecordIssue] = []
    path_mismatches: dict[tuple[str, str, str], list[WormRecordIssue]] = {}

    for name, raw in downloaded:
        try:
            rec = CheckpointRecord.model_validate_json(raw)
        except (ValidationError, ValueError):
            parse_issues.append(WormRecordIssue(source=name, reasons=["corrupted_checkpoint_blob"]))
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
            path_mismatches.setdefault(sid, []).append(mismatch_issue)
        records.append(rec)
        sources.append(name)

    report = await verify_checkpoint_chain(
        records,
        key_resolver=key_resolver,
        policy=policy,
        expected_app_id=app_id,
        expected_ledger_id=ledger_id,
        expected_stream_key=stream_key,
        allowed_key_ids=allowed_key_ids,
        sources=sources,
        allow_chain_reset=allow_chain_reset,
    )

    updated_streams: list[WormStreamReport] = []
    for s in report.streams:
        extra = path_mismatches.get((s.app_id, s.ledger_id, s.stream_key), [])
        if extra:
            updated_streams.append(
                s.model_copy(update={"valid": False, "issues": [*s.issues, *extra]})
            )
        else:
            updated_streams.append(s)

    extra_global = [*parse_issues, *misplaced_issues]
    all_valid = (
        not extra_global and not report.global_issues and all(s.valid for s in updated_streams)
    )
    return report.model_copy(
        update={
            "valid": all_valid,
            "total_records": report.total_records + len(extra_global),
            "corrupted_records": report.corrupted_records + len(parse_issues),
            "streams": updated_streams,
            "global_issues": [*extra_global, *report.global_issues],
        }
    )
