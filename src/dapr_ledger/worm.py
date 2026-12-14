from __future__ import annotations

import asyncio
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, ValidationError

from dapr_ledger.checkpoint import (
    AllowlistPolicy,
    _compute_checkpoint_hash,
    _normalized_entry_dict,
)
from dapr_ledger.jcs import canonicalize
from dapr_ledger.models import CheckpointRecord, validate_identifier
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import _encode_seg, checkpoint_blob_name
from dapr_ledger.verification import normalize_timestamp, verify_entry

_DOWNLOAD_CONCURRENCY = 16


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


def _records_equivalent(a: CheckpointRecord, b: CheckpointRecord) -> bool:
    return (
        a.entry_hash == b.entry_hash
        and a.key_id == b.key_id
        and a.algorithm == b.algorithm
        and canonicalize(_normalized_entry_dict(a.entry))
        == canonicalize(_normalized_entry_dict(b.entry))
    )


async def _verify_single_stream(
    stream_id: tuple[str, str, str],
    items: list[tuple[int, str, CheckpointRecord]],
    *,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy | None,
    expected_app_id: str | None,
    expected_ledger_id: str | None,
    expected_stream_key: str | None,
    allowed_set: frozenset[str] | None,
) -> WormStreamReport:
    app_id, ledger_id, stream_key = stream_id
    items_sorted = sorted(items, key=lambda triple: (triple[2].entry.version, triple[0]))
    issues: list[WormRecordIssue] = []

    seen_by_version: dict[int, CheckpointRecord] = {}
    unique_items: list[tuple[str, CheckpointRecord]] = []
    for _, src, rec in items_sorted:
        ver = rec.entry.version
        existing = seen_by_version.get(ver)
        if existing is not None:
            reason = (
                f"duplicate_version:v{ver}"
                if _records_equivalent(existing, rec)
                else f"fork_detected:v{ver}"
            )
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

    expected_context = (
        ("app_id", app_id, expected_app_id),
        ("ledger_id", ledger_id, expected_ledger_id),
        ("stream_key", stream_key, expected_stream_key),
    )

    stream_start_version: int | None = None
    prev_version: int | None = None
    prev_entry_hash: str | None = None
    prev_checkpoint_hash: str | None = None
    last_record: CheckpointRecord | None = None

    for idx, (src, rec) in enumerate(unique_items):
        entry = rec.entry
        ver = entry.version
        reasons: list[str] = [
            f"context_mismatch:{field}"
            for field, actual, expected in expected_context
            if expected is not None and actual != expected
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
            elif ver > 1 and not entry.prev_hash:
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
            if entry.prev_hash != prev_entry_hash:
                reasons.append("prev_hash_mismatch")
            if rec.prev_checkpoint_hash != prev_checkpoint_hash:
                reasons.append("prev_checkpoint_hash_mismatch")

        expected_cp_hash = _compute_checkpoint_hash(
            entry_hash=rec.entry_hash,
            prev_checkpoint_hash=rec.prev_checkpoint_hash,
            start_version=rec.start_version,
            key_id=rec.key_id,
            algorithm=rec.algorithm,
            signature=rec.signature,
        )
        if rec.checkpoint_hash != expected_cp_hash:
            reasons.append("checkpoint_hash_mismatch")

        if not entry.actor.strip():
            reasons.append("actor_missing_or_invalid")
        if not entry.notes.strip():
            reasons.append("notes_missing_or_invalid")
        try:
            normalize_timestamp(entry.timestamp)
        except (TypeError, ValueError):
            reasons.append("timestamp_missing_or_invalid")
        try:
            normalize_timestamp(rec.accepted_at)
        except (TypeError, ValueError):
            reasons.append("accepted_at_missing_or_invalid")

        if policy is not None:
            authorized, auth_reason = policy.is_authorized(app_id, ledger_id, rec.key_id)
            if not authorized:
                reasons.append(auth_reason or "unauthorized_producer")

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

    return WormStreamReport(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        valid=not issues,
        record_count=len(items),
        start_version=stream_start_version,
        last_version=last_record.entry.version if last_record is not None else None,
        last_entry_hash=last_record.entry_hash if last_record is not None else None,
        last_checkpoint_hash=last_record.checkpoint_hash if last_record is not None else None,
        issues=issues,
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
) -> WormVerificationReport:
    """Verify stored WORM checkpoints offline without trusting receiver state or cursors."""
    if sources is not None and len(sources) != len(records):
        raise ValueError("sources length must match records length")

    allowed_set = frozenset(allowed_key_ids) if allowed_key_ids is not None else None
    grouped: dict[tuple[str, str, str], list[tuple[int, str, CheckpointRecord]]] = {}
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
        grouped.setdefault(key, []).append((idx, src, rec))

    streams: list[WormStreamReport] = []
    for stream_id in sorted(grouped):
        report = await _verify_single_stream(
            stream_id,
            grouped[stream_id],
            key_resolver=key_resolver,
            policy=policy,
            expected_app_id=expected_app_id,
            expected_ledger_id=expected_ledger_id,
            expected_stream_key=expected_stream_key,
            allowed_set=allowed_set,
        )
        streams.append(report)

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
) -> WormVerificationReport:
    """Verify an Azure Blob WORM `checkpoints` container offline using only public keys."""
    owns_service = blob_service_client is None
    credential: Any = None
    if blob_service_client is not None:
        service = blob_service_client
    else:
        try:
            from azure.storage.blob.aio import BlobServiceClient
        except ImportError as exc:
            raise ImportError(
                'verify_worm_azure_blob requires the "azure" extra: '
                'pip install "dapr-ledger[azure]"'
            ) from exc
        if connection_string:
            service = BlobServiceClient.from_connection_string(connection_string)
        elif account_url:
            from azure.identity.aio import DefaultAzureCredential

            credential = DefaultAzureCredential()
            service = BlobServiceClient(account_url=account_url, credential=credential)
        else:
            raise ValueError(
                "Either connection_string, account_url, or blob_service_client is required"
            )

    try:
        prefix = _blob_prefix(app_id, ledger_id, stream_key)
        container = service.get_container_client(checkpoints_container)
        blob_names: list[str] = []
        async for props in container.list_blobs(name_starts_with=prefix):
            blob_names.append(props.name)
        blob_names.sort()

        sem = asyncio.Semaphore(_DOWNLOAD_CONCURRENCY)

        async def _download(name: str) -> tuple[str, bytes]:
            blob = service.get_blob_client(checkpoints_container, name)
            async with sem:
                stream = await blob.download_blob()
                return name, await stream.readall()

        downloaded = await asyncio.gather(*(_download(n) for n in blob_names))

        records: list[CheckpointRecord] = []
        sources: list[str] = []
        parse_issues: list[WormRecordIssue] = []
        misplaced_issues: list[WormRecordIssue] = []
        path_mismatches: dict[tuple[str, str, str], list[WormRecordIssue]] = {}

        for name, raw in downloaded:
            try:
                rec = CheckpointRecord.model_validate_json(raw)
            except (ValidationError, ValueError):
                parse_issues.append(
                    WormRecordIssue(source=name, reasons=["corrupted_checkpoint_blob"])
                )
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
    finally:
        if owns_service:
            await service.close()
        if credential is not None:
            await credential.close()
