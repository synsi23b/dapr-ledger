from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import Collection, Mapping, Sequence
from typing import Any, Literal

from pydantic import BaseModel, Field

from dapr_ledger._internal import normalize_timestamp
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.errors import ConcurrentWriteError, LedgerTamperedError, StorageUnavailableError
from dapr_ledger.ledger import Ledger
from dapr_ledger.models import (
    CheckpointRecord,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    SecurityIncident,
    StoredLedgerEntry,
    StreamCursor,
    validate_identifier,
)
from dapr_ledger.publisher import EventPublisher
from dapr_ledger.reconcile_io import LoadedWormStream as LoadedWormStream
from dapr_ledger.reconcile_io import ReconcileGateConfig, WormLedgerReader, open_gate_resources
from dapr_ledger.reconcile_io import WormStreamReader as WormStreamReader
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import LedgerStorage, StoredEntry
from dapr_ledger.verification import verify_chain, verify_producer_policy_snapshot
from dapr_ledger.worm import verify_stream_checkpoints


class VersionDiff(BaseModel):
    """Version-level comparison between producer storage and WORM checkpoints."""

    version: int
    status: Literal[
        "match",
        "missing_in_producer",
        "missing_in_worm",
        "hash_mismatch",
        "producer_corrupted",
        "worm_corrupted",
    ]
    producer_entry_hash: str | None = None
    worm_entry_hash: str | None = None
    detail: str | None = None


class ReconcileReport(BaseModel):
    """Forensic diff report comparing producer ledger state against WORM checkpoints."""

    app_id: str
    ledger_id: str
    stream_key: str
    classification: Literal[
        "in_sync",
        "producer_ahead",
        "rollback_detected",
        "fork_detected",
        "tampered",
        "empty",
    ]
    cursor_status: str | None = None
    halted_reason: str | None = None
    halt_incident_id: str | None = None
    producer_head_version: int | None = None
    worm_head_version: int | None = None
    common_prefix_version: int = 0
    first_divergence_version: int | None = None
    missing_in_producer_versions: list[int] = Field(default_factory=list)
    missing_in_worm_versions: list[int] = Field(default_factory=list)
    forked_versions: list[int] = Field(default_factory=list)
    producer_tamper_reasons: list[str] = Field(default_factory=list)
    worm_tamper_reasons: list[str] = Field(default_factory=list)
    diffs: list[VersionDiff] = Field(default_factory=list)
    recommended_action: Literal[
        "none",
        "retry_unpublished",
        "restore_from_worm",
        "cutover_new_epoch",
        "manual_investigation",
    ] = "none"


class RestoreResult(BaseModel):
    """Outcome of restoring rolled-back producer entries from verified WORM checkpoints."""

    stream_key: str
    restored_versions: list[int]
    already_present_versions: list[int]
    new_head_version: int | None
    dry_run: bool = False


class EpochCutoverResult(BaseModel):
    """Outcome of cutting over a halted stream to a fresh epoch stream."""

    old_stream_key: str
    new_stream_key: str
    anchored_from_version: int | None
    anchored_from_entry_hash: str | None
    anchored_from_checkpoint_hash: str | None
    genesis_version: int
    genesis_entry_hash: str


class StreamGateOutcome(BaseModel):
    """Pre-start gate outcome for a single Ledger Stream."""

    stream_key: str
    status: Literal[
        "in_sync",
        "producer_ahead",
        "rollback_detected",
        "fork_detected",
        "tampered",
        "halted",
        "restored",
        "empty",
    ]
    ok: bool
    producer_head_version: int | None = None
    worm_head_version: int | None = None
    replayed_versions: list[int] = Field(default_factory=list)
    restored_versions: list[int] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)


class LedgerGateReport(BaseModel):
    """Pre-start gate outcome for one Ledger."""

    app_id: str
    ledger_id: str
    ok: bool
    streams: list[StreamGateOutcome] = Field(default_factory=list)


class GateRunReport(BaseModel):
    """Aggregate pre-start gate outcome across all configured Ledgers."""

    app_id: str
    mode: Literal["verify", "restore"]
    dry_run: bool = False
    ok: bool
    ledgers: list[LedgerGateReport] = Field(default_factory=list)


async def load_worm_checkpoints_for_stream(
    *,
    reader: WormStreamReader,
    app_id: str,
    ledger_id: str,
    stream_key: str,
) -> LoadedWormStream:
    """Load all WORM checkpoints, mutable cursor, and halt marker for one stream."""
    app_clean = validate_identifier(app_id, field_name="app_id")
    ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    stream_clean = validate_identifier(stream_key, field_name="stream_key")

    cursor, _ = await reader.get_cursor(app_clean, ledger_clean, stream_clean)
    halt_incident = await reader.get_halt(app_clean, ledger_clean, stream_clean)

    fetched: dict[int, CheckpointRecord] = {}
    missing: set[int] = set()
    start_ver: int | None = None
    end_ver = 0

    async def _probe(ver: int) -> CheckpointRecord | None:
        if ver in fetched:
            return fetched[ver]
        rec = await reader.get_checkpoint(app_clean, ledger_clean, stream_clean, ver)
        if rec is not None:
            fetched[ver] = rec
        return rec

    def _adopt_bounds(rec: CheckpointRecord, ver_hint: int = 0) -> None:
        nonlocal start_ver, end_ver
        rec_start = max(1, rec.start_version)
        start_ver = rec_start if start_ver is None else min(start_ver, rec_start)
        end_ver = max(end_ver, rec.entry.version, ver_hint)

    latest = await reader.get_latest_checkpoint(app_clean, ledger_clean, stream_clean)
    if latest is not None:
        fetched[latest.entry.version] = latest
        _adopt_bounds(latest)

    if cursor is not None and cursor.last_version >= 1:
        if not (start_ver is not None and start_ver <= cursor.last_version <= end_ver):
            last_rec = await _probe(cursor.last_version)
            if last_rec is not None:
                _adopt_bounds(last_rec, cursor.last_version)
            else:
                missing.add(cursor.last_version)

    candidates = [1]
    if cursor is not None:
        candidates.append(cursor.start_version)
    if halt_incident is not None and halt_incident.version is not None:
        candidates.append(halt_incident.version)

    for cand in candidates:
        if cand < 1:
            continue
        if start_ver is not None and start_ver <= cand <= end_ver:
            continue
        rec = await _probe(cand)
        if rec is not None:
            _adopt_bounds(rec, cand)

    if start_ver is not None:
        while await _probe(end_ver + 1) is not None:
            end_ver += 1

        for ver in range(start_ver, end_ver + 1):
            if await _probe(ver) is None:
                missing.add(ver)

        min_rec_start = min(max(1, r.start_version) for r in fetched.values())
        if min_rec_start < start_ver:
            if await _probe(min_rec_start) is not None:
                for ver in range(min_rec_start, start_ver):
                    if await _probe(ver) is None:
                        missing.add(ver)
            else:
                missing.add(min_rec_start)

    records = sorted(fetched.values(), key=lambda r: r.entry.version)
    return LoadedWormStream(
        records=records,
        cursor=cursor,
        halt_incident=halt_incident,
        missing_versions=sorted(missing),
    )


def _index_producer_docs(
    docs: Sequence[StoredEntry],
    chain_results: Sequence[Any],
) -> tuple[dict[int, dict[str, Any]], dict[int, list[str]], list[str]]:
    by_ver: dict[int, dict[str, Any]] = {}
    reasons_by_ver: dict[int, list[str]] = {}
    all_reasons: list[str] = []

    for raw, res in zip(docs, chain_results, strict=True):
        doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else dict(raw)
        ver = doc.get("version")
        item_reasons = list(res.tamper_reasons)
        if not isinstance(ver, int) or isinstance(ver, bool) or ver < 1:
            all_reasons.append(f"v{ver}:invalid_version")
            continue
        if ver in by_ver:
            item_reasons.append(f"duplicate_version:v{ver}")
        else:
            by_ver[ver] = doc
        if item_reasons:
            reasons_by_ver.setdefault(ver, []).extend(item_reasons)
            all_reasons.extend(f"v{ver}:{r}" for r in item_reasons)

    return by_ver, reasons_by_ver, all_reasons


def _apply_producer_policy(
    policy: AllowlistPolicy | None,
    *,
    app_id: str,
    ledger_id: str,
    prod_by_ver: dict[int, dict[str, Any]],
    prod_reasons_by_ver: dict[int, list[str]],
    prod_all_reasons: list[str],
) -> None:
    if policy is None:
        return
    for ver, p_doc in sorted(prod_by_ver.items()):
        decision = policy.is_authorized(app_id, ledger_id, str(p_doc.get("key_id", "")))
        if not decision:
            reason = decision.detail or "unauthorized_producer"
            prod_reasons_by_ver.setdefault(ver, []).append(reason)
            prod_all_reasons.append(f"v{ver}:{reason}")


async def _producer_reset_policy(
    producer_storage: LedgerStorage,
    *,
    app_id: str,
    ledger_id: str,
    key_resolver: KeyResolver,
    allowed_key_ids: Collection[str] | None,
    policy: AllowlistPolicy | None,
) -> bool:
    """Return whether producer policy snapshot and allowlist permit ahead resets."""
    state = await verify_producer_policy_snapshot(
        producer_storage,
        app_id=app_id,
        ledger_id=ledger_id,
        key_resolver=key_resolver,
        allowed_key_ids=allowed_key_ids,
        policy=policy,
    )
    policy_allows = True if policy is None else policy.allows_chain_reset(app_id, ledger_id)
    return state == "opt_in" and policy_allows


async def reconcile_stream(
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    producer_storage: LedgerStorage,
    worm_checkpoints: Sequence[CheckpointRecord],
    key_resolver: KeyResolver,
    cursor: StreamCursor | None = None,
    halt_incident: SecurityIncident | None = None,
    allowed_key_ids: Collection[str] | None = None,
    policy: AllowlistPolicy | None = None,
) -> ReconcileReport:
    """Diff producer storage against WORM checkpoints and emit a forensic report."""
    app_clean = validate_identifier(app_id, field_name="app_id")
    ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    stream_clean = validate_identifier(stream_key, field_name="stream_key")

    worm_check = await verify_stream_checkpoints(
        worm_checkpoints,
        app_id=app_clean,
        ledger_id=ledger_clean,
        stream_key=stream_clean,
        key_resolver=key_resolver,
        allowed_key_ids=allowed_key_ids,
        policy=policy,
    )
    worm_by_ver = worm_check.records_by_version
    worm_all_reasons = worm_check.all_reasons
    worm_reasons_by_ver = worm_check.reasons_by_version

    policy_reasons: list[str] = []
    try:
        can_reset_ahead = await _producer_reset_policy(
            producer_storage,
            app_id=app_clean,
            ledger_id=ledger_clean,
            key_resolver=key_resolver,
            allowed_key_ids=allowed_key_ids,
            policy=policy,
        )
    except LedgerTamperedError as exc:
        can_reset_ahead = False
        policy_reasons = list(exc.reasons)

    producer_docs = await producer_storage.get_history(ledger_clean, stream_clean)
    max_worm_ver = max(worm_by_ver, default=1)
    prod_reset_versions = {ver for ver, rec in worm_by_ver.items() if rec.chain_reset}
    if can_reset_ahead:
        for raw_doc in producer_docs:
            dv = (
                raw_doc.version
                if isinstance(raw_doc, StoredLedgerEntry)
                else raw_doc.get("version")
            )
            if isinstance(dv, int) and not isinstance(dv, bool) and dv > max_worm_ver:
                prod_reset_versions.add(dv)

    chain_results = await verify_chain(
        producer_docs,
        key_resolver=key_resolver,
        expected_app_id=app_clean,
        expected_ledger_id=ledger_clean,
        expected_stream_key=stream_clean,
        allowed_key_ids=allowed_key_ids,
        allow_chain_reset=prod_reset_versions,
    )
    prod_by_ver, prod_reasons_by_ver, prod_all_reasons = _index_producer_docs(
        producer_docs, chain_results
    )
    if policy_reasons:
        prod_all_reasons = [*policy_reasons, *prod_all_reasons]
    _apply_producer_policy(
        policy,
        app_id=app_clean,
        ledger_id=ledger_clean,
        prod_by_ver=prod_by_ver,
        prod_reasons_by_ver=prod_reasons_by_ver,
        prod_all_reasons=prod_all_reasons,
    )

    worm_start_ver = min(worm_by_ver) if worm_by_ver else None
    expected_prefix_hash = (
        worm_by_ver[worm_start_ver].entry.prev_hash
        if worm_start_ver is not None
        and worm_start_ver > 1
        and not worm_reasons_by_ver.get(worm_start_ver)
        else None
    )

    all_versions = sorted(set(prod_by_ver) | set(worm_by_ver))
    diffs: list[VersionDiff] = []
    missing_in_prod: list[int] = []
    missing_in_worm: list[int] = []
    forked: list[int] = []

    for ver in all_versions:
        p_doc = prod_by_ver.get(ver)
        w_rec = worm_by_ver.get(ver)
        p_hash = str(p_doc.get("entry_hash")) if p_doc is not None else None
        w_hash = w_rec.entry_hash if w_rec is not None else None
        p_bad = prod_reasons_by_ver.get(ver, [])
        w_bad = worm_reasons_by_ver.get(ver, [])

        if w_bad:
            diffs.append(
                VersionDiff(
                    version=ver,
                    status="worm_corrupted",
                    producer_entry_hash=p_hash,
                    worm_entry_hash=w_hash,
                    detail=",".join(w_bad),
                )
            )
        elif p_bad:
            diffs.append(
                VersionDiff(
                    version=ver,
                    status="producer_corrupted",
                    producer_entry_hash=p_hash,
                    worm_entry_hash=w_hash,
                    detail=",".join(p_bad),
                )
            )
        elif p_doc is not None and w_rec is not None:
            if p_hash == w_hash:
                diffs.append(
                    VersionDiff(
                        version=ver,
                        status="match",
                        producer_entry_hash=p_hash,
                        worm_entry_hash=w_hash,
                    )
                )
            else:
                forked.append(ver)
                diffs.append(
                    VersionDiff(
                        version=ver,
                        status="hash_mismatch",
                        producer_entry_hash=p_hash,
                        worm_entry_hash=w_hash,
                        detail="entry_hash differs between producer and WORM",
                    )
                )
        elif w_rec is not None:
            missing_in_prod.append(ver)
            diffs.append(
                VersionDiff(
                    version=ver,
                    status="missing_in_producer",
                    worm_entry_hash=w_hash,
                    detail="present in WORM, missing in producer storage",
                )
            )
        elif worm_start_ver is not None and ver < worm_start_ver:
            if (
                ver == worm_start_ver - 1
                and expected_prefix_hash is not None
                and p_hash != expected_prefix_hash
            ):
                forked.append(ver)
                diffs.append(
                    VersionDiff(
                        version=ver,
                        status="hash_mismatch",
                        producer_entry_hash=p_hash,
                        worm_entry_hash=expected_prefix_hash,
                        detail="producer prefix entry_hash differs from WORM prev_hash",
                    )
                )
            else:
                diffs.append(
                    VersionDiff(
                        version=ver,
                        status="match",
                        producer_entry_hash=p_hash,
                        detail="pre_worm_start_version",
                    )
                )
        else:
            missing_in_worm.append(ver)
            diffs.append(
                VersionDiff(
                    version=ver,
                    status="missing_in_worm",
                    producer_entry_hash=p_hash,
                    detail="present in producer storage, not yet checkpointed in WORM",
                )
            )

    common_prefix = 0
    first_div: int | None = None
    for d in diffs:
        if d.status == "match" and first_div is None:
            common_prefix = d.version
        elif first_div is None:
            first_div = d.version

    classification: Literal[
        "in_sync", "producer_ahead", "rollback_detected", "fork_detected", "tampered", "empty"
    ]
    action: Literal[
        "none",
        "retry_unpublished",
        "restore_from_worm",
        "cutover_new_epoch",
        "manual_investigation",
    ]
    has_missing_prefix = (
        worm_start_ver is not None
        and worm_start_ver > 1
        and (worm_start_ver - 1) not in prod_by_ver
    )
    is_halted = halt_incident is not None or (cursor is not None and cursor.status == "halted")
    cursor_status = (
        "halted" if halt_incident is not None else (cursor.status if cursor is not None else None)
    )
    halted_reason = (
        halt_incident.reason
        if halt_incident is not None
        else (cursor.halted_reason if cursor is not None else None)
    )

    if worm_all_reasons or prod_all_reasons:
        classification = "tampered"
        action = "manual_investigation"
    elif forked:
        classification = "fork_detected"
        action = "cutover_new_epoch"
    elif missing_in_prod:
        classification = "rollback_detected"
        action = (
            "cutover_new_epoch"
            if missing_in_worm or is_halted or has_missing_prefix
            else "restore_from_worm"
        )
    elif missing_in_worm:
        classification = "producer_ahead"
        action = "cutover_new_epoch" if is_halted else "retry_unpublished"
    elif not diffs:
        classification = "empty"
        action = "none"
    else:
        classification = "in_sync"
        action = "cutover_new_epoch" if is_halted else "none"

    return ReconcileReport(
        app_id=app_clean,
        ledger_id=ledger_clean,
        stream_key=stream_clean,
        classification=classification,
        cursor_status=cursor_status,
        halted_reason=halted_reason,
        halt_incident_id=halt_incident.incident_id if halt_incident is not None else None,
        producer_head_version=max(prod_by_ver) if prod_by_ver else None,
        worm_head_version=max(worm_by_ver) if worm_by_ver else None,
        common_prefix_version=common_prefix,
        first_divergence_version=first_div,
        missing_in_producer_versions=missing_in_prod,
        missing_in_worm_versions=missing_in_worm,
        forked_versions=forked,
        producer_tamper_reasons=prod_all_reasons,
        worm_tamper_reasons=worm_all_reasons,
        diffs=diffs,
        recommended_action=action,
    )


async def restore_stream_from_worm(
    *,
    ledger_id: str,
    stream_key: str,
    producer_storage: LedgerStorage,
    worm_checkpoints: Sequence[CheckpointRecord],
    key_resolver: KeyResolver,
    dry_run: bool = False,
    app_id: str | None = None,
    allowed_key_ids: Collection[str] | None = None,
    policy: AllowlistPolicy | None = None,
) -> RestoreResult:
    """Restore missing rolled-back entries into producer storage from verified WORM checkpoints."""
    ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    stream_clean = validate_identifier(stream_key, field_name="stream_key")
    expected_app = validate_identifier(app_id, field_name="app_id") if app_id is not None else None

    if not worm_checkpoints:
        return RestoreResult(
            stream_key=stream_clean,
            restored_versions=[],
            already_present_versions=[],
            new_head_version=None,
            dry_run=dry_run,
        )

    producer_docs = await producer_storage.get_history(ledger_clean, stream_clean)
    if expected_app is None and producer_docs:
        first_raw = producer_docs[0]
        first_doc = (
            first_raw.model_dump(mode="json")
            if isinstance(first_raw, StoredLedgerEntry)
            else first_raw
        )
        raw_app = first_doc.get("app_id")
        if isinstance(raw_app, str):
            expected_app = validate_identifier(raw_app, field_name="app_id")
    if expected_app is None:
        expected_app = validate_identifier(worm_checkpoints[0].entry.app_id, field_name="app_id")

    worm_check = await verify_stream_checkpoints(
        worm_checkpoints,
        app_id=expected_app,
        ledger_id=ledger_clean,
        stream_key=stream_clean,
        key_resolver=key_resolver,
        allowed_key_ids=allowed_key_ids,
        policy=policy,
    )
    if worm_check.all_reasons:
        raise LedgerTamperedError(stream_clean, worm_check.all_reasons)
    worm_by_ver = worm_check.records_by_version

    await verify_producer_policy_snapshot(
        producer_storage,
        app_id=expected_app,
        ledger_id=ledger_clean,
        key_resolver=key_resolver,
        allowed_key_ids=allowed_key_ids,
        policy=policy,
    )
    prod_reset_versions = {ver for ver, rec in worm_by_ver.items() if rec.chain_reset}

    chain_results = await verify_chain(
        producer_docs,
        key_resolver=key_resolver,
        expected_app_id=expected_app,
        expected_ledger_id=ledger_clean,
        expected_stream_key=stream_clean,
        allowed_key_ids=allowed_key_ids,
        allow_chain_reset=prod_reset_versions,
    )
    prod_by_ver, prod_reasons_by_ver, prod_reasons = _index_producer_docs(
        producer_docs, chain_results
    )
    _apply_producer_policy(
        policy,
        app_id=expected_app,
        ledger_id=ledger_clean,
        prod_by_ver=prod_by_ver,
        prod_reasons_by_ver=prod_reasons_by_ver,
        prod_all_reasons=prod_reasons,
    )
    if prod_reasons:
        raise LedgerTamperedError(stream_clean, prod_reasons)

    worm_start_ver = min(worm_by_ver)
    for ver, p_doc in prod_by_ver.items():
        if ver < worm_start_ver:
            continue
        w_rec = worm_by_ver.get(ver)
        if w_rec is None:
            raise LedgerTamperedError(stream_clean, [f"producer_extra_version:v{ver}"])
        if p_doc.get("entry_hash") != w_rec.entry_hash:
            raise LedgerTamperedError(stream_clean, [f"fork_detected:v{ver}"])
    if worm_start_ver > 1:
        anchor_prev = prod_by_ver.get(worm_start_ver - 1)
        if anchor_prev is None:
            raise LedgerTamperedError(
                stream_clean, [f"missing_pre_worm_prefix:expected_v{worm_start_ver - 1}"]
            )
        if anchor_prev.get("entry_hash") != worm_by_ver[worm_start_ver].entry.prev_hash:
            raise LedgerTamperedError(stream_clean, [f"fork_detected:v{worm_start_ver - 1}"])

    already_present = sorted(prod_by_ver)
    to_restore = [ver for ver in sorted(worm_by_ver) if ver not in prod_by_ver]
    if not dry_run:
        unpublished_docs = await producer_storage.list_unpublished(ledger_clean)
        unpublished_vers: set[int] = set()
        for raw in unpublished_docs:
            doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw
            if doc.get("stream_key") == stream_clean:
                raw_ver = doc.get("version")
                if isinstance(raw_ver, int) and not isinstance(raw_ver, bool):
                    unpublished_vers.add(raw_ver)

        for ver in already_present:
            if ver in worm_by_ver and ver in unpublished_vers:
                await producer_storage.mark_published(ledger_clean, stream_clean, ver)

        for ver in to_restore:
            cp = worm_by_ver[ver]
            e = cp.entry
            record = StoredLedgerEntry(
                app_id=e.app_id,
                ledger_id=e.ledger_id,
                ledger_module_version=e.ledger_module_version,
                stream_key=e.stream_key,
                version=e.version,
                schema_version=e.schema_version,
                allow_chain_reset=e.allow_chain_reset,
                actor=e.actor,
                notes=e.notes,
                timestamp=e.timestamp,
                prev_hash=e.prev_hash,
                payload=dict(e.payload),
                entry_hash=cp.entry_hash,
                key_id=cp.key_id,
                algorithm=cp.algorithm,
                signature=cp.signature,
            )
            try:
                await producer_storage.append_entry(ledger_clean, record)
            except ConcurrentWriteError as exc:
                existing = await producer_storage.get_history(
                    ledger_clean, stream_clean, min_version=ver, max_version=ver, limit=1
                )
                if not existing:
                    raise LedgerTamperedError(stream_clean, [f"fork_detected:v{ver}"]) from exc
                ex_raw = existing[0]
                ex_hash = (
                    ex_raw.entry_hash
                    if isinstance(ex_raw, StoredLedgerEntry)
                    else ex_raw.get("entry_hash")
                )
                if ex_hash != cp.entry_hash:
                    raise LedgerTamperedError(stream_clean, [f"fork_detected:v{ver}"]) from exc
            await producer_storage.mark_published(ledger_clean, stream_clean, ver)

    new_head = max(worm_by_ver) if worm_by_ver else None
    return RestoreResult(
        stream_key=stream_clean,
        restored_versions=to_restore,
        already_present_versions=already_present,
        new_head_version=new_head,
        dry_run=dry_run,
    )


async def cutover_stream_epoch(
    *,
    ledger: Ledger[Any],
    old_stream_key: str,
    new_stream_key: str,
    worm_checkpoints: Sequence[CheckpointRecord],
    key_resolver: KeyResolver,
    actor: str,
    notes: str,
    halt_incident: SecurityIncident | None = None,
    extra_payload: dict[str, Any] | None = None,
    allowed_key_ids: Collection[str] | None = None,
    policy: AllowlistPolicy | None = None,
) -> EpochCutoverResult:
    """Cut over from a halted stream to a fresh epoch stream anchored to WORM checkpoints."""
    old_clean = validate_identifier(old_stream_key, field_name="stream_key")
    new_clean = validate_identifier(new_stream_key, field_name="stream_key")
    if old_clean == new_clean:
        raise ValueError("new_stream_key must differ from old_stream_key")
    if not worm_checkpoints:
        raise ValueError("worm_checkpoints must not be empty for epoch cutover")

    existing = await ledger.get_latest_unverified(new_clean)
    if existing is not None:
        raise ValueError(f"Target epoch stream {new_clean!r} already exists")

    eff_allowed = allowed_key_ids if allowed_key_ids is not None else ledger.allowed_key_ids
    worm_check = await verify_stream_checkpoints(
        worm_checkpoints,
        app_id=ledger.app_id,
        ledger_id=ledger.ledger_id,
        stream_key=old_clean,
        key_resolver=key_resolver,
        allowed_key_ids=eff_allowed,
        policy=policy,
    )
    if worm_check.all_reasons:
        raise LedgerTamperedError(old_clean, worm_check.all_reasons)
    worm_by_ver = worm_check.records_by_version

    anchor = worm_by_ver[max(worm_by_ver)]
    payload: dict[str, Any] = dict(extra_payload) if extra_payload else {}
    payload["epoch_cutover"] = {
        "previous_stream_key": old_clean,
        "anchored_version": anchor.entry.version,
        "anchored_entry_hash": anchor.entry_hash,
        "anchored_checkpoint_hash": anchor.checkpoint_hash,
        "halt_incident_id": halt_incident.incident_id if halt_incident is not None else None,
        "halted_reason": halt_incident.reason if halt_incident is not None else None,
    }
    _, validated_dict = ledger.validate_payload(payload)
    if validated_dict.get("epoch_cutover") != payload["epoch_cutover"]:
        raise ValueError(
            "Ledger schema must retain 'epoch_cutover' metadata on epoch cutover genesis entries"
        )
    genesis = await ledger.append(
        payload,
        actor=actor,
        notes=notes,
        stream_key=new_clean,
        require_empty=True,
    )
    await ledger.flush(stream_keys=[new_clean])
    return EpochCutoverResult(
        old_stream_key=old_clean,
        new_stream_key=new_clean,
        anchored_from_version=anchor.entry.version,
        anchored_from_entry_hash=anchor.entry_hash,
        anchored_from_checkpoint_hash=anchor.checkpoint_hash,
        genesis_version=genesis.version,
        genesis_entry_hash=genesis.entry_hash,
    )


def _doc_to_event(doc: Mapping[str, Any]) -> LedgerEntryAppendedEvent:
    entry_data = LedgerEntryData(
        app_id=doc["app_id"],
        ledger_id=doc["ledger_id"],
        ledger_module_version=doc["ledger_module_version"],
        stream_key=doc["stream_key"],
        version=int(doc["version"]),
        schema_version=doc["schema_version"] if "schema_version" in doc else 0,
        allow_chain_reset=bool(doc.get("allow_chain_reset") is True),
        actor=doc["actor"],
        notes=doc["notes"],
        timestamp=normalize_timestamp(doc["timestamp"]),
        prev_hash=doc.get("prev_hash"),
        payload=doc["payload"],
    )
    return LedgerEntryAppendedEvent(
        event_version=1,
        event_id=doc["entry_hash"],
        entry=entry_data,
        entry_hash=doc["entry_hash"],
        key_id=doc["key_id"],
        algorithm=doc["algorithm"],
        signature=doc["signature"],
    )


async def replay_ahead_entries(
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    producer_storage: LedgerStorage,
    publisher: EventPublisher | None,
    key_resolver: KeyResolver,
    topic_name: str = "ledger-entries",
    after_version: int = 0,
    expected_anchor_hash: str | None = None,
    allowed_key_ids: Collection[str] | None = None,
    policy: AllowlistPolicy | None = None,
    dry_run: bool = False,
) -> list[int]:
    """Verify producer entries above `after_version` and re-publish them to Dapr Pub/Sub."""
    app_clean = validate_identifier(app_id, field_name="app_id")
    ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    stream_clean = validate_identifier(stream_key, field_name="stream_key")

    can_reset_ahead = await _producer_reset_policy(
        producer_storage,
        app_id=app_clean,
        ledger_id=ledger_clean,
        key_resolver=key_resolver,
        allowed_key_ids=allowed_key_ids,
        policy=policy,
    )

    start_ver = max(1, after_version)
    docs = await producer_storage.get_history(ledger_clean, stream_clean, min_version=start_ver)
    if not docs:
        if after_version >= 1:
            raise LedgerTamperedError(stream_clean, [f"rollback_detected:missing_v{after_version}"])
        return []

    reset_at_next = False
    if can_reset_ahead and after_version >= 1:
        for raw in docs:
            doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw
            if (
                doc.get("version") == after_version + 1
                and doc.get("prev_hash") is None
                and doc.get("allow_chain_reset") is True
            ):
                reset_at_next = True
                break

    verify_docs_in = (
        [
            d
            for d in docs
            if isinstance(
                v := (d.version if isinstance(d, StoredLedgerEntry) else d.get("version")),
                int,
            )
            and not isinstance(v, bool)
            and v > after_version
        ]
        if reset_at_next
        else docs
    )
    verify_start_ver = (after_version + 1) if reset_at_next else start_ver

    chain_results = await verify_chain(
        verify_docs_in,
        key_resolver=key_resolver,
        expected_app_id=app_clean,
        expected_ledger_id=ledger_clean,
        expected_stream_key=stream_clean,
        expected_start_version=verify_start_ver,
        allowed_key_ids=allowed_key_ids,
        allow_chain_reset=can_reset_ahead,
    )
    prod_by_ver, prod_reasons_by_ver, prod_all_reasons = _index_producer_docs(
        verify_docs_in, chain_results
    )
    _apply_producer_policy(
        policy,
        app_id=app_clean,
        ledger_id=ledger_clean,
        prod_by_ver=prod_by_ver,
        prod_reasons_by_ver=prod_reasons_by_ver,
        prod_all_reasons=prod_all_reasons,
    )
    if prod_all_reasons:
        raise LedgerTamperedError(stream_clean, prod_all_reasons)

    if after_version >= 1 and not reset_at_next:
        anchor_doc = prod_by_ver.get(after_version)
        if anchor_doc is None or (
            expected_anchor_hash is not None
            and anchor_doc.get("entry_hash") != expected_anchor_hash
        ):
            raise LedgerTamperedError(stream_clean, [f"fork_detected:v{after_version}"])
    elif policy is not None and prod_by_ver:
        pinned = policy.expected_start_version(app_clean, ledger_clean, stream_clean)
        first_ver = min(prod_by_ver)
        if pinned is not None and first_ver < pinned:
            raise LedgerTamperedError(
                stream_clean, [f"start_version_below_pin:{first_ver}<{pinned}"]
            )

    ahead_versions = [ver for ver in sorted(prod_by_ver) if ver > after_version]
    if not dry_run and publisher is not None:
        for ver in ahead_versions:
            event = _doc_to_event(prod_by_ver[ver])
            await publisher.publish(topic_name, event)
            await producer_storage.mark_published(ledger_clean, stream_clean, ver)
    return ahead_versions


def _extract_head(raw: StoredEntry | None) -> tuple[int, str] | None:
    if raw is None:
        return None
    doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw
    ver = doc.get("version")
    eh = doc.get("entry_hash")
    if not isinstance(ver, int) or isinstance(ver, bool) or ver < 1:
        raise ValueError("corrupted head version")
    if not isinstance(eh, str) or not eh:
        raise ValueError("corrupted head entry_hash")
    return ver, eh


async def _verify_producer_gate_prefix(
    app_id: str,
    ledger_id: str,
    stream_key: str,
    *,
    producer_storage: LedgerStorage,
    key_resolver: KeyResolver,
    allowed_key_ids: Collection[str] | None,
    policy: AllowlistPolicy | None,
    can_reset_ahead: bool,
    worm_reader: WormLedgerReader,
    worm_ver: int,
    start_version: int = 1,
    max_version: int | None = None,
) -> tuple[dict[int, dict[str, Any]], list[str]]:
    docs = await producer_storage.get_history(
        ledger_id, stream_key, min_version=start_version, max_version=max_version
    )
    reset_versions: set[int] = set()
    for idx in range(len(docs) - 1, -1, -1):
        raw = docs[idx]
        doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw
        v = doc.get("version")
        if (
            isinstance(v, int)
            and not isinstance(v, bool)
            and v > 1
            and doc.get("prev_hash") is None
            and doc.get("allow_chain_reset") is True
        ):
            cp = await worm_reader.get_checkpoint(app_id, ledger_id, stream_key, v)
            if cp is not None and cp.chain_reset and cp.entry_hash == doc.get("entry_hash"):
                docs = docs[idx:]
                start_version = v
                reset_versions.add(v)
                break
    chain_results = await verify_chain(
        docs,
        key_resolver=key_resolver,
        expected_app_id=app_id,
        expected_ledger_id=ledger_id,
        expected_stream_key=stream_key,
        expected_start_version=start_version,
        allowed_key_ids=allowed_key_ids,
        allow_chain_reset=(True if can_reset_ahead else reset_versions),
    )
    prod_by_ver, prod_reasons_by_ver, prod_all_reasons = _index_producer_docs(docs, chain_results)
    _apply_producer_policy(
        policy,
        app_id=app_id,
        ledger_id=ledger_id,
        prod_by_ver=prod_by_ver,
        prod_reasons_by_ver=prod_reasons_by_ver,
        prod_all_reasons=prod_all_reasons,
    )
    return prod_by_ver, prod_all_reasons


async def _verify_stream_gate(
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    cursor: StreamCursor | None,
    producer_storage: LedgerStorage,
    publisher: EventPublisher | None,
    key_resolver: KeyResolver,
    topic_name: str,
    replay_ahead: bool,
    dry_run: bool,
    allowed_key_ids: Collection[str] | None,
    policy: AllowlistPolicy | None,
    worm_reader: WormLedgerReader,
) -> StreamGateOutcome:
    if cursor is None:
        halt_inc = await worm_reader.get_halt(app_id, ledger_id, stream_key)
        if halt_inc is not None and halt_inc.halted:
            return StreamGateOutcome(
                stream_key=stream_key,
                status="halted",
                ok=False,
                worm_head_version=halt_inc.version,
                reasons=[halt_inc.reason],
            )
    if cursor is not None and cursor.status == "halted":
        return StreamGateOutcome(
            stream_key=stream_key,
            status="halted",
            ok=False,
            worm_head_version=cursor.last_version or None,
            reasons=[cursor.halted_reason or "stream_halted"],
        )

    latest_raw = await producer_storage.get_latest(ledger_id, stream_key)
    try:
        prod_head = _extract_head(latest_raw)
    except (KeyError, TypeError, ValueError):
        return StreamGateOutcome(
            stream_key=stream_key,
            status="tampered",
            ok=False,
            worm_head_version=cursor.last_version if cursor is not None else None,
            reasons=["corrupted_head"],
        )

    worm_ver = cursor.last_version if cursor is not None else 0
    prod_ver = prod_head[0] if prod_head is not None else None
    prod_hash = prod_head[1] if prod_head is not None else None

    if cursor is None:
        probe_v = (prod_ver or 0) + 1
        ahead_cp = await worm_reader.get_checkpoint(app_id, ledger_id, stream_key, probe_v)
        if ahead_cp is None and prod_ver is None:
            ahead_cp = await worm_reader.get_checkpoint(app_id, ledger_id, stream_key, 1)
        if ahead_cp is not None:
            tip_cp = ahead_cp
            while (
                nxt := await worm_reader.get_checkpoint(
                    app_id, ledger_id, stream_key, tip_cp.entry.version + 1
                )
            ) is not None:
                tip_cp = nxt
            cursor = StreamCursor(
                app_id=app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                start_version=tip_cp.start_version,
                last_version=tip_cp.entry.version,
                last_entry_hash=tip_cp.entry_hash,
                last_checkpoint_hash=tip_cp.checkpoint_hash,
                status="active",
                updated_at=tip_cp.accepted_at,
            )
            worm_ver = cursor.last_version
        elif prod_ver is not None:
            at_prod = await worm_reader.get_checkpoint(app_id, ledger_id, stream_key, prod_ver)
            if at_prod is not None:
                cursor = StreamCursor(
                    app_id=app_id,
                    ledger_id=ledger_id,
                    stream_key=stream_key,
                    start_version=at_prod.start_version,
                    last_version=at_prod.entry.version,
                    last_entry_hash=at_prod.entry_hash,
                    last_checkpoint_hash=at_prod.checkpoint_hash,
                    status="active",
                    updated_at=at_prod.accepted_at,
                )
                worm_ver = at_prod.entry.version

    if worm_ver > 0 and (prod_ver is None or prod_ver < worm_ver):
        return StreamGateOutcome(
            stream_key=stream_key,
            status="rollback_detected",
            ok=False,
            producer_head_version=prod_ver,
            worm_head_version=worm_ver,
            reasons=[f"rollback_detected:producer_v{prod_ver or 0}_worm_v{worm_ver}"],
        )

    if prod_ver is None and worm_ver == 0:
        return StreamGateOutcome(stream_key=stream_key, status="empty", ok=True)

    try:
        can_reset_ahead = await _producer_reset_policy(
            producer_storage,
            app_id=app_id,
            ledger_id=ledger_id,
            key_resolver=key_resolver,
            allowed_key_ids=allowed_key_ids,
            policy=policy,
        )
    except LedgerTamperedError as exc:
        return StreamGateOutcome(
            stream_key=stream_key,
            status="tampered",
            ok=False,
            producer_head_version=prod_ver,
            worm_head_version=worm_ver or None,
            reasons=exc.reasons,
        )

    if worm_ver > 0 and prod_ver == worm_ver and cursor is not None:
        if prod_hash != cursor.last_entry_hash:
            return StreamGateOutcome(
                stream_key=stream_key,
                status="fork_detected",
                ok=False,
                producer_head_version=prod_ver,
                worm_head_version=worm_ver,
                reasons=[f"fork_detected:v{worm_ver}"],
            )
        prod_by_ver, prod_all_reasons = await _verify_producer_gate_prefix(
            app_id,
            ledger_id,
            stream_key,
            producer_storage=producer_storage,
            key_resolver=key_resolver,
            allowed_key_ids=allowed_key_ids,
            policy=policy,
            can_reset_ahead=can_reset_ahead,
            worm_reader=worm_reader,
            worm_ver=worm_ver,
            start_version=cursor.start_version if cursor.start_version > 1 else 1,
            max_version=worm_ver,
        )
        if prod_all_reasons or worm_ver not in prod_by_ver:
            return StreamGateOutcome(
                stream_key=stream_key,
                status="tampered",
                ok=False,
                producer_head_version=prod_ver,
                worm_head_version=worm_ver,
                reasons=prod_all_reasons or [f"missing_version:v{worm_ver}"],
            )
        return StreamGateOutcome(
            stream_key=stream_key,
            status="in_sync",
            ok=True,
            producer_head_version=prod_ver,
            worm_head_version=worm_ver,
        )

    if worm_ver > 1 and not can_reset_ahead:
        prod_by_ver, prod_all_reasons = await _verify_producer_gate_prefix(
            app_id,
            ledger_id,
            stream_key,
            producer_storage=producer_storage,
            key_resolver=key_resolver,
            allowed_key_ids=allowed_key_ids,
            policy=policy,
            can_reset_ahead=False,
            worm_reader=worm_reader,
            worm_ver=worm_ver,
            start_version=cursor.start_version
            if (cursor is not None and cursor.start_version > 1)
            else 1,
            max_version=worm_ver,
        )
        if prod_all_reasons or worm_ver not in prod_by_ver:
            return StreamGateOutcome(
                stream_key=stream_key,
                status="tampered",
                ok=False,
                producer_head_version=prod_ver,
                worm_head_version=worm_ver,
                reasons=prod_all_reasons or [f"missing_version:v{worm_ver}"],
            )

    try:
        replayed = await replay_ahead_entries(
            app_id=app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            producer_storage=producer_storage,
            publisher=publisher if replay_ahead else None,
            key_resolver=key_resolver,
            topic_name=topic_name,
            after_version=worm_ver,
            expected_anchor_hash=cursor.last_entry_hash if cursor is not None else None,
            allowed_key_ids=allowed_key_ids,
            policy=policy,
            dry_run=dry_run or not replay_ahead,
        )
    except LedgerTamperedError as exc:
        status: Literal["fork_detected", "tampered"] = (
            "fork_detected"
            if any(r.startswith("fork_detected:") for r in exc.reasons)
            else "tampered"
        )
        return StreamGateOutcome(
            stream_key=stream_key,
            status=status,
            ok=False,
            producer_head_version=prod_ver,
            worm_head_version=worm_ver or None,
            reasons=exc.reasons,
        )

    return StreamGateOutcome(
        stream_key=stream_key,
        status="producer_ahead",
        ok=True,
        producer_head_version=prod_ver,
        worm_head_version=worm_ver or None,
        replayed_versions=replayed if (replay_ahead and publisher is not None) else [],
    )


async def _restore_stream_gate(
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    worm_reader: WormLedgerReader,
    producer_storage: LedgerStorage,
    publisher: EventPublisher | None,
    key_resolver: KeyResolver,
    topic_name: str,
    replay_ahead: bool,
    dry_run: bool,
    allowed_key_ids: Collection[str] | None,
    policy: AllowlistPolicy | None,
) -> StreamGateOutcome:
    loaded = await load_worm_checkpoints_for_stream(
        reader=worm_reader,
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
    )
    if loaded.missing_versions:
        return StreamGateOutcome(
            stream_key=stream_key,
            status="tampered",
            ok=False,
            worm_head_version=(loaded.cursor.last_version if loaded.cursor else None),
            reasons=[f"missing_worm_checkpoint:v{v}" for v in loaded.missing_versions],
        )

    report = await reconcile_stream(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        producer_storage=producer_storage,
        worm_checkpoints=loaded.records,
        key_resolver=key_resolver,
        cursor=loaded.cursor,
        halt_incident=loaded.halt_incident,
        allowed_key_ids=allowed_key_ids,
        policy=policy,
    )
    if report.cursor_status == "halted":
        return StreamGateOutcome(
            stream_key=stream_key,
            status="halted",
            ok=False,
            producer_head_version=report.producer_head_version,
            worm_head_version=report.worm_head_version,
            reasons=[report.halted_reason or "stream_halted"],
        )
    if report.classification in ("tampered", "fork_detected"):
        reasons = [*report.worm_tamper_reasons, *report.producer_tamper_reasons]
        if not reasons and report.forked_versions:
            reasons = [f"fork_detected:v{v}" for v in report.forked_versions]
        return StreamGateOutcome(
            stream_key=stream_key,
            status=report.classification,
            ok=False,
            producer_head_version=report.producer_head_version,
            worm_head_version=report.worm_head_version,
            reasons=reasons,
        )
    if report.recommended_action == "cutover_new_epoch":
        return StreamGateOutcome(
            stream_key=stream_key,
            status="tampered",
            ok=False,
            producer_head_version=report.producer_head_version,
            worm_head_version=report.worm_head_version,
            reasons=["cutover_new_epoch_required"],
        )
    if report.recommended_action == "restore_from_worm":
        res = await restore_stream_from_worm(
            ledger_id=ledger_id,
            stream_key=stream_key,
            producer_storage=producer_storage,
            worm_checkpoints=loaded.records,
            key_resolver=key_resolver,
            dry_run=dry_run,
            app_id=app_id,
            allowed_key_ids=allowed_key_ids,
            policy=policy,
        )
        return StreamGateOutcome(
            stream_key=stream_key,
            status="restored",
            ok=True,
            producer_head_version=res.new_head_version,
            worm_head_version=report.worm_head_version,
            restored_versions=res.restored_versions,
        )
    if report.recommended_action == "retry_unpublished":
        replayed = (
            await replay_ahead_entries(
                app_id=app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                producer_storage=producer_storage,
                publisher=publisher,
                key_resolver=key_resolver,
                topic_name=topic_name,
                after_version=report.worm_head_version or 0,
                allowed_key_ids=allowed_key_ids,
                policy=policy,
                dry_run=dry_run,
            )
            if (replay_ahead and publisher is not None)
            else []
        )
        return StreamGateOutcome(
            stream_key=stream_key,
            status="producer_ahead",
            ok=True,
            producer_head_version=report.producer_head_version,
            worm_head_version=report.worm_head_version,
            replayed_versions=replayed,
        )
    if report.classification == "in_sync" and not dry_run:
        await restore_stream_from_worm(
            ledger_id=ledger_id,
            stream_key=stream_key,
            producer_storage=producer_storage,
            worm_checkpoints=loaded.records,
            key_resolver=key_resolver,
            dry_run=False,
            app_id=app_id,
            allowed_key_ids=allowed_key_ids,
            policy=policy,
        )
    return StreamGateOutcome(
        stream_key=stream_key,
        status=report.classification,
        ok=True,
        producer_head_version=report.producer_head_version,
        worm_head_version=report.worm_head_version,
    )


async def reconcile_ledgers(
    *,
    app_id: str,
    ledger_ids: Sequence[str],
    producer_storage: LedgerStorage,
    worm_reader: WormLedgerReader,
    key_resolver: KeyResolver,
    mode: Literal["verify", "restore"] = "verify",
    stream_keys: Sequence[str] | None = None,
    publisher: EventPublisher | None = None,
    topic_name: str = "ledger-entries",
    replay_ahead: bool = True,
    dry_run: bool = False,
    allowed_key_ids: Collection[str] | None = None,
    policy: AllowlistPolicy | None = None,
) -> GateRunReport:
    """Verify or restore all Streams across one or more Ledgers for pre-start gating."""
    app_clean = validate_identifier(app_id, field_name="app_id")
    clean_ledgers = [
        validate_identifier(lid, field_name="ledger_id", is_ledger_id=True) for lid in ledger_ids
    ]
    filter_streams = (
        [validate_identifier(s, field_name="stream_key") for s in stream_keys]
        if stream_keys
        else None
    )

    ledger_reports: list[LedgerGateReport] = []
    for ledger_clean in clean_ledgers:
        worm_cursors = await worm_reader.list_stream_cursors(app_clean, ledger_clean)
        prod_keys = await producer_storage.list_stream_keys(ledger_clean)
        cursor_by_stream = {c.stream_key: c for c in worm_cursors}
        targets = (
            sorted(set(filter_streams))
            if filter_streams is not None
            else sorted(set(cursor_by_stream) | set(prod_keys))
        )

        outcomes: list[StreamGateOutcome] = []
        for sk in targets:
            if mode == "verify":
                out = await _verify_stream_gate(
                    app_id=app_clean,
                    ledger_id=ledger_clean,
                    stream_key=sk,
                    cursor=cursor_by_stream.get(sk),
                    producer_storage=producer_storage,
                    publisher=publisher,
                    key_resolver=key_resolver,
                    topic_name=topic_name,
                    replay_ahead=replay_ahead,
                    dry_run=dry_run,
                    allowed_key_ids=allowed_key_ids,
                    policy=policy,
                    worm_reader=worm_reader,
                )
            else:
                out = await _restore_stream_gate(
                    app_id=app_clean,
                    ledger_id=ledger_clean,
                    stream_key=sk,
                    worm_reader=worm_reader,
                    producer_storage=producer_storage,
                    publisher=publisher,
                    key_resolver=key_resolver,
                    topic_name=topic_name,
                    replay_ahead=replay_ahead,
                    dry_run=dry_run,
                    allowed_key_ids=allowed_key_ids,
                    policy=policy,
                )
            outcomes.append(out)

        ledger_reports.append(
            LedgerGateReport(
                app_id=app_clean,
                ledger_id=ledger_clean,
                ok=all(o.ok for o in outcomes),
                streams=outcomes,
            )
        )

    return GateRunReport(
        app_id=app_clean,
        mode=mode,
        dry_run=dry_run,
        ok=all(lr.ok for lr in ledger_reports),
        ledgers=ledger_reports,
    )


async def async_main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run the pre-start reconciliation gate and return (exit_code, report_dict)."""
    try:
        cfg = ReconcileGateConfig.from_env_and_args(argv, environ=environ)
    except (ValueError, OSError) as exc:
        return 1, {"ok": False, "error": type(exc).__name__, "detail": str(exc)}

    try:
        async with open_gate_resources(cfg) as (
            storage,
            publisher,
            worm_reader,
            key_resolver,
            policy,
        ):
            report = await reconcile_ledgers(
                app_id=cfg.app_id,
                ledger_ids=cfg.ledger_ids,
                producer_storage=storage,
                worm_reader=worm_reader,
                key_resolver=key_resolver,
                mode=cfg.mode,
                stream_keys=cfg.streams or None,
                publisher=publisher,
                topic_name=cfg.topic,
                replay_ahead=cfg.replay_ahead,
                dry_run=cfg.dry_run,
                allowed_key_ids=cfg.allowed_key_ids,
                policy=policy,
            )
        return (0 if report.ok else 2), report.model_dump(mode="json")
    except LedgerTamperedError as exc:
        return 2, {
            "ok": False,
            "error": type(exc).__name__,
            "stream_key": exc.stream_key,
            "reasons": exc.reasons,
        }
    except (ValueError, ImportError, OSError, StorageUnavailableError) as exc:
        return 1, {"ok": False, "error": type(exc).__name__, "detail": str(exc)}


def main(argv: Sequence[str] | None = None) -> int:
    """Console entrypoint for `dapr-ledger-reconcile` and `python -m dapr_ledger.reconcile`."""
    json_mode = "--json" in (argv if argv is not None else sys.argv[1:])
    try:
        code, payload = asyncio.run(async_main(argv))
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1
    if json_mode:
        print(json.dumps(payload, indent=2, default=str))
    else:
        stream = sys.stdout if code == 0 else sys.stderr
        if "ledgers" in payload:
            for lr in payload["ledgers"]:
                for st in lr["streams"]:
                    print(
                        f"[{lr['ledger_id']}/{st['stream_key']}] status={st['status']} "
                        f"prod=v{st['producer_head_version']} worm=v{st['worm_head_version']} "
                        f"replayed={st['replayed_versions']} restored={st['restored_versions']} "
                        f"reasons={st['reasons']}",
                        file=stream,
                    )
        else:
            print(f"ERROR {payload.get('error')}: {payload.get('detail', payload)}", file=stream)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
