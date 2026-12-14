from __future__ import annotations

from collections.abc import Collection, Sequence
from typing import Any, Literal

from pydantic import BaseModel, Field

from dapr_ledger.checkpoint import (
    AllowlistPolicy,
    _records_equivalent,
    _safe_compute_checkpoint_hash,
)
from dapr_ledger.errors import LedgerTamperedError
from dapr_ledger.ledger import Ledger
from dapr_ledger.models import (
    CheckpointRecord,
    SecurityIncident,
    StoredLedgerEntry,
    StreamCursor,
    validate_identifier,
)
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import CheckpointStorage, LedgerStorage, StoredEntry
from dapr_ledger.verification import normalize_timestamp, verify_chain, verify_entry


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


async def load_worm_checkpoints_for_stream(
    *,
    checkpoint_storage: CheckpointStorage,
    app_id: str,
    ledger_id: str,
    stream_key: str,
) -> tuple[list[CheckpointRecord], StreamCursor | None, SecurityIncident | None]:
    """Load all WORM checkpoints, mutable cursor, and halt marker for one stream."""
    app_clean = validate_identifier(app_id, field_name="app_id")
    ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    stream_clean = validate_identifier(stream_key, field_name="stream_key")

    cursor, _ = await checkpoint_storage.get_cursor(app_clean, ledger_clean, stream_clean)
    halt_incident = await checkpoint_storage.get_halt(app_clean, ledger_clean, stream_clean)

    fetched: dict[int, CheckpointRecord] = {}
    start_ver: int | None = None
    end_ver = 0

    async def _probe(ver: int) -> CheckpointRecord | None:
        if ver < 1:
            return None
        if ver in fetched:
            return fetched[ver]
        rec = await checkpoint_storage.get_checkpoint(app_clean, ledger_clean, stream_clean, ver)
        if rec is not None:
            fetched[ver] = rec
        return rec

    def _adopt_bounds(rec: CheckpointRecord, ver_hint: int = 0) -> None:
        nonlocal start_ver, end_ver
        rec_start = max(1, rec.start_version)
        start_ver = rec_start if start_ver is None else min(start_ver, rec_start)
        end_ver = max(end_ver, rec.entry.version, ver_hint)

    latest = await checkpoint_storage.get_latest_checkpoint(app_clean, ledger_clean, stream_clean)
    if latest is not None:
        fetched[latest.entry.version] = latest
        _adopt_bounds(latest)

    candidates = [1]
    if cursor is not None:
        candidates.extend([cursor.start_version, cursor.last_version])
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
            await _probe(ver)

        min_rec_start = min(max(1, r.start_version) for r in fetched.values())
        if min_rec_start < start_ver and await _probe(min_rec_start) is not None:
            for ver in range(min_rec_start, start_ver):
                await _probe(ver)

    records = sorted(fetched.values(), key=lambda r: r.entry.version)
    return records, cursor, halt_incident


async def _verify_worm_records(
    records: Sequence[CheckpointRecord],
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    key_resolver: KeyResolver,
    allowed_key_ids: Collection[str] | None = None,
    policy: AllowlistPolicy | None = None,
) -> tuple[dict[int, CheckpointRecord], list[str], dict[int, list[str]]]:
    sorted_recs = sorted(records, key=lambda r: r.entry.version)
    allowed_set = frozenset(allowed_key_ids) if allowed_key_ids is not None else None
    by_ver: dict[int, CheckpointRecord] = {}
    all_reasons: list[str] = []
    reasons_by_ver: dict[int, list[str]] = {}
    unique: list[CheckpointRecord] = []

    for rec in sorted_recs:
        ver = rec.entry.version
        existing = by_ver.get(ver)
        if existing is not None:
            reason = (
                f"duplicate_version:v{ver}"
                if _records_equivalent(existing, rec)
                else f"fork_detected:v{ver}"
            )
            all_reasons.append(f"v{ver}:{reason}")
            reasons_by_ver.setdefault(ver, []).append(reason)
            continue
        by_ver[ver] = rec
        unique.append(rec)

    stream_start: int | None = None
    prev_ver: int | None = None
    prev_entry_hash: str | None = None
    prev_cp_hash: str | None = None

    for idx, rec in enumerate(unique):
        entry = rec.entry
        ver = entry.version
        reasons: list[str] = []
        if entry.app_id != app_id:
            reasons.append("context_mismatch:app_id")
        if entry.ledger_id != ledger_id:
            reasons.append("context_mismatch:ledger_id")
        if entry.stream_key != stream_key:
            reasons.append("context_mismatch:stream_key")
        if rec.format_version != 1:
            reasons.append(f"unsupported_format_version:{rec.format_version}")

        if idx == 0:
            stream_start = rec.start_version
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
            if rec.start_version != stream_start:
                reasons.append(
                    f"start_version_changed:expected_{stream_start}_got_{rec.start_version}"
                )
            exp_ver = (prev_ver + 1) if prev_ver is not None else ver
            if ver != exp_ver:
                reasons.append(f"version_gap:expected_{exp_ver}_got_{ver}")
            if entry.prev_hash != prev_entry_hash:
                reasons.append("prev_hash_mismatch")
            if rec.prev_checkpoint_hash != prev_cp_hash:
                reasons.append("prev_checkpoint_hash_mismatch")

        exp_cp_hash = _safe_compute_checkpoint_hash(
            entry_hash=rec.entry_hash,
            prev_checkpoint_hash=rec.prev_checkpoint_hash,
            start_version=rec.start_version,
            key_id=rec.key_id,
            algorithm=rec.algorithm,
            signature=rec.signature,
        )
        if exp_cp_hash is None or rec.checkpoint_hash != exp_cp_hash:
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
            all_reasons.extend(f"v{ver}:{r}" for r in reasons)
            reasons_by_ver.setdefault(ver, []).extend(reasons)

        prev_ver = ver
        prev_entry_hash = rec.entry_hash
        prev_cp_hash = rec.checkpoint_hash

    return by_ver, all_reasons, reasons_by_ver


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
        authorized, auth_reason = policy.is_authorized(
            app_id, ledger_id, str(p_doc.get("key_id", ""))
        )
        if not authorized:
            reason = auth_reason or "unauthorized_producer"
            prod_reasons_by_ver.setdefault(ver, []).append(reason)
            prod_all_reasons.append(f"v{ver}:{reason}")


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

    producer_docs = await producer_storage.get_history(ledger_clean, stream_clean)
    chain_results = await verify_chain(
        producer_docs,
        key_resolver=key_resolver,
        expected_app_id=app_clean,
        expected_ledger_id=ledger_clean,
        expected_stream_key=stream_clean,
        allowed_key_ids=allowed_key_ids,
    )
    prod_by_ver, prod_reasons_by_ver, prod_all_reasons = _index_producer_docs(
        producer_docs, chain_results
    )
    _apply_producer_policy(
        policy,
        app_id=app_clean,
        ledger_id=ledger_clean,
        prod_by_ver=prod_by_ver,
        prod_reasons_by_ver=prod_reasons_by_ver,
        prod_all_reasons=prod_all_reasons,
    )
    worm_by_ver, worm_all_reasons, worm_reasons_by_ver = await _verify_worm_records(
        worm_checkpoints,
        app_id=app_clean,
        ledger_id=ledger_clean,
        stream_key=stream_clean,
        key_resolver=key_resolver,
        allowed_key_ids=allowed_key_ids,
        policy=policy,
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
    is_halted = halt_incident is not None or (
        cursor is not None and cursor.status == "halted"
    )
    cursor_status = (
        "halted"
        if halt_incident is not None
        else (cursor.status if cursor is not None else None)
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

    worm_by_ver, worm_reasons, _ = await _verify_worm_records(
        worm_checkpoints,
        app_id=expected_app,
        ledger_id=ledger_clean,
        stream_key=stream_clean,
        key_resolver=key_resolver,
        allowed_key_ids=allowed_key_ids,
        policy=policy,
    )
    if worm_reasons:
        raise LedgerTamperedError(stream_clean, worm_reasons)

    chain_results = await verify_chain(
        producer_docs,
        key_resolver=key_resolver,
        expected_app_id=expected_app,
        expected_ledger_id=ledger_clean,
        expected_stream_key=stream_clean,
        allowed_key_ids=allowed_key_ids,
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
        for ver in to_restore:
            cp = worm_by_ver[ver]
            e = cp.entry
            record = StoredLedgerEntry(
                app_id=e.app_id,
                ledger_id=e.ledger_id,
                ledger_module_version=e.ledger_module_version,
                stream_key=e.stream_key,
                version=e.version,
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
            await producer_storage.append_entry(ledger_clean, record)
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

    eff_allowed = allowed_key_ids if allowed_key_ids is not None else ledger._allowed_key_ids
    worm_by_ver, worm_reasons, _ = await _verify_worm_records(
        worm_checkpoints,
        app_id=ledger.app_id,
        ledger_id=ledger.ledger_id,
        stream_key=old_clean,
        key_resolver=key_resolver,
        allowed_key_ids=eff_allowed,
        policy=policy,
    )
    if worm_reasons:
        raise LedgerTamperedError(old_clean, worm_reasons)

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
    _, validated_dict = ledger._validate_payload(payload)
    if validated_dict.get("epoch_cutover") != payload["epoch_cutover"]:
        raise ValueError(
            "Ledger schema must retain 'epoch_cutover' metadata on epoch cutover genesis entries"
        )
    ledger._notify_async_activity()
    genesis = await ledger._append_internal(
        payload,
        actor=actor,
        notes=notes,
        stream_key=new_clean,
        _require_empty=True,
    )
    return EpochCutoverResult(
        old_stream_key=old_clean,
        new_stream_key=new_clean,
        anchored_from_version=anchor.entry.version,
        anchored_from_entry_hash=anchor.entry_hash,
        anchored_from_checkpoint_hash=anchor.checkpoint_hash,
        genesis_version=genesis.version,
        genesis_entry_hash=genesis.entry_hash,
    )
