from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal, cast

from pydantic import BaseModel, Field

from dapr_ledger._internal import normalize_timestamp
from dapr_ledger.models import CheckpointRecord, SecurityIncident, StreamCursor
from dapr_ledger.policy import ProducerPolicyStatus
from dapr_ledger.storage import StoredEntry, stored_entry_to_dict
from dapr_ledger.watermark import (
    VerificationWatermark,
    WatermarkAnchor,
    verify_against_watermark,
)

DiffStatus = Literal[
    "match",
    "missing_in_producer",
    "missing_in_worm",
    "hash_mismatch",
    "producer_corrupted",
    "worm_corrupted",
]
StreamStatus = Literal[
    "in_sync",
    "producer_ahead",
    "rollback_detected",
    "fork_detected",
    "tampered",
    "halted",
    "empty",
]
GateStatus = Literal[
    "in_sync",
    "producer_ahead",
    "rollback_detected",
    "fork_detected",
    "tampered",
    "halted",
    "restored",
    "empty",
]
RecommendedAction = Literal[
    "none",
    "retry_unpublished",
    "restore_from_worm",
    "cutover_new_epoch",
    "manual_investigation",
]
ReconcileIntent = Literal["inspect", "verify", "restore"]


class VersionDiff(BaseModel):
    """Version-level comparison between producer storage and WORM Checkpoints."""

    version: int
    status: DiffStatus
    producer_entry_hash: str | None = None
    worm_entry_hash: str | None = None
    detail: str | None = None


class ReconcileReport(BaseModel):
    """Self-contained forensic report comparing producer Stream state against WORM."""

    app_id: str
    ledger_id: str
    stream_key: str
    status: StreamStatus
    ok: bool
    recommended_action: RecommendedAction = "none"
    problems: list[str] = Field(default_factory=list)
    cursor_status: str | None = None
    halted_reason: str | None = None
    halt_incident_id: str | None = None
    producer_head_version: int | None = None
    worm_head_version: int | None = None
    common_prefix_version: int = 0
    first_divergence_version: int | None = None
    missing_worm_versions: list[int] = Field(default_factory=list)
    missing_in_producer_versions: list[int] = Field(default_factory=list)
    missing_in_worm_versions: list[int] = Field(default_factory=list)
    forked_versions: list[int] = Field(default_factory=list)
    producer_tamper_reasons: list[str] = Field(default_factory=list)
    worm_tamper_reasons: list[str] = Field(default_factory=list)
    diffs: list[VersionDiff] = Field(default_factory=list)

    @property
    def is_lagging(self) -> bool:
        """True iff producer is cleanly ahead of an intact, unhalted WORM Stream."""
        return self.status == "producer_ahead"

    @property
    def worm_intact(self) -> bool:
        """True iff WORM has no missing versions and no integrity failures."""
        return not self.missing_worm_versions and not self.worm_tamper_reasons


class RestoreResult(BaseModel):
    """Outcome of restoring rolled-back producer Entries from verified WORM Checkpoints."""

    stream_key: str
    restored_versions: list[int]
    already_present_versions: list[int]
    new_head_version: int | None
    dry_run: bool = False


class EpochCutoverResult(BaseModel):
    """Outcome of cutting over a halted Stream to a fresh epoch Stream."""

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
    status: GateStatus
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


def make_gate_outcome(
    stream_key: str,
    status: GateStatus,
    ok: bool,
    *,
    prod: int | None = None,
    worm: int | None = None,
    replayed: list[int] | None = None,
    restored: list[int] | None = None,
    reasons: Sequence[str] | None = None,
) -> StreamGateOutcome:
    return StreamGateOutcome(
        stream_key=stream_key,
        status=status,
        ok=ok,
        producer_head_version=prod,
        worm_head_version=worm,
        replayed_versions=list(replayed) if replayed else [],
        restored_versions=list(restored) if restored else [],
        reasons=list(reasons) if reasons else [],
    )


@dataclass(frozen=True, slots=True)
class StreamEvidence:
    """Normalized WORM and producer evidence bundle produced by any acquisition strategy."""

    app_id: str
    ledger_id: str
    stream_key: str
    policy_status: ProducerPolicyStatus
    cursor: StreamCursor | None = None
    halt_incident: SecurityIncident | None = None
    is_halted: bool = False
    halted_reason: str | None = None
    worm_head_version: int | None = None
    worm_head_entry_hash: str | None = None
    worm_head_checkpoint_hash: str | None = None
    worm_start_version: int | None = None
    is_direct_records: bool = False
    worm_hashes: Mapping[int, str] = ()  # type: ignore[assignment]
    worm_records_by_version: Mapping[int, CheckpointRecord] = ()  # type: ignore[assignment]
    worm_reasons_by_version: Mapping[int, tuple[str, ...]] = ()  # type: ignore[assignment]
    worm_tamper_reasons: tuple[str, ...] = ()
    missing_worm_versions: tuple[int, ...] = ()
    worm_reset_versions: frozenset[int] = frozenset()
    watermark_anchor: WatermarkAnchor | None = None
    producer_head_version: int | None = None
    producer_head_entry_hash: str | None = None
    producer_head_corrupted: bool = False
    producer_docs: Mapping[int, dict[str, Any]] = ()  # type: ignore[assignment]
    producer_reasons_by_version: Mapping[int, tuple[str, ...]] = ()  # type: ignore[assignment]
    producer_tamper_reasons: tuple[str, ...] = ()
    unversioned_producer_reasons: tuple[str, ...] = ()
    producer_is_reset: Mapping[int, bool] = ()  # type: ignore[assignment]
    full_history_loaded: bool = False

    def __post_init__(self) -> None:
        for name in (
            "worm_hashes",
            "worm_records_by_version",
            "worm_reasons_by_version",
            "producer_docs",
            "producer_reasons_by_version",
            "producer_is_reset",
        ):
            if getattr(self, name) == ():
                object.__setattr__(self, name, {})


@dataclass(frozen=True, slots=True)
class ChainResetContinuation:
    """Single canonical ADR 0004 decision on post-Chain-Reset continuation eligibility."""

    eligible: bool
    start_version: int | None
    reset_at_next: bool


@dataclass(frozen=True, slots=True)
class StreamDecision:
    """Unified, pure evaluation verdict for one Stream across inspect/verify/restore."""

    report: ReconcileReport | None
    status: StreamStatus
    can_proceed: bool
    reasons: tuple[str, ...]
    continuation: ChainResetContinuation
    restore_versions: tuple[int, ...]
    already_present_versions: tuple[int, ...]
    ahead_versions: tuple[int, ...]
    watermark_target: WatermarkAnchor | None
    restore_rejection_reasons: tuple[str, ...]
    replay_rejection_reasons: tuple[str, ...]


def index_producer_docs(
    docs: Sequence[StoredEntry],
    chain_results: Sequence[Any],
) -> tuple[dict[int, dict[str, Any]], dict[int, tuple[str, ...]], list[str], tuple[str, ...]]:
    """Index verified producer Entry documents and collect per-version/unversioned reasons."""
    by_ver: dict[int, dict[str, Any]] = {}
    reasons_by_ver: dict[int, list[str]] = {}
    all_reasons: list[str] = []
    unversioned: list[str] = []
    for raw, res in zip(docs, chain_results, strict=True):
        doc = stored_entry_to_dict(raw)
        ver = doc.get("version")
        item_reasons = list(res.tamper_reasons)
        if not isinstance(ver, int) or isinstance(ver, bool) or ver < 1:
            reason = f"v{ver}:invalid_version"
            all_reasons.append(reason)
            unversioned.append(reason)
            continue
        if ver in by_ver:
            item_reasons.append(f"duplicate_version:v{ver}")
        else:
            by_ver[ver] = doc
        if item_reasons:
            reasons_by_ver.setdefault(ver, []).extend(item_reasons)
            all_reasons.extend(f"v{ver}:{r}" for r in item_reasons)
    return (
        by_ver,
        {v: tuple(rs) for v, rs in reasons_by_ver.items()},
        all_reasons,
        tuple(unversioned),
    )


def check_ahead_policy(
    *,
    ahead: Sequence[int],
    prod_by_ver: Mapping[int, Mapping[str, Any]],
    fail_on_ahead: bool,
    max_ahead_age_seconds: float | None,
    now_fn: Callable[[], datetime],
) -> tuple[bool, list[str]]:
    """Apply fail_on_ahead and max_ahead_age_seconds rules to producer_ahead versions."""
    if not ahead:
        return True, []
    if fail_on_ahead:
        return False, [f"producer_ahead:v{ahead[0]}..v{ahead[-1]}"]
    if max_ahead_age_seconds is not None:
        raw_ts: Any = prod_by_ver.get(ahead[0], {}).get("timestamp")
        try:
            iso = normalize_timestamp(raw_ts).replace("Z", "+00:00")
            entry_dt = datetime.fromisoformat(iso)
        except (TypeError, ValueError):
            return False, [f"producer_ahead_invalid_timestamp:v{ahead[0]}"]
        age = (now_fn() - entry_dt).total_seconds()
        if age > max_ahead_age_seconds:
            return False, [f"producer_ahead_stale:v{ahead[0]}:age_{int(age)}s"]
    return True, []


def evaluate_chain_reset_continuation(evidence: StreamEvidence) -> ChainResetContinuation:
    """Decide whether an intact post-Chain-Reset tail supersedes pre-reset tampering."""
    if (
        evidence.policy_status.tamper_reasons
        or evidence.worm_tamper_reasons
        or evidence.missing_worm_versions
        or evidence.worm_head_version is None
        or evidence.worm_head_version < 1
        or evidence.producer_head_version is None
        or evidence.producer_head_version < evidence.worm_head_version
    ):
        return ChainResetContinuation(eligible=False, start_version=None, reset_at_next=False)

    worm_head = evidence.worm_head_version
    prod_head = evidence.producer_head_version
    if evidence.policy_status.allows_chain_reset and evidence.producer_is_reset.get(
        worm_head + 1, False
    ):
        start_version = worm_head + 1
        reset_at_next = True
    elif evidence.worm_reset_versions:
        start_version = max(evidence.worm_reset_versions)
        reset_at_next = False
    else:
        return ChainResetContinuation(eligible=False, start_version=None, reset_at_next=False)

    eligible = not evidence.unversioned_producer_reasons and all(
        v in evidence.producer_docs
        and not evidence.producer_reasons_by_version.get(v)
        and (
            v > worm_head
            or v not in evidence.worm_hashes
            or evidence.producer_docs[v].get("entry_hash") == evidence.worm_hashes[v]
        )
        for v in range(start_version, prod_head + 1)
    )
    return ChainResetContinuation(
        eligible=eligible,
        start_version=start_version,
        reset_at_next=reset_at_next,
    )


def _diff_versions(
    evidence: StreamEvidence,
    worm_start: int | None,
    prefix_hash: str | None,
) -> tuple[list[VersionDiff], list[int], list[int], list[int]]:
    prod_by_ver = evidence.producer_docs
    worm_by_ver = evidence.worm_records_by_version
    missing_worm = evidence.missing_worm_versions
    worm_reasons_by_ver = evidence.worm_reasons_by_version
    prod_reasons_by_ver = evidence.producer_reasons_by_version

    diffs: list[VersionDiff] = []
    missing_in_prod: list[int] = []
    missing_in_worm: list[int] = []
    forked: list[int] = []
    for ver in sorted(set(prod_by_ver) | set(worm_by_ver) | set(missing_worm)):
        p_doc, w_rec = prod_by_ver.get(ver), worm_by_ver.get(ver)
        p_hash = str(p_doc.get("entry_hash")) if p_doc is not None else None
        w_hash = w_rec.entry_hash if w_rec is not None else None
        p_bad, w_bad = prod_reasons_by_ver.get(ver), worm_reasons_by_ver.get(ver)
        status: DiffStatus
        detail: str | None = None
        if w_bad:
            status, detail = "worm_corrupted", ",".join(w_bad)
        elif p_bad:
            status, detail = "producer_corrupted", ",".join(p_bad)
        elif p_doc is not None and w_rec is not None:
            if p_hash == w_hash:
                status = "match"
            else:
                forked.append(ver)
                status, detail = "hash_mismatch", "entry_hash differs between producer and WORM"
        elif w_rec is not None:
            missing_in_prod.append(ver)
            status, p_hash, detail = (
                "missing_in_producer",
                None,
                "present in WORM, missing in producer storage",
            )
        elif worm_start is not None and ver < worm_start:
            if ver == worm_start - 1 and prefix_hash is not None and p_hash != prefix_hash:
                forked.append(ver)
                status, w_hash, detail = (
                    "hash_mismatch",
                    prefix_hash,
                    "producer prefix entry_hash differs from WORM prev_hash",
                )
            else:
                status, w_hash, detail = "match", None, "pre_worm_start_version"
        else:
            missing_in_worm.append(ver)
            status, w_hash, detail = (
                "missing_in_worm",
                None,
                "present in producer storage, not yet checkpointed in WORM",
            )
        diffs.append(
            VersionDiff(
                version=ver,
                status=status,
                producer_entry_hash=p_hash,
                worm_entry_hash=w_hash,
                detail=detail,
            )
        )
    return diffs, missing_in_prod, missing_in_worm, forked


def _classify_forensic_status(
    evidence: StreamEvidence,
    *,
    diffs: Sequence[VersionDiff],
    worm_start: int | None,
    missing_in_prod: Sequence[int],
    missing_in_worm: Sequence[int],
    forked: Sequence[int],
) -> tuple[StreamStatus, RecommendedAction, list[str]]:
    prod_by_ver = evidence.producer_docs
    worm_by_ver = evidence.worm_records_by_version
    worm_all_reasons = evidence.worm_tamper_reasons
    prod_all_reasons = evidence.producer_tamper_reasons
    has_missing_prefix = (
        worm_start is not None and worm_start > 1 and (worm_start - 1) not in prod_by_ver
    )
    problems: list[str] = []
    if evidence.is_halted:
        action: RecommendedAction = (
            "manual_investigation"
            if (worm_all_reasons or prod_all_reasons)
            else "cutover_new_epoch"
        )
        problems.append(evidence.halted_reason or "stream_halted")
        problems.extend(worm_all_reasons)
        problems.extend(prod_all_reasons)
        if forked:
            problems.extend(f"fork_detected:v{v}" for v in forked)
        if missing_in_prod:
            problems.extend(f"rollback_detected:missing_v{v}" for v in missing_in_prod)
        return "halted", action, problems
    vanished_head = (
        evidence.producer_head_version is not None
        and evidence.producer_head_version not in prod_by_ver
    )
    if worm_all_reasons or prod_all_reasons or evidence.producer_head_corrupted or vanished_head:
        if evidence.producer_head_corrupted:
            problems.append("corrupted_head")
        if vanished_head:
            problems.append(f"missing_version:v{evidence.producer_head_version}")
        problems.extend(worm_all_reasons)
        problems.extend(prod_all_reasons)
        return "tampered", "manual_investigation", problems
    if forked:
        problems.extend(f"fork_detected:v{v}" for v in forked)
        return "fork_detected", "cutover_new_epoch", problems
    if missing_in_prod:
        action = (
            "cutover_new_epoch" if (missing_in_worm or has_missing_prefix) else "restore_from_worm"
        )
        problems.append(
            f"rollback_detected:producer_v{max(prod_by_ver, default=0)}"
            f"_worm_v{max(worm_by_ver, default=0)}"
        )
        return "rollback_detected", action, problems
    if missing_in_worm:
        return "producer_ahead", "retry_unpublished", problems
    if not diffs:
        return "empty", "none", problems
    return "in_sync", "none", problems


def build_forensic_report(evidence: StreamEvidence) -> ReconcileReport:
    """Build an honest per-version forensic report (never hides pre-Chain-Reset tampering)."""
    prod_by_ver = evidence.producer_docs
    worm_by_ver = evidence.worm_records_by_version
    missing_worm = list(evidence.missing_worm_versions)
    worm_all_reasons = list(evidence.worm_tamper_reasons)
    prod_all_reasons = list(evidence.producer_tamper_reasons)

    worm_start = min(worm_by_ver) if worm_by_ver else None
    prefix_hash = (
        worm_by_ver[worm_start].entry.prev_hash
        if worm_start is not None
        and worm_start > 1
        and not evidence.worm_reasons_by_version.get(worm_start)
        else None
    )

    diffs, missing_in_prod, missing_in_worm, forked = _diff_versions(
        evidence, worm_start, prefix_hash
    )

    common_prefix = 0
    first_div: int | None = None
    for d in diffs:
        if d.status == "match" and first_div is None:
            common_prefix = d.version
        elif first_div is None:
            first_div = d.version

    stream_status, action, problems = _classify_forensic_status(
        evidence,
        diffs=diffs,
        worm_start=worm_start,
        missing_in_prod=missing_in_prod,
        missing_in_worm=missing_in_worm,
        forked=forked,
    )

    halt = evidence.halt_incident
    cursor = evidence.cursor
    return ReconcileReport(
        app_id=evidence.app_id,
        ledger_id=evidence.ledger_id,
        stream_key=evidence.stream_key,
        status=stream_status,
        ok=stream_status in ("in_sync", "empty"),
        recommended_action=action,
        problems=problems,
        cursor_status=(
            "halted" if halt is not None else (cursor.status if cursor is not None else None)
        ),
        halted_reason=(
            halt.reason
            if halt is not None
            else (cursor.halted_reason if cursor is not None else None)
        ),
        halt_incident_id=halt.incident_id if halt is not None else None,
        producer_head_version=max(prod_by_ver) if prod_by_ver else None,
        worm_head_version=max(worm_by_ver) if worm_by_ver else None,
        common_prefix_version=common_prefix,
        first_divergence_version=first_div,
        missing_worm_versions=missing_worm,
        missing_in_producer_versions=missing_in_prod,
        missing_in_worm_versions=missing_in_worm,
        forked_versions=forked,
        producer_tamper_reasons=prod_all_reasons,
        worm_tamper_reasons=worm_all_reasons,
        diffs=diffs,
    )


def _restore_rejections(
    evidence: StreamEvidence,
    report: ReconcileReport | None,
) -> tuple[str, ...]:
    if evidence.is_halted:
        return (f"stream_halted:{evidence.halted_reason or 'stream_halted'}",)
    if evidence.worm_tamper_reasons:
        return evidence.worm_tamper_reasons
    if evidence.missing_worm_versions:
        return tuple(f"missing_worm_checkpoint:v{v}" for v in evidence.missing_worm_versions)
    if not evidence.worm_records_by_version:
        return ()
    if evidence.producer_tamper_reasons:
        return evidence.producer_tamper_reasons
    if report is not None:
        if report.missing_in_worm_versions:
            return tuple(f"producer_extra_version:v{v}" for v in report.missing_in_worm_versions)
        if report.forked_versions:
            return tuple(f"fork_detected:v{v}" for v in report.forked_versions)
    worm_start = min(evidence.worm_records_by_version)
    if worm_start > 1 and (worm_start - 1) not in evidence.producer_docs:
        return (f"missing_pre_worm_prefix:expected_v{worm_start - 1}",)
    return ()


def _replay_rejections(
    evidence: StreamEvidence,
    report: ReconcileReport | None,
    continuation: ChainResetContinuation,
    ahead_versions: Sequence[int],
    pinned_start_version: int | None,
) -> tuple[str, ...]:
    if evidence.is_halted:
        return (f"stream_halted:{evidence.halted_reason or 'stream_halted'}",)
    if evidence.worm_tamper_reasons:
        return evidence.worm_tamper_reasons
    if evidence.missing_worm_versions:
        return tuple(f"missing_worm_checkpoint:v{v}" for v in evidence.missing_worm_versions)
    if evidence.policy_status.tamper_reasons:
        return evidence.policy_status.tamper_reasons
    if continuation.eligible:
        reasons = [
            *evidence.unversioned_producer_reasons,
            *(
                f"v{v}:{r}"
                for v in ahead_versions
                for r in evidence.producer_reasons_by_version.get(v, ())
            ),
        ]
        return tuple(reasons)
    if evidence.producer_tamper_reasons:
        return evidence.producer_tamper_reasons
    if report is not None:
        if report.forked_versions:
            return tuple(f"fork_detected:v{v}" for v in report.forked_versions)
        if report.missing_in_producer_versions:
            return tuple(
                f"rollback_detected:missing_v{v}" for v in report.missing_in_producer_versions
            )
    if (
        (evidence.worm_head_version or 0) == 0
        and pinned_start_version is not None
        and ahead_versions
        and ahead_versions[0] < pinned_start_version
    ):
        return (f"start_version_below_pin:{ahead_versions[0]}<{pinned_start_version}",)
    return ()


def _watermark_target_for(evidence: StreamEvidence) -> WatermarkAnchor | None:
    if (
        evidence.worm_head_version is None
        or evidence.worm_head_version < 1
        or not evidence.worm_head_entry_hash
    ):
        return None
    return WatermarkAnchor(
        version=evidence.worm_head_version,
        entry_hash=evidence.worm_head_entry_hash,
        checkpoint_hash=(
            None if evidence.is_direct_records else evidence.worm_head_checkpoint_hash
        ),
    )


def _check_worm_issues(
    evidence: StreamEvidence,
    *,
    intent: ReconcileIntent,
    watermark: VerificationWatermark | None,
) -> tuple[StreamStatus, Sequence[str]] | None:
    if not (evidence.missing_worm_versions or evidence.worm_tamper_reasons):
        return None
    if (
        intent == "verify"
        and watermark is not None
        and watermark.verified_version in evidence.producer_docs
        and not evidence.producer_reasons_by_version.get(watermark.verified_version)
        and evidence.producer_docs[watermark.verified_version].get("entry_hash")
        != watermark.verified_entry_hash
    ):
        return "fork_detected", (f"fork_detected:v{watermark.verified_version}",)
    if intent == "restore" and evidence.missing_worm_versions:
        return "tampered", [f"missing_worm_checkpoint:v{v}" for v in evidence.missing_worm_versions]
    reasons = list(evidence.worm_tamper_reasons)
    if not reasons:
        reasons = [f"missing_worm_checkpoint:v{v}" for v in evidence.missing_worm_versions]
    return "tampered", reasons


def _evaluate_restore_intent(
    evidence: StreamEvidence,
    report: ReconcileReport,
    *,
    prod_head: int | None,
    worm_head: int,
    ahead_versions: tuple[int, ...],
    restore_rejections: tuple[str, ...],
    fail: Any,
    ok: Any,
) -> StreamDecision:
    if prod_head is not None and prod_head not in evidence.producer_docs:
        return fail("tampered", (f"missing_version:v{prod_head}",))
    if report.status in ("tampered", "fork_detected"):
        return fail(report.status, report.problems)
    if report.recommended_action == "cutover_new_epoch":
        return fail("tampered", ("cutover_new_epoch_required",))
    wm_target = _watermark_target_for(evidence)
    if report.recommended_action == "restore_from_worm":
        if restore_rejections:
            return fail("tampered", restore_rejections)
        return ok(
            "rollback_detected",
            restore_versions=tuple(report.missing_in_producer_versions),
            already_present_versions=tuple(sorted(evidence.producer_docs)),
            wm_target=wm_target,
        )
    if ahead_versions:
        return ok("producer_ahead", wm_target=wm_target)
    if worm_head == 0 and prod_head is None:
        return ok("empty", wm_target=None)
    return ok("in_sync", wm_target=wm_target)


def _evaluate_verify_intent(
    evidence: StreamEvidence,
    report: ReconcileReport | None,
    continuation: ChainResetContinuation,
    *,
    prod_head: int | None,
    worm_head: int,
    ahead_versions: tuple[int, ...],
    pinned_start_version: int | None,
    fail: Any,
    ok: Any,
) -> StreamDecision:
    effective_floor = (
        continuation.start_version
        if (continuation.eligible and continuation.start_version is not None)
        else 1
    )

    if not continuation.eligible:
        if evidence.producer_tamper_reasons:
            return fail("tampered", evidence.producer_tamper_reasons)
        if report is not None and report.forked_versions:
            return fail("fork_detected", [f"fork_detected:v{v}" for v in report.forked_versions])

    if worm_head > 0 and (prod_head is None or prod_head < worm_head):
        return fail(
            "rollback_detected",
            (f"rollback_detected:producer_v{prod_head or 0}_worm_v{worm_head}",),
        )

    if not continuation.eligible and report is not None and report.missing_in_producer_versions:
        return fail(
            "rollback_detected",
            (f"rollback_detected:producer_v{prod_head or 0}_worm_v{worm_head}",),
        )

    if prod_head is not None and prod_head not in evidence.producer_docs:
        return fail("tampered", (f"missing_version:v{prod_head}",))

    for ver in sorted(evidence.worm_hashes):
        if ver < effective_floor:
            continue
        if ver not in evidence.producer_docs:
            return fail(
                "rollback_detected",
                (f"rollback_detected:producer_v{prod_head or 0}_worm_v{worm_head}",),
            )
        if evidence.producer_docs[ver].get("entry_hash") != evidence.worm_hashes[ver]:
            return fail("fork_detected", (f"fork_detected:v{ver}",))

    # 8. Pinned start version check when WORM is empty
    if worm_head == 0 and pinned_start_version is not None and evidence.producer_docs:
        first_ver = min(evidence.producer_docs)
        if first_ver < pinned_start_version:
            return fail(
                "tampered", (f"start_version_below_pin:{first_ver}<{pinned_start_version}",)
            )

    wm_target = _watermark_target_for(evidence)
    if worm_head == 0 and prod_head is None:
        return ok("empty", wm_target=None)
    if ahead_versions:
        return ok("producer_ahead", wm_target=wm_target)
    return ok("in_sync", wm_target=wm_target)


def evaluate_stream(
    evidence: StreamEvidence,
    *,
    intent: ReconcileIntent,
    watermark: VerificationWatermark | None = None,
    pinned_start_version: int | None = None,
) -> StreamDecision:
    """Single pure Reconciliation evaluation ladder shared by inspect, verify, and restore."""
    report = (
        build_forensic_report(evidence)
        if evidence.full_history_loaded or intent == "inspect"
        else None
    )
    continuation = evaluate_chain_reset_continuation(evidence)
    worm_head = evidence.worm_head_version or 0
    prod_head = evidence.producer_head_version
    ahead_versions = tuple(v for v in sorted(evidence.producer_docs) if v > worm_head)
    restore_rejections = _restore_rejections(evidence, report)
    replay_rejections = _replay_rejections(
        evidence, report, continuation, ahead_versions, pinned_start_version
    )

    def _fail(
        status: StreamStatus,
        reasons: Sequence[str],
        *,
        wm_target: WatermarkAnchor | None = None,
    ) -> StreamDecision:
        return StreamDecision(
            report=report,
            status=status,
            can_proceed=False,
            reasons=tuple(reasons),
            continuation=continuation,
            restore_versions=(),
            already_present_versions=(),
            ahead_versions=ahead_versions,
            watermark_target=wm_target,
            restore_rejection_reasons=restore_rejections,
            replay_rejection_reasons=replay_rejections,
        )

    def _ok(
        status: StreamStatus,
        *,
        restore_versions: tuple[int, ...] = (),
        already_present_versions: tuple[int, ...] = (),
        wm_target: WatermarkAnchor | None = None,
    ) -> StreamDecision:
        return StreamDecision(
            report=report,
            status=status,
            can_proceed=True,
            reasons=(),
            continuation=continuation,
            restore_versions=restore_versions,
            already_present_versions=already_present_versions,
            ahead_versions=ahead_versions,
            watermark_target=wm_target,
            restore_rejection_reasons=restore_rejections,
            replay_rejection_reasons=replay_rejections,
        )

    if intent == "inspect":
        inspected = cast(ReconcileReport, report)
        return StreamDecision(
            report=inspected,
            status=inspected.status,
            can_proceed=inspected.ok,
            reasons=tuple(inspected.problems),
            continuation=continuation,
            restore_versions=tuple(inspected.missing_in_producer_versions),
            already_present_versions=tuple(sorted(evidence.producer_docs)),
            ahead_versions=ahead_versions,
            watermark_target=None,
            restore_rejection_reasons=restore_rejections,
            replay_rejection_reasons=replay_rejections,
        )

    # 1. Corrupted producer head
    if evidence.producer_head_corrupted:
        return _fail("tampered", ("corrupted_head",))

    # 2. Halt Marker
    if evidence.is_halted:
        return _fail("halted", (evidence.halted_reason or "stream_halted",))

    # 3. Missing WORM versions or WORM tamper (check DB-vs-watermark anchor fork first
    #    in incremental verify so a forged watermark reports fork_detected:vN cleanly).
    worm_issue = _check_worm_issues(evidence, intent=intent, watermark=watermark)
    if worm_issue is not None:
        return _fail(*worm_issue)

    # 4. Verification Watermark check (enforced uniformly in verify and restore)
    if watermark is not None:
        wm_check = verify_against_watermark(
            watermark,
            worm_head_version=evidence.worm_head_version,
            producer_head_version=prod_head,
            anchor=evidence.watermark_anchor,
            is_direct_records=evidence.is_direct_records,
            require_producer_at_watermark=(intent == "verify"),
        )
        if not wm_check.ok and wm_check.issue_kind is not None:
            return _fail(wm_check.issue_kind, wm_check.reasons)

    # 5. Chain Reset Seal policy tamper
    if evidence.policy_status.tamper_reasons:
        return _fail("tampered", evidence.policy_status.tamper_reasons)

    # 6. Restore path: strictly fail-closed on pre-reset tampering, forks, extra versions
    if intent == "restore":
        return _evaluate_restore_intent(
            evidence,
            cast(ReconcileReport, report),
            prod_head=prod_head,
            worm_head=worm_head,
            ahead_versions=ahead_versions,
            restore_rejections=restore_rejections,
            fail=_fail,
            ok=_ok,
        )

    # 7. Verify path: tamper, fork, and rollback (superseded iff continuation.eligible)
    return _evaluate_verify_intent(
        evidence,
        report,
        continuation,
        prod_head=prod_head,
        worm_head=worm_head,
        ahead_versions=ahead_versions,
        pinned_start_version=pinned_start_version,
        fail=_fail,
        ok=_ok,
    )
