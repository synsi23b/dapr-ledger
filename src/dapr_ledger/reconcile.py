from __future__ import annotations

import asyncio
import json
import math
import os
import sys
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from itertools import pairwise
from typing import Any, Literal

from pydantic import BaseModel, Field

from dapr_ledger._internal import normalize_timestamp, utc_now_iso
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.errors import ConcurrentWriteError, LedgerTamperedError, StorageUnavailableError
from dapr_ledger.ledger import Ledger
from dapr_ledger.models import (
    CheckpointRecord,
    LedgerEntryAppendedEvent,
    SecurityIncident,
    StreamCursor,
    validate_identifier,
)
from dapr_ledger.outbox import stored_entry_to_event
from dapr_ledger.policy import ProducerChainResetInspector
from dapr_ledger.publisher import EventPublisher
from dapr_ledger.reconcile_io import (
    ReconcileGateConfig,
    open_gate_resources,
    open_watermark_store,
)
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import (
    LedgerStorage,
    StoredEntry,
    checkpoint_to_stored_entry,
    extract_stored_head,
    inspect_stored_entry,
    iter_chain_reset_candidates,
    stored_entry_to_dict,
)
from dapr_ledger.storage import WormLedgerReader as WormLedgerReader
from dapr_ledger.storage import WormStreamReader as WormStreamReader
from dapr_ledger.verification import verify_chain
from dapr_ledger.watermark import VerificationWatermark, WatermarkStore
from dapr_ledger.worm import OfflineWormReader, verify_stream_checkpoints
from dapr_ledger.worm_publisher import (
    AzureBlobWormReader,
    DaprStateWormReader,
    InMemoryWormPublisher,
)
from dapr_ledger.worm_state import resolve_worm_stream, synthesize_cursor

_MAX_WORM_CHECKPOINT_PROBES = 10_000

_DiffStatus = Literal[
    "match",
    "missing_in_producer",
    "missing_in_worm",
    "hash_mismatch",
    "producer_corrupted",
    "worm_corrupted",
]
_GateStatus = Literal[
    "in_sync",
    "producer_ahead",
    "rollback_detected",
    "fork_detected",
    "tampered",
    "halted",
    "restored",
    "empty",
]
_Classification = Literal[
    "in_sync", "producer_ahead", "rollback_detected", "fork_detected", "tampered", "empty"
]
_Action = Literal[
    "none",
    "retry_unpublished",
    "restore_from_worm",
    "cutover_new_epoch",
    "manual_investigation",
]


class VersionDiff(BaseModel):
    """Version-level comparison between producer storage and WORM checkpoints."""

    version: int
    status: _DiffStatus
    producer_entry_hash: str | None = None
    worm_entry_hash: str | None = None
    detail: str | None = None


class ReconcileReport(BaseModel):
    """Forensic diff report comparing producer ledger state against WORM checkpoints."""

    app_id: str
    ledger_id: str
    stream_key: str
    classification: _Classification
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
    recommended_action: _Action = "none"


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
    status: _GateStatus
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


def _outcome(
    stream_key: str,
    status: _GateStatus,
    ok: bool,
    *,
    prod: int | None = None,
    worm: int | None = None,
    replayed: list[int] | None = None,
    restored: list[int] | None = None,
    reasons: list[str] | None = None,
) -> StreamGateOutcome:
    return StreamGateOutcome(
        stream_key=stream_key,
        status=status,
        ok=ok,
        producer_head_version=prod,
        worm_head_version=worm,
        replayed_versions=replayed or [],
        restored_versions=restored or [],
        reasons=reasons or [],
    )


def _index_producer_docs(
    docs: Sequence[StoredEntry],
    chain_results: Sequence[Any],
) -> tuple[dict[int, dict[str, Any]], dict[int, list[str]], list[str], tuple[str, ...]]:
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
    return by_ver, reasons_by_ver, all_reasons, tuple(unversioned)


def _check_ahead_policy(
    *,
    ahead: Sequence[int],
    prod_by_ver: Mapping[int, Mapping[str, Any]],
    fail_on_ahead: bool,
    max_ahead_age_seconds: float | None,
    now_fn: Callable[[], datetime],
) -> tuple[bool, list[str]]:
    if not ahead:
        return True, []
    if fail_on_ahead:
        return False, [f"producer_ahead:v{ahead[0]}..v{ahead[-1]}"]
    if max_ahead_age_seconds is not None:
        raw_ts = prod_by_ver.get(ahead[0], {}).get("timestamp")
        try:
            iso = normalize_timestamp(raw_ts).replace("Z", "+00:00")
            entry_dt = datetime.fromisoformat(iso)
        except (TypeError, ValueError):
            return False, [f"producer_ahead_invalid_timestamp:v{ahead[0]}"]
        age = (now_fn() - entry_dt).total_seconds()
        if age > max_ahead_age_seconds:
            return False, [f"producer_ahead_stale:v{ahead[0]}:age_{int(age)}s"]
    return True, []


def _classify_report(
    *,
    worm_reasons: Sequence[str],
    prod_reasons: Sequence[str],
    forked: Sequence[int],
    missing_in_prod: Sequence[int],
    missing_in_worm: Sequence[int],
    diffs: Sequence[VersionDiff],
    is_halted: bool,
    has_missing_prefix: bool,
) -> tuple[_Classification, _Action]:
    if worm_reasons or prod_reasons:
        return "tampered", "manual_investigation"
    if forked:
        return "fork_detected", "cutover_new_epoch"
    if missing_in_prod:
        return "rollback_detected", (
            "cutover_new_epoch"
            if missing_in_worm or is_halted or has_missing_prefix
            else "restore_from_worm"
        )
    if missing_in_worm:
        return "producer_ahead", ("cutover_new_epoch" if is_halted else "retry_unpublished")
    if not diffs:
        return "empty", "none"
    return "in_sync", ("cutover_new_epoch" if is_halted else "none")


@dataclass(frozen=True, slots=True)
class StreamReconciliation:
    """Verified reconciliation snapshot supporting restore, replay, and Epoch Cutover."""

    report: ReconcileReport
    worm_records: tuple[CheckpointRecord, ...]
    missing_worm_versions: tuple[int, ...]
    cursor: StreamCursor | None
    halt_incident: SecurityIncident | None
    _reconciler: Reconciler
    _worm_by_ver: dict[int, CheckpointRecord]
    _prod_by_ver: dict[int, dict[str, Any]]
    _prod_reasons_by_ver: dict[int, list[str]]
    _prod_is_reset: dict[int, bool]
    _unversioned_prod_reasons: tuple[str, ...]
    _policy_reasons: tuple[str, ...]
    _can_reset_ahead: bool

    def _require_unhalted_clean_worm(self) -> None:
        sk = self.report.stream_key
        if self.report.cursor_status == "halted":
            reason = self.report.halted_reason or "stream_halted"
            raise LedgerTamperedError(sk, [f"stream_halted:{reason}"])
        if self.report.worm_tamper_reasons:
            raise LedgerTamperedError(sk, list(self.report.worm_tamper_reasons))

    async def restore(self, *, dry_run: bool = False) -> RestoreResult:
        """Restore missing rolled-back entries using the already-verified WORM snapshot."""
        self._require_unhalted_clean_worm()
        sk = self.report.stream_key
        lid = self.report.ledger_id
        if not self._worm_by_ver:
            return RestoreResult(
                stream_key=sk,
                restored_versions=[],
                already_present_versions=[],
                new_head_version=None,
                dry_run=dry_run,
            )
        if self.report.producer_tamper_reasons:
            raise LedgerTamperedError(sk, list(self.report.producer_tamper_reasons))
        if self.report.missing_in_worm_versions:
            raise LedgerTamperedError(
                sk, [f"producer_extra_version:v{v}" for v in self.report.missing_in_worm_versions]
            )
        if self.report.forked_versions:
            raise LedgerTamperedError(
                sk, [f"fork_detected:v{v}" for v in self.report.forked_versions]
            )
        worm_start_ver = min(self._worm_by_ver)
        if worm_start_ver > 1 and (worm_start_ver - 1) not in self._prod_by_ver:
            raise LedgerTamperedError(
                sk, [f"missing_pre_worm_prefix:expected_v{worm_start_ver - 1}"]
            )

        already_present = sorted(self._prod_by_ver)
        to_restore = [ver for ver in sorted(self._worm_by_ver) if ver not in self._prod_by_ver]
        storage = self._reconciler._producer_storage
        if not dry_run:
            unpublished_docs = await storage.list_unpublished(lid, stream_keys=[sk])
            unpublished_vers = {
                v
                for raw in unpublished_docs
                if (v := inspect_stored_entry(raw).version) is not None
            }
            already_to_mark = [
                v for v in already_present if v in self._worm_by_ver and v in unpublished_vers
            ]
            if already_to_mark:
                await storage.mark_published(lid, sk, already_to_mark)
            for ver in to_restore:
                cp = self._worm_by_ver[ver]
                try:
                    await storage.append_entry(lid, checkpoint_to_stored_entry(cp))
                except ConcurrentWriteError as exc:
                    existing = await storage.get_history(
                        lid, sk, min_version=ver, max_version=ver, limit=1
                    )
                    if (
                        not existing
                        or inspect_stored_entry(existing[0]).entry_hash != cp.entry_hash
                    ):
                        raise LedgerTamperedError(sk, [f"fork_detected:v{ver}"]) from exc
                await storage.mark_published(lid, sk, ver)
        return RestoreResult(
            stream_key=sk,
            restored_versions=to_restore,
            already_present_versions=already_present,
            new_head_version=max(self._worm_by_ver),
            dry_run=dry_run,
        )

    async def replay_ahead(self, *, dry_run: bool = False) -> list[int]:
        """Re-publish verified producer entries beyond WORM head to Dapr Pub/Sub."""
        self._require_unhalted_clean_worm()
        rep = self.report
        sk = rep.stream_key
        if self._policy_reasons:
            raise LedgerTamperedError(sk, list(self._policy_reasons))
        after_ver = rep.worm_head_version or 0
        ahead = [ver for ver in sorted(self._prod_by_ver) if ver > after_ver]
        reset_at_next = (
            after_ver >= 1
            and self._can_reset_ahead
            and self._prod_is_reset.get(after_ver + 1, False)
        )
        if reset_at_next:
            reasons = [
                *self._unversioned_prod_reasons,
                *(f"v{v}:{r}" for v in ahead for r in self._prod_reasons_by_ver.get(v, ())),
            ]
            if reasons:
                raise LedgerTamperedError(sk, reasons)
        else:
            if rep.producer_tamper_reasons:
                raise LedgerTamperedError(sk, list(rep.producer_tamper_reasons))
            if rep.forked_versions:
                raise LedgerTamperedError(sk, [f"fork_detected:v{v}" for v in rep.forked_versions])
            if rep.missing_in_producer_versions:
                raise LedgerTamperedError(
                    sk,
                    [f"rollback_detected:missing_v{v}" for v in rep.missing_in_producer_versions],
                )
            policy = self._reconciler._policy
            if after_ver == 0 and policy is not None and ahead:
                pinned = policy.expected_start_version(rep.app_id, rep.ledger_id, sk)
                if pinned is not None and ahead[0] < pinned:
                    raise LedgerTamperedError(sk, [f"start_version_below_pin:{ahead[0]}<{pinned}"])
        if not dry_run:
            await self._reconciler._publish_entries(rep.ledger_id, sk, self._prod_by_ver, ahead)
        return ahead

    async def cutover(
        self,
        *,
        ledger: Ledger[Any],
        new_stream_key: str,
        actor: str,
        notes: str,
        extra_payload: dict[str, Any] | None = None,
    ) -> EpochCutoverResult:
        """Cut over to a fresh epoch Stream anchored to the last verified WORM Checkpoint."""
        rep = self.report
        sk = rep.stream_key
        new_clean = validate_identifier(new_stream_key, field_name="stream_key")
        if sk == new_clean:
            raise ValueError("new_stream_key must differ from old_stream_key")
        if not self._worm_by_ver:
            raise ValueError("worm_checkpoints must not be empty for epoch cutover")
        if ledger.app_id != rep.app_id or ledger.ledger_id != rep.ledger_id:
            raise ValueError(
                f"Ledger ({ledger.app_id}/{ledger.ledger_id}) does not match "
                f"reconciliation ({rep.app_id}/{rep.ledger_id})"
            )
        if await ledger.get_latest_unverified(new_clean) is not None:
            raise ValueError(f"Target epoch stream {new_clean!r} already exists")
        if rep.worm_tamper_reasons:
            raise LedgerTamperedError(sk, list(rep.worm_tamper_reasons))
        if self._reconciler._allowed_key_ids is None and ledger.allowed_key_ids is not None:
            disallowed = [
                f"v{v}:key_id_not_allowed"
                for v, rec in sorted(self._worm_by_ver.items())
                if rec.key_id not in ledger.allowed_key_ids
            ]
            if disallowed:
                raise LedgerTamperedError(sk, disallowed)

        anchor = self._worm_by_ver[max(self._worm_by_ver)]
        halt = self.halt_incident
        payload: dict[str, Any] = dict(extra_payload) if extra_payload else {}
        payload["epoch_cutover"] = {
            "previous_stream_key": sk,
            "anchored_version": anchor.entry.version,
            "anchored_entry_hash": anchor.entry_hash,
            "anchored_checkpoint_hash": anchor.checkpoint_hash,
            "halt_incident_id": halt.incident_id if halt is not None else None,
            "halted_reason": halt.reason if halt is not None else None,
        }
        _, validated_dict = ledger.validate_payload(payload)
        if validated_dict.get("epoch_cutover") != payload["epoch_cutover"]:
            raise ValueError(
                "Ledger schema must retain 'epoch_cutover' metadata on epoch cutover genesis"
            )
        genesis = await ledger.append(
            payload, actor=actor, notes=notes, stream_key=new_clean, require_empty=True
        )
        await ledger.flush(stream_keys=[new_clean])
        return EpochCutoverResult(
            old_stream_key=sk,
            new_stream_key=new_clean,
            anchored_from_version=anchor.entry.version,
            anchored_from_entry_hash=anchor.entry_hash,
            anchored_from_checkpoint_hash=anchor.checkpoint_hash,
            genesis_version=genesis.version,
            genesis_entry_hash=genesis.entry_hash,
        )


class Reconciler:
    """Stateful reconciler performing single-pass inspection and pre-start gating."""

    def __init__(
        self,
        *,
        app_id: str,
        producer_storage: LedgerStorage,
        key_resolver: KeyResolver,
        worm_reader: WormStreamReader | None = None,
        publisher: EventPublisher | None = None,
        topic_name: str = "ledger-entries",
        allowed_key_ids: Collection[str] | None = None,
        policy: AllowlistPolicy | None = None,
        watermark_store: WatermarkStore | None = None,
    ) -> None:
        self._app_id = validate_identifier(app_id, field_name="app_id")
        self._producer_storage = producer_storage
        self._key_resolver = key_resolver
        self._worm_reader = worm_reader
        self._publisher = publisher
        self._topic_name = topic_name
        self._allowed_key_ids = frozenset(allowed_key_ids) if allowed_key_ids is not None else None
        self._policy = policy
        self._watermark_store = watermark_store
        self._policy_inspector = ProducerChainResetInspector(
            producer_storage,
            app_id=self._app_id,
            key_resolver=key_resolver,
            allowed_key_ids=self._allowed_key_ids,
            allowlist=policy,
        )

    async def _publish_entries(
        self,
        ledger_id: str,
        stream_key: str,
        docs_by_ver: Mapping[int, dict[str, Any]],
        versions: Sequence[int],
    ) -> None:
        if self._publisher is None:
            return
        for ver in versions:
            await self._publisher.publish(self._topic_name, stored_entry_to_event(docs_by_ver[ver]))
            await self._producer_storage.mark_published(ledger_id, stream_key, ver)

    async def _verify_producer_entries(
        self,
        ledger_id: str,
        stream_key: str,
        docs: Sequence[StoredEntry],
        *,
        allow_chain_reset: bool | Collection[int],
        start_version: int = 1,
    ) -> tuple[dict[int, dict[str, Any]], dict[int, list[str]], list[str], tuple[str, ...]]:
        results = await verify_chain(
            docs,
            key_resolver=self._key_resolver,
            expected_app_id=self._app_id,
            expected_ledger_id=ledger_id,
            expected_stream_key=stream_key,
            expected_start_version=start_version,
            allowed_key_ids=self._allowed_key_ids,
            allow_chain_reset=allow_chain_reset,
        )
        by_ver, reasons_by_ver, all_reasons, unversioned = _index_producer_docs(docs, results)
        if self._policy is not None:
            for ver, doc in sorted(by_ver.items()):
                decision = self._policy.is_authorized(
                    self._app_id, ledger_id, str(doc.get("key_id", ""))
                )
                if not decision:
                    reason = decision.detail or "unauthorized_producer"
                    reasons_by_ver.setdefault(ver, []).append(reason)
                    all_reasons.append(f"v{ver}:{reason}")
        return by_ver, reasons_by_ver, all_reasons, unversioned

    async def _load_worm(
        self,
        reader: WormStreamReader,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Sequence[int] | None = None,
    ) -> tuple[
        list[CheckpointRecord | LedgerEntryAppendedEvent],
        StreamCursor | None,
        SecurityIncident | None,
        list[int],
    ]:
        sid = self._app_id, ledger_id, stream_key
        if isinstance(reader, (DaprStateWormReader, InMemoryWormPublisher)):
            pinned = self._policy.expected_start_version(*sid) if self._policy is not None else None
            probes = [1, *(probe_versions or ())]
            if pinned is not None:
                probes.append(pinned)
            events, missing_list = await reader.load_stream_events(*sid, probe_versions=probes)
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
            return list(events), cursor, None, missing_list
        if isinstance(reader, AzureBlobWormReader):
            halt = await reader.get_halt(*sid)
            records = await reader.load_stream_records(*sid)
            return records, None, halt, []
        cursor, _ = await reader.get_cursor(*sid)
        halt = await reader.get_halt(*sid)
        if isinstance(reader, OfflineWormReader):
            records = await reader.get_stream_records(*sid)
            versions = sorted(rec.entry.version for rec in records)
            # Keep one missing-version marker per gap for callers that check this field.
            missing_starts = [a + 1 for a, b in pairwise(versions) if b > a + 1]
            if (
                records
                and isinstance(records[0], CheckpointRecord)
                and (
                    start := min(
                        r.start_version for r in records if isinstance(r, CheckpointRecord)
                    )
                )
                < versions[0]
            ):
                missing_starts.insert(0, start)
            return records, cursor, halt, missing_starts

        fetched: dict[int, CheckpointRecord] = {}
        missing: set[int] = set()
        start_ver: int | None = None
        end_ver = 0
        probes_left = _MAX_WORM_CHECKPOINT_PROBES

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
            rec = await reader.get_checkpoint(*sid, ver)
            if rec is not None:
                e = rec.entry
                if (e.app_id, e.ledger_id, e.stream_key, e.version) != (*sid, ver):
                    raise StorageUnavailableError("WORM checkpoint identity does not match request")
                fetched[ver] = rec
            return rec

        def _adopt(rec: CheckpointRecord) -> None:
            nonlocal start_ver, end_ver
            e = rec.entry
            record_sid = e.app_id, e.ledger_id, e.stream_key
            if record_sid != sid or not 1 <= rec.start_version <= e.version:
                raise StorageUnavailableError("Invalid WORM checkpoint bounds or stream identity")
            rec_start = rec.start_version
            start_ver = rec_start if start_ver is None else min(start_ver, rec_start)
            end_ver = max(end_ver, rec.entry.version)

        latest = await reader.get_latest_checkpoint(*sid)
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
        candidates = [1]
        if self._policy is not None:
            pinned = self._policy.expected_start_version(self._app_id, ledger_id, stream_key)
            if pinned is not None and pinned > 1:
                candidates.append(pinned)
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
        if halt is None and cursor is not None and cursor.status == "halted":
            cursor = (
                synthesize_cursor(
                    app_id=self._app_id,
                    ledger_id=ledger_id,
                    stream_key=stream_key,
                    tip=fetched[max(fetched)],
                )
                if fetched
                else None
            )
        return (
            sorted(fetched.values(), key=lambda r: r.entry.version),
            cursor,
            halt,
            sorted(missing),
        )

    async def _inspect_loaded(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        records: Sequence[CheckpointRecord | LedgerEntryAppendedEvent],
        cursor: StreamCursor | None,
        halt_incident: SecurityIncident | None,
        missing_worm: Sequence[int],
        policy_inspector: ProducerChainResetInspector | None = None,
    ) -> StreamReconciliation:
        worm_check = await verify_stream_checkpoints(
            records,
            app_id=self._app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            key_resolver=self._key_resolver,
            allowed_key_ids=self._allowed_key_ids,
            policy=self._policy,
        )
        worm_by_ver = worm_check.records_by_version
        worm_all_reasons = list(worm_check.all_reasons)
        worm_reasons_by_ver = {k: list(v) for k, v in worm_check.reasons_by_version.items()}
        for ver in missing_worm:
            worm_reasons_by_ver.setdefault(ver, []).append("missing_worm_checkpoint")
            worm_all_reasons.append(f"missing_worm_checkpoint:v{ver}")

        pol = await (policy_inspector or self._policy_inspector).inspect(ledger_id)
        can_reset_ahead, policy_reasons = pol.allows_chain_reset, pol.tamper_reasons
        producer_docs = await self._producer_storage.get_history(ledger_id, stream_key)
        max_worm_ver = max(worm_by_ver, default=1)
        prod_resets = {ver for ver, rec in worm_by_ver.items() if rec.chain_reset}
        prod_is_reset: dict[int, bool] = {}
        for raw_doc in producer_docs:
            meta = inspect_stored_entry(raw_doc)
            if meta.version is not None:
                if meta.is_chain_reset():
                    prod_is_reset[meta.version] = True
                if can_reset_ahead and meta.version > max_worm_ver:
                    prod_resets.add(meta.version)

        (
            prod_by_ver,
            prod_reasons_by_ver,
            prod_all_reasons,
            unversioned,
        ) = await self._verify_producer_entries(
            ledger_id, stream_key, producer_docs, allow_chain_reset=prod_resets
        )
        if policy_reasons:
            prod_all_reasons = [*policy_reasons, *prod_all_reasons]

        worm_start = min(worm_by_ver) if worm_by_ver else None
        prefix_hash = (
            worm_by_ver[worm_start].entry.prev_hash
            if worm_start is not None and worm_start > 1 and not worm_reasons_by_ver.get(worm_start)
            else None
        )
        diffs: list[VersionDiff] = []
        missing_in_prod: list[int] = []
        missing_in_worm: list[int] = []
        forked: list[int] = []
        for ver in sorted(set(prod_by_ver) | set(worm_by_ver) | set(missing_worm)):
            p_doc, w_rec = prod_by_ver.get(ver), worm_by_ver.get(ver)
            p_hash = str(p_doc.get("entry_hash")) if p_doc is not None else None
            w_hash = w_rec.entry_hash if w_rec is not None else None
            p_bad, w_bad = prod_reasons_by_ver.get(ver), worm_reasons_by_ver.get(ver)
            status: _DiffStatus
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

        common_prefix = 0
        first_div: int | None = None
        for d in diffs:
            if d.status == "match" and first_div is None:
                common_prefix = d.version
            elif first_div is None:
                first_div = d.version

        is_halted = halt_incident is not None or (cursor is not None and cursor.status == "halted")
        classification, action = _classify_report(
            worm_reasons=worm_all_reasons,
            prod_reasons=prod_all_reasons,
            forked=forked,
            missing_in_prod=missing_in_prod,
            missing_in_worm=missing_in_worm,
            diffs=diffs,
            is_halted=is_halted,
            has_missing_prefix=(
                worm_start is not None and worm_start > 1 and (worm_start - 1) not in prod_by_ver
            ),
        )
        report = ReconcileReport(
            app_id=self._app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            classification=classification,
            cursor_status=(
                "halted"
                if halt_incident is not None
                else (cursor.status if cursor is not None else None)
            ),
            halted_reason=(
                halt_incident.reason
                if halt_incident is not None
                else (cursor.halted_reason if cursor is not None else None)
            ),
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
        return StreamReconciliation(
            report=report,
            worm_records=tuple(worm_by_ver[v] for v in sorted(worm_by_ver)),
            missing_worm_versions=tuple(missing_worm),
            cursor=cursor,
            halt_incident=halt_incident,
            _reconciler=self,
            _worm_by_ver=worm_by_ver,
            _prod_by_ver=prod_by_ver,
            _prod_reasons_by_ver=prod_reasons_by_ver,
            _prod_is_reset=prod_is_reset,
            _unversioned_prod_reasons=unversioned,
            _policy_reasons=policy_reasons,
            _can_reset_ahead=can_reset_ahead,
        )

    async def inspect(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        worm_checkpoints: Sequence[CheckpointRecord] | None = None,
        cursor: StreamCursor | None = None,
        halt_incident: SecurityIncident | None = None,
    ) -> StreamReconciliation:
        """Load and verify one Stream against WORM Checkpoints in a single pass."""
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_clean = validate_identifier(stream_key, field_name="stream_key")
        if worm_checkpoints is None:
            if self._worm_reader is None:
                raise ValueError("inspect requires worm_reader or explicit worm_checkpoints")
            records, cursor, halt_incident, missing_worm = await self._load_worm(
                self._worm_reader, ledger_clean, stream_clean
            )
        else:
            records, missing_worm = list(worm_checkpoints), []
        return await self._inspect_loaded(
            ledger_clean,
            stream_clean,
            records=records,
            cursor=cursor,
            halt_incident=halt_incident,
            missing_worm=missing_worm,
        )

    async def _verify_producer_slice(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        worm_reader: WormStreamReader,
        worm_ver: int,
        can_reset_ahead: bool,
        start_version: int = 1,
        max_version: int | None = None,
        allow_reset_at_next: bool = False,
    ) -> tuple[dict[int, dict[str, Any]], list[str], bool]:
        docs = await self._producer_storage.get_history(
            ledger_id, stream_key, min_version=start_version, max_version=max_version
        )
        if not docs:
            return {}, [], False
        reset_at_next = (
            allow_reset_at_next
            and can_reset_ahead
            and worm_ver >= 1
            and any(
                (m := inspect_stored_entry(raw)).version == worm_ver + 1 and m.is_chain_reset()
                for raw in docs
            )
        )
        reset_versions: set[int] = set()
        if reset_at_next:
            docs = [
                d
                for d in docs
                if (v := inspect_stored_entry(d).version) is not None and v > worm_ver
            ]
            start_version = worm_ver + 1
        else:
            for idx, ver, meta in iter_chain_reset_candidates(docs, min_version=2):
                if worm_ver > 0 and ver > worm_ver:
                    continue
                cp = await worm_reader.get_checkpoint(self._app_id, ledger_id, stream_key, ver)
                if cp is not None and cp.chain_reset and cp.entry_hash == meta.entry_hash:
                    docs = docs[idx:]
                    start_version = ver
                    reset_versions.add(ver)
                    break
        allow_reset = (
            reset_versions
            | {
                v
                for d in docs
                if (v := inspect_stored_entry(d).version) is not None and v > worm_ver
            }
            if can_reset_ahead
            else reset_versions
        )
        prod_by_ver, _, all_reasons, _ = await self._verify_producer_entries(
            ledger_id,
            stream_key,
            docs,
            allow_chain_reset=allow_reset,
            start_version=start_version,
        )
        return prod_by_ver, all_reasons, reset_at_next

    async def _persist_watermark(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        verified_version: int,
        verified_entry_hash: str,
        verified_checkpoint_hash: str | None,
        dry_run: bool,
    ) -> None:
        if self._watermark_store is None or dry_run or verified_version < 1:
            return
        await self._watermark_store.put_watermark(
            VerificationWatermark(
                app_id=self._app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                verified_version=verified_version,
                verified_entry_hash=verified_entry_hash,
                verified_at=utc_now_iso(),
                verified_checkpoint_hash=verified_checkpoint_hash,
            )
        )

    async def _check_fast_path_watermark(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        watermark: VerificationWatermark | None,
        worm_reader: WormStreamReader,
        cursor: StreamCursor | None,
        prod_ver: int | None,
        worm_ver: int,
    ) -> StreamGateOutcome | None:
        if watermark is None:
            return None
        wm_ver = watermark.verified_version
        if cursor is None or worm_ver < wm_ver or (prod_ver or 0) < wm_ver:
            return _outcome(
                stream_key,
                "rollback_detected",
                False,
                prod=prod_ver,
                worm=worm_ver or None,
                reasons=[f"rollback_detected:watermark_v{wm_ver}"],
            )
        if worm_ver == wm_ver:
            if cursor.last_entry_hash != watermark.verified_entry_hash or (
                watermark.verified_checkpoint_hash is not None
                and cursor.last_checkpoint_hash != watermark.verified_checkpoint_hash
            ):
                return _outcome(
                    stream_key,
                    "fork_detected",
                    False,
                    prod=prod_ver,
                    worm=worm_ver,
                    reasons=[f"fork_detected:v{wm_ver}"],
                )
            return None
        wm_cp = await worm_reader.get_checkpoint(self._app_id, ledger_id, stream_key, wm_ver)
        if wm_cp is None:
            return _outcome(
                stream_key,
                "tampered",
                False,
                prod=prod_ver,
                worm=worm_ver,
                reasons=[f"missing_worm_checkpoint:v{wm_ver}"],
            )
        if wm_cp.entry_hash != watermark.verified_entry_hash or (
            watermark.verified_checkpoint_hash is not None
            and wm_cp.checkpoint_hash != watermark.verified_checkpoint_hash
        ):
            return _outcome(
                stream_key,
                "fork_detected",
                False,
                prod=prod_ver,
                worm=worm_ver,
                reasons=[f"fork_detected:v{wm_ver}"],
            )
        return None

    async def _verify_stream_incremental(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        watermark: VerificationWatermark,
        worm_reader: Any,
        policy_inspector: ProducerChainResetInspector,
        replay_ahead: bool,
        dry_run: bool,
        fail_on_ahead: bool,
        max_ahead_age_seconds: float | None,
        clock: Callable[[], datetime],
    ) -> StreamGateOutcome:
        sid = (self._app_id, ledger_id, stream_key)
        wm_ver = watermark.verified_version
        halt = await worm_reader.get_halt(*sid)
        if halt is not None and halt.halted:
            return _outcome(
                stream_key, "halted", False, worm=halt.version or wm_ver, reasons=[halt.reason]
            )
        latest_raw = await self._producer_storage.get_latest(ledger_id, stream_key)
        try:
            prod_head = extract_stored_head(latest_raw)
        except (KeyError, TypeError, ValueError):
            return _outcome(stream_key, "tampered", False, worm=wm_ver, reasons=["corrupted_head"])
        prod_ver = prod_head[0] if prod_head is not None else None
        prod_hash = prod_head[1] if prod_head is not None else None
        if prod_ver is None or prod_ver < wm_ver:
            return _outcome(
                stream_key,
                "rollback_detected",
                False,
                prod=prod_ver,
                worm=wm_ver,
                reasons=[f"rollback_detected:producer_v{prod_ver or 0}_watermark_v{wm_ver}"],
            )
        if prod_ver == wm_ver and prod_hash != watermark.verified_entry_hash:
            return _outcome(
                stream_key,
                "fork_detected",
                False,
                prod=prod_ver,
                worm=wm_ver,
                reasons=[f"fork_detected:v{wm_ver}"],
            )
        pol = await policy_inspector.inspect(ledger_id)
        if pol.tamper_reasons:
            return _outcome(
                stream_key,
                "tampered",
                False,
                prod=prod_ver,
                worm=wm_ver,
                reasons=list(pol.tamper_reasons),
            )
        if prod_ver == wm_ver:
            prod_by_ver, _, reasons, _ = await self._verify_producer_entries(
                ledger_id,
                stream_key,
                [latest_raw] if latest_raw is not None else [],
                allow_chain_reset=False,
                start_version=wm_ver,
            )
            if reasons or wm_ver not in prod_by_ver:
                return _outcome(
                    stream_key,
                    "tampered",
                    False,
                    prod=prod_ver,
                    worm=wm_ver,
                    reasons=reasons or [f"missing_version:v{wm_ver}"],
                )
            tail_records, missing_worm = await worm_reader.load_stream_tail(
                *sid, after_version=wm_ver, through_version=wm_ver
            )
            if tail_records or missing_worm:
                worm_ver = max((r.entry.version for r in tail_records), default=wm_ver)
                return _outcome(
                    stream_key,
                    "rollback_detected",
                    False,
                    prod=wm_ver,
                    worm=worm_ver,
                    reasons=[f"rollback_detected:producer_v{wm_ver}_worm_v{worm_ver}"],
                )
            return _outcome(stream_key, "in_sync", True, prod=wm_ver, worm=wm_ver)

        docs = await self._producer_storage.get_history(ledger_id, stream_key, min_version=wm_ver)
        allow_reset = (
            {v for d in docs if (v := inspect_stored_entry(d).version) is not None and v > wm_ver}
            if pol.allows_chain_reset
            else set()
        )
        prod_by_ver, _, reasons, _ = await self._verify_producer_entries(
            ledger_id,
            stream_key,
            docs,
            allow_chain_reset=allow_reset,
            start_version=wm_ver,
        )
        if reasons or wm_ver not in prod_by_ver or prod_ver not in prod_by_ver:
            return _outcome(
                stream_key,
                "tampered",
                False,
                prod=prod_ver,
                worm=wm_ver,
                reasons=reasons or [f"missing_version:v{wm_ver}"],
            )
        if prod_by_ver[wm_ver].get("entry_hash") != watermark.verified_entry_hash:
            return _outcome(
                stream_key,
                "fork_detected",
                False,
                prod=prod_ver,
                worm=wm_ver,
                reasons=[f"fork_detected:v{wm_ver}"],
            )
        tail_records, missing_worm = await worm_reader.load_stream_tail(
            *sid, after_version=wm_ver, through_version=prod_ver
        )
        worm_check = await verify_stream_checkpoints(
            tail_records,
            app_id=self._app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            key_resolver=self._key_resolver,
            allowed_key_ids=self._allowed_key_ids,
            policy=self._policy,
            anchor=(wm_ver, watermark.verified_entry_hash, watermark.verified_checkpoint_hash),
        )
        if missing_worm or worm_check.all_reasons:
            w_reasons = [
                *(f"missing_worm_checkpoint:v{v}" for v in missing_worm),
                *worm_check.all_reasons,
            ]
            return _outcome(
                stream_key,
                "tampered",
                False,
                prod=prod_ver,
                worm=worm_check.report.last_version,
                reasons=w_reasons,
            )
        worm_by_ver = worm_check.records_by_version
        for ver in sorted(worm_by_ver):
            if ver > prod_ver or ver not in prod_by_ver:
                return _outcome(
                    stream_key,
                    "rollback_detected",
                    False,
                    prod=prod_ver,
                    worm=max(worm_by_ver),
                    reasons=[f"rollback_detected:producer_v{prod_ver}_worm_v{max(worm_by_ver)}"],
                )
            if prod_by_ver[ver].get("entry_hash") != worm_by_ver[ver].entry_hash:
                return _outcome(
                    stream_key,
                    "fork_detected",
                    False,
                    prod=prod_ver,
                    worm=max(worm_by_ver),
                    reasons=[f"fork_detected:v{ver}"],
                )
        new_wm_ver = max(worm_by_ver, default=wm_ver)
        if new_wm_ver > wm_ver:
            await self._persist_watermark(
                ledger_id,
                stream_key,
                verified_version=new_wm_ver,
                verified_entry_hash=worm_by_ver[new_wm_ver].entry_hash,
                verified_checkpoint_hash=worm_check.report.last_checkpoint_hash,
                dry_run=dry_run,
            )
        ahead = [ver for ver in sorted(prod_by_ver) if ver > new_wm_ver]
        if not ahead:
            return _outcome(stream_key, "in_sync", True, prod=prod_ver, worm=new_wm_ver)
        if replay_ahead and self._publisher is not None:
            if not dry_run:
                await self._publish_entries(ledger_id, stream_key, prod_by_ver, ahead)
            return _outcome(
                stream_key,
                "producer_ahead",
                True,
                prod=prod_ver,
                worm=new_wm_ver,
                replayed=ahead,
            )
        ok, ahead_reasons = _check_ahead_policy(
            ahead=ahead,
            prod_by_ver=prod_by_ver,
            fail_on_ahead=fail_on_ahead,
            max_ahead_age_seconds=max_ahead_age_seconds,
            now_fn=clock,
        )
        return _outcome(
            stream_key,
            "producer_ahead",
            ok,
            prod=prod_ver,
            worm=new_wm_ver,
            reasons=ahead_reasons,
        )

    async def _verify_stream_gate(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        cursor: StreamCursor | None,
        worm_reader: WormStreamReader,
        policy_inspector: ProducerChainResetInspector,
        replay_ahead: bool,
        dry_run: bool,
        fail_on_ahead: bool = False,
        max_ahead_age_seconds: float | None = None,
        full_verify: bool = False,
        now_fn: Callable[[], datetime] | None = None,
        watermark: VerificationWatermark | None = None,
    ) -> StreamGateOutcome:
        clock = now_fn or (lambda: datetime.now(UTC))
        if watermark is not None and not full_verify and hasattr(worm_reader, "load_stream_tail"):
            return await self._verify_stream_incremental(
                ledger_id,
                stream_key,
                watermark=watermark,
                worm_reader=worm_reader,
                policy_inspector=policy_inspector,
                replay_ahead=replay_ahead,
                dry_run=dry_run,
                fail_on_ahead=fail_on_ahead,
                max_ahead_age_seconds=max_ahead_age_seconds,
                clock=clock,
            )
        is_direct = isinstance(
            worm_reader, (DaprStateWormReader, InMemoryWormPublisher, AzureBlobWormReader)
        ) or (
            isinstance(worm_reader, OfflineWormReader)
            and worm_reader.is_direct_stream(self._app_id, ledger_id, stream_key)
        )
        if full_verify or is_direct:
            try:
                prod_head = extract_stored_head(
                    await self._producer_storage.get_latest(ledger_id, stream_key)
                )
            except (KeyError, TypeError, ValueError):
                return _outcome(
                    stream_key,
                    "tampered",
                    False,
                    worm=cursor.last_version if cursor is not None else None,
                    reasons=["corrupted_head"],
                )
            prod_ver = prod_head[0] if prod_head is not None else None
            probes = (prod_ver, prod_ver + 1) if prod_ver is not None else None
            records, loaded_cur, halt, missing_worm = await self._load_worm(
                worm_reader, ledger_id, stream_key, probe_versions=probes
            )
            rec = await self._inspect_loaded(
                ledger_id,
                stream_key,
                records=records,
                cursor=loaded_cur,
                halt_incident=halt,
                missing_worm=missing_worm,
                policy_inspector=policy_inspector,
            )
            rep = rec.report
            if rep.cursor_status == "halted":
                return _outcome(
                    stream_key,
                    "halted",
                    False,
                    prod=rep.producer_head_version,
                    worm=rep.worm_head_version,
                    reasons=[rep.halted_reason or "stream_halted"],
                )
            if rep.classification in ("tampered", "fork_detected"):
                reasons = [*rep.worm_tamper_reasons, *rep.producer_tamper_reasons]
                if not reasons and rep.forked_versions:
                    reasons = [f"fork_detected:v{v}" for v in rep.forked_versions]
                return _outcome(
                    stream_key,
                    rep.classification,
                    False,
                    prod=rep.producer_head_version,
                    worm=rep.worm_head_version,
                    reasons=reasons,
                )
            if rep.classification == "rollback_detected":
                return _outcome(
                    stream_key,
                    "rollback_detected",
                    False,
                    prod=rep.producer_head_version,
                    worm=rep.worm_head_version,
                    reasons=[
                        f"rollback_detected:producer_v{rep.producer_head_version or 0}"
                        f"_worm_v{rep.worm_head_version or 0}"
                    ],
                )
            is_direct_records = bool(records) and isinstance(records[0], LedgerEntryAppendedEvent)
            if watermark is not None:
                wm_ver = watermark.verified_version
                if (rep.worm_head_version or 0) < wm_ver or (
                    rep.producer_head_version or 0
                ) < wm_ver:
                    return _outcome(
                        stream_key,
                        "rollback_detected",
                        False,
                        prod=rep.producer_head_version,
                        worm=rep.worm_head_version,
                        reasons=[f"rollback_detected:watermark_v{wm_ver}"],
                    )
                wm_rec = rec._worm_by_ver.get(wm_ver)
                if wm_rec is None:
                    return _outcome(
                        stream_key,
                        "tampered",
                        False,
                        prod=rep.producer_head_version,
                        worm=rep.worm_head_version,
                        reasons=[f"missing_worm_checkpoint:v{wm_ver}"],
                    )
                if wm_rec.entry_hash != watermark.verified_entry_hash or (
                    not is_direct_records
                    and watermark.verified_checkpoint_hash is not None
                    and wm_rec.checkpoint_hash != watermark.verified_checkpoint_hash
                ):
                    return _outcome(
                        stream_key,
                        "fork_detected",
                        False,
                        prod=rep.producer_head_version,
                        worm=rep.worm_head_version,
                        reasons=[f"fork_detected:v{wm_ver}"],
                    )
            if rep.common_prefix_version >= 1 and rep.common_prefix_version in rec._worm_by_ver:
                common_rec = rec._worm_by_ver[rep.common_prefix_version]
                await self._persist_watermark(
                    ledger_id,
                    stream_key,
                    verified_version=rep.common_prefix_version,
                    verified_entry_hash=common_rec.entry_hash,
                    verified_checkpoint_hash=(
                        None if is_direct_records else common_rec.checkpoint_hash
                    ),
                    dry_run=dry_run,
                )
            if rep.classification == "producer_ahead":
                ahead = list(rep.missing_in_worm_versions)
                if replay_ahead and self._publisher is not None:
                    replayed = await rec.replay_ahead(dry_run=dry_run)
                    return _outcome(
                        stream_key,
                        "producer_ahead",
                        True,
                        prod=rep.producer_head_version,
                        worm=rep.worm_head_version,
                        replayed=replayed,
                    )
                ok, reasons = _check_ahead_policy(
                    ahead=ahead,
                    prod_by_ver=rec._prod_by_ver,
                    fail_on_ahead=fail_on_ahead,
                    max_ahead_age_seconds=max_ahead_age_seconds,
                    now_fn=clock,
                )
                return _outcome(
                    stream_key,
                    "producer_ahead",
                    ok,
                    prod=rep.producer_head_version,
                    worm=rep.worm_head_version,
                    reasons=reasons,
                )
            return _outcome(
                stream_key,
                rep.classification,
                True,
                prod=rep.producer_head_version,
                worm=rep.worm_head_version,
            )

        if cursor is None:
            halt = await worm_reader.get_halt(self._app_id, ledger_id, stream_key)
            if halt is not None and halt.halted:
                return _outcome(
                    stream_key, "halted", False, worm=halt.version, reasons=[halt.reason]
                )
        elif cursor.status == "halted":
            return _outcome(
                stream_key,
                "halted",
                False,
                worm=cursor.last_version or None,
                reasons=[cursor.halted_reason or "stream_halted"],
            )
        try:
            prod_head = extract_stored_head(
                await self._producer_storage.get_latest(ledger_id, stream_key)
            )
        except (KeyError, TypeError, ValueError):
            return _outcome(
                stream_key,
                "tampered",
                False,
                worm=cursor.last_version if cursor is not None else None,
                reasons=["corrupted_head"],
            )
        prod_ver = prod_head[0] if prod_head is not None else None
        prod_hash = prod_head[1] if prod_head is not None else None
        if cursor is None:
            pinned = (
                self._policy.expected_start_version(self._app_id, ledger_id, stream_key)
                if self._policy is not None
                else None
            )
            probes = [
                v for v in ((prod_ver or 0) + 1, prod_ver, pinned, 1) if v is not None and v >= 1
            ]
            cursor = (
                await resolve_worm_stream(
                    worm_reader,
                    self._app_id,
                    ledger_id,
                    stream_key,
                    probe_versions=probes,
                    known_cursor=None,
                    known_halt=None,
                )
            ).cursor
        worm_ver = cursor.last_version if cursor is not None else 0
        if worm_ver > 0 and (prod_ver is None or prod_ver < worm_ver):
            return _outcome(
                stream_key,
                "rollback_detected",
                False,
                prod=prod_ver,
                worm=worm_ver,
                reasons=[f"rollback_detected:producer_v{prod_ver or 0}_worm_v{worm_ver}"],
            )
        wm_fail = await self._check_fast_path_watermark(
            ledger_id,
            stream_key,
            watermark=watermark,
            worm_reader=worm_reader,
            cursor=cursor,
            prod_ver=prod_ver,
            worm_ver=worm_ver,
        )
        if wm_fail is not None:
            return wm_fail
        if prod_ver is None and worm_ver == 0:
            return _outcome(stream_key, "empty", True)
        pol = await policy_inspector.inspect(ledger_id)
        can_reset_ahead, policy_reasons = pol.allows_chain_reset, pol.tamper_reasons
        if policy_reasons:
            return _outcome(
                stream_key,
                "tampered",
                False,
                prod=prod_ver,
                worm=worm_ver or None,
                reasons=list(policy_reasons),
            )
        cur_start = cursor.start_version if (cursor is not None and cursor.start_version > 1) else 1
        if worm_ver > 0 and prod_ver == worm_ver and cursor is not None:
            if prod_hash != cursor.last_entry_hash:
                return _outcome(
                    stream_key,
                    "fork_detected",
                    False,
                    prod=prod_ver,
                    worm=worm_ver,
                    reasons=[f"fork_detected:v{worm_ver}"],
                )
            prod_by_ver, reasons, _ = await self._verify_producer_slice(
                ledger_id,
                stream_key,
                worm_reader=worm_reader,
                worm_ver=worm_ver,
                can_reset_ahead=can_reset_ahead,
                start_version=cur_start,
                max_version=worm_ver,
            )
            if reasons or worm_ver not in prod_by_ver:
                return _outcome(
                    stream_key,
                    "tampered",
                    False,
                    prod=prod_ver,
                    worm=worm_ver,
                    reasons=reasons or [f"missing_version:v{worm_ver}"],
                )
            await self._persist_watermark(
                ledger_id,
                stream_key,
                verified_version=worm_ver,
                verified_entry_hash=cursor.last_entry_hash,
                verified_checkpoint_hash=cursor.last_checkpoint_hash or None,
                dry_run=dry_run,
            )
            return _outcome(stream_key, "in_sync", True, prod=prod_ver, worm=worm_ver)

        slice_start = cur_start if worm_ver > 1 else 1
        prod_by_ver, reasons, reset_at_next = await self._verify_producer_slice(
            ledger_id,
            stream_key,
            worm_reader=worm_reader,
            worm_ver=worm_ver,
            can_reset_ahead=can_reset_ahead,
            start_version=slice_start,
            allow_reset_at_next=True,
        )
        if reasons or (prod_ver is not None and prod_ver not in prod_by_ver):
            return _outcome(
                stream_key,
                "tampered",
                False,
                prod=prod_ver,
                worm=worm_ver or None,
                reasons=reasons or [f"missing_version:v{prod_ver}"],
            )
        if worm_ver >= 1 and not reset_at_next:
            anchor = prod_by_ver.get(worm_ver)
            if anchor is None or (
                cursor is not None and anchor.get("entry_hash") != cursor.last_entry_hash
            ):
                return _outcome(
                    stream_key,
                    "fork_detected",
                    False,
                    prod=prod_ver,
                    worm=worm_ver,
                    reasons=[f"fork_detected:v{worm_ver}"],
                )
        elif worm_ver == 0 and self._policy is not None and prod_by_ver:
            pinned = self._policy.expected_start_version(self._app_id, ledger_id, stream_key)
            first_ver = min(prod_by_ver)
            if pinned is not None and first_ver < pinned:
                return _outcome(
                    stream_key,
                    "tampered",
                    False,
                    prod=prod_ver,
                    reasons=[f"start_version_below_pin:{first_ver}<{pinned}"],
                )
        if worm_ver >= 1 and cursor is not None:
            await self._persist_watermark(
                ledger_id,
                stream_key,
                verified_version=worm_ver,
                verified_entry_hash=cursor.last_entry_hash,
                verified_checkpoint_hash=cursor.last_checkpoint_hash or None,
                dry_run=dry_run,
            )
        ahead = [ver for ver in sorted(prod_by_ver) if ver > worm_ver]
        if replay_ahead and self._publisher is not None:
            if not dry_run:
                await self._publish_entries(ledger_id, stream_key, prod_by_ver, ahead)
            return _outcome(
                stream_key,
                "producer_ahead",
                True,
                prod=prod_ver,
                worm=worm_ver or None,
                replayed=ahead,
            )
        ok, ahead_reasons = _check_ahead_policy(
            ahead=ahead,
            prod_by_ver=prod_by_ver,
            fail_on_ahead=fail_on_ahead,
            max_ahead_age_seconds=max_ahead_age_seconds,
            now_fn=clock,
        )
        return _outcome(
            stream_key,
            "producer_ahead",
            ok,
            prod=prod_ver,
            worm=worm_ver or None,
            reasons=ahead_reasons,
        )

    async def _restore_stream_gate(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        worm_reader: WormStreamReader,
        policy_inspector: ProducerChainResetInspector,
        replay_ahead: bool,
        dry_run: bool,
    ) -> StreamGateOutcome:
        records, cursor, halt, missing_worm = await self._load_worm(
            worm_reader, ledger_id, stream_key
        )
        rec = await self._inspect_loaded(
            ledger_id,
            stream_key,
            records=records,
            cursor=cursor,
            halt_incident=halt,
            missing_worm=missing_worm,
            policy_inspector=policy_inspector,
        )
        rep = rec.report
        if rec.missing_worm_versions:
            return _outcome(
                stream_key,
                "tampered",
                False,
                worm=cursor.last_version if cursor is not None else None,
                reasons=[f"missing_worm_checkpoint:v{v}" for v in rec.missing_worm_versions],
            )
        if rep.cursor_status == "halted":
            return _outcome(
                stream_key,
                "halted",
                False,
                prod=rep.producer_head_version,
                worm=rep.worm_head_version,
                reasons=[rep.halted_reason or "stream_halted"],
            )
        if rep.classification in ("tampered", "fork_detected"):
            reasons = [*rep.worm_tamper_reasons, *rep.producer_tamper_reasons]
            if not reasons and rep.forked_versions:
                reasons = [f"fork_detected:v{v}" for v in rep.forked_versions]
            return _outcome(
                stream_key,
                rep.classification,
                False,
                prod=rep.producer_head_version,
                worm=rep.worm_head_version,
                reasons=reasons,
            )
        if rep.recommended_action == "cutover_new_epoch":
            return _outcome(
                stream_key,
                "tampered",
                False,
                prod=rep.producer_head_version,
                worm=rep.worm_head_version,
                reasons=["cutover_new_epoch_required"],
            )
        if rep.recommended_action == "restore_from_worm":
            res = await rec.restore(dry_run=dry_run)
            return _outcome(
                stream_key,
                "restored",
                True,
                prod=res.new_head_version,
                worm=rep.worm_head_version,
                restored=res.restored_versions,
            )
        if rep.recommended_action == "retry_unpublished":
            replayed = (
                await rec.replay_ahead(dry_run=dry_run)
                if (replay_ahead and self._publisher is not None)
                else []
            )
            return _outcome(
                stream_key,
                "producer_ahead",
                True,
                prod=rep.producer_head_version,
                worm=rep.worm_head_version,
                replayed=replayed,
            )
        if rep.classification == "in_sync" and not dry_run:
            await rec.restore(dry_run=False)
        return _outcome(
            stream_key,
            rep.classification,
            True,
            prod=rep.producer_head_version,
            worm=rep.worm_head_version,
        )

    async def run_gate(
        self,
        ledger_ids: Sequence[str],
        *,
        mode: Literal["verify", "restore"] = "verify",
        stream_keys: Sequence[str] | None = None,
        replay_ahead: bool = True,
        dry_run: bool = False,
        fail_on_ahead: bool = False,
        max_ahead_age_seconds: float | None = None,
        full_verify: bool = False,
        now: Callable[[], datetime] | None = None,
    ) -> GateRunReport:
        """Verify or restore all Streams across one or more Ledgers for pre-start gating."""
        if max_ahead_age_seconds is not None and (
            isinstance(max_ahead_age_seconds, bool)
            or not math.isfinite(max_ahead_age_seconds)
            or max_ahead_age_seconds < 0
        ):
            raise ValueError("max_ahead_age_seconds must be finite and >= 0")
        worm_reader = self._worm_reader
        if worm_reader is None or not callable(getattr(worm_reader, "list_stream_cursors", None)):
            raise ValueError("run_gate requires a WormLedgerReader")
        clean_ledgers = [
            validate_identifier(lid, field_name="ledger_id", is_ledger_id=True)
            for lid in ledger_ids
        ]
        filter_streams = (
            [validate_identifier(s, field_name="stream_key") for s in stream_keys]
            if stream_keys
            else None
        )
        ledger_reports: list[LedgerGateReport] = []
        gate_inspector = self._policy_inspector.cached()
        for ledger_clean in clean_ledgers:
            cursor_by_stream = {
                c.stream_key: c
                for c in await worm_reader.list_stream_cursors(self._app_id, ledger_clean)
            }
            wm_by_stream = (
                await self._watermark_store.list_watermarks(self._app_id, ledger_clean)
                if self._watermark_store is not None
                else {}
            )
            list_keys_fn = getattr(worm_reader, "list_stream_keys", None)
            worm_keys = (
                await list_keys_fn(self._app_id, ledger_clean) if callable(list_keys_fn) else []
            )
            prod_keys = await self._producer_storage.list_stream_keys(ledger_clean)
            targets = (
                sorted(set(filter_streams))
                if filter_streams is not None
                else sorted(
                    set(cursor_by_stream) | set(worm_keys) | set(prod_keys) | set(wm_by_stream)
                )
            )
            outcomes: list[StreamGateOutcome] = []
            for sk in targets:
                if mode == "verify":
                    out = await self._verify_stream_gate(
                        ledger_clean,
                        sk,
                        cursor=cursor_by_stream.get(sk),
                        worm_reader=worm_reader,
                        policy_inspector=gate_inspector,
                        replay_ahead=replay_ahead,
                        dry_run=dry_run,
                        fail_on_ahead=fail_on_ahead,
                        max_ahead_age_seconds=max_ahead_age_seconds,
                        full_verify=full_verify,
                        now_fn=now,
                        watermark=wm_by_stream.get(sk),
                    )
                else:
                    out = await self._restore_stream_gate(
                        ledger_clean,
                        sk,
                        worm_reader=worm_reader,
                        policy_inspector=gate_inspector,
                        replay_ahead=replay_ahead,
                        dry_run=dry_run,
                    )
                outcomes.append(out)
            ledger_reports.append(
                LedgerGateReport(
                    app_id=self._app_id,
                    ledger_id=ledger_clean,
                    ok=all(o.ok for o in outcomes),
                    streams=outcomes,
                )
            )
        return GateRunReport(
            app_id=self._app_id,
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
            async with open_watermark_store(cfg) as watermark_store:
                reconciler = Reconciler(
                    app_id=cfg.app_id,
                    producer_storage=storage,
                    worm_reader=worm_reader,
                    key_resolver=key_resolver,
                    publisher=publisher,
                    topic_name=cfg.topic,
                    allowed_key_ids=cfg.allowed_key_ids,
                    policy=policy,
                    watermark_store=watermark_store,
                )
                report = await reconciler.run_gate(
                    cfg.ledger_ids,
                    mode=cfg.mode,
                    stream_keys=cfg.streams or None,
                    replay_ahead=cfg.replay_ahead,
                    dry_run=cfg.dry_run,
                    fail_on_ahead=cfg.fail_on_ahead,
                    max_ahead_age_seconds=cfg.max_ahead_age_seconds,
                    full_verify=cfg.full_verify,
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
    json_mode = (
        "--json" in (argv if argv is not None else sys.argv[1:])
        or os.environ.get("LOG_FORMAT", "").strip().lower() == "json"
    )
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
