from __future__ import annotations

import asyncio
import json
import math
import os
import sys
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, cast

from dapr_ledger._reconcile_eval import (
    EpochCutoverResult as EpochCutoverResult,
)
from dapr_ledger._reconcile_eval import (
    GateRunReport as GateRunReport,
)
from dapr_ledger._reconcile_eval import (
    LedgerGateReport as LedgerGateReport,
)
from dapr_ledger._reconcile_eval import (
    ReconcileIntent,
    StreamDecision,
    StreamEvidence,
    check_ahead_policy,
    evaluate_stream,
    index_producer_docs,
    make_gate_outcome,
)
from dapr_ledger._reconcile_eval import (
    ReconcileReport as ReconcileReport,
)
from dapr_ledger._reconcile_eval import (
    RestoreResult as RestoreResult,
)
from dapr_ledger._reconcile_eval import (
    StreamGateOutcome as StreamGateOutcome,
)
from dapr_ledger._reconcile_eval import (
    StreamStatus as StreamStatus,
)
from dapr_ledger._reconcile_eval import (
    VersionDiff as VersionDiff,
)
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
from dapr_ledger.policy import ProducerChainResetInspector, ProducerPolicyStatus
from dapr_ledger.publisher import EventPublisher
from dapr_ledger.reconcile_io import (
    GateResourceOpener,
    ReconcileGateConfig,
    open_gate_resources,
)
from dapr_ledger.reconcile_io import GateResources as GateResources
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import (
    LedgerStorage,
    StoredEntry,
    checkpoint_to_stored_entry,
    extract_stored_head,
    inspect_stored_entry,
    iter_chain_reset_candidates,
)
from dapr_ledger.storage import WormStreamReader as WormStreamReader
from dapr_ledger.verification import verify_chain
from dapr_ledger.watermark import (
    VerificationWatermark,
    WatermarkAnchor,
    WatermarkStore,
    advance_watermark,
)
from dapr_ledger.worm import (
    CursorTipWormReader,
    LoadedWormStream,
    TailWormReader,
    WormReader,
    as_worm_reader,
    verify_stream_checkpoints,
)

_AcquisitionMode = Literal["incremental", "cursor_tip", "full_load"]
_CLEAN_POLICY = ProducerPolicyStatus(state="unset", allows_chain_reset=False)


def _normalize_ledger_ids(ledger_ids: str | Sequence[str]) -> list[str]:
    items = (ledger_ids,) if isinstance(ledger_ids, str) else ledger_ids
    return [validate_identifier(lid, field_name="ledger_id", is_ledger_id=True) for lid in items]


async def _publish_entries(
    storage: LedgerStorage,
    publisher: EventPublisher | None,
    topic_name: str,
    ledger_id: str,
    stream_key: str,
    docs_by_ver: Mapping[int, Mapping[str, Any]],
    versions: Sequence[int],
) -> None:
    if publisher is None:
        return
    for ver in versions:
        await publisher.publish(topic_name, stored_entry_to_event(dict(docs_by_ver[ver])))
        await storage.mark_published(ledger_id, stream_key, ver)


async def _restore_entries_from_worm(
    storage: LedgerStorage,
    ledger_id: str,
    stream_key: str,
    worm_by_ver: Mapping[int, CheckpointRecord],
    prod_by_ver: Mapping[int, Mapping[str, Any]],
    *,
    dry_run: bool = False,
) -> RestoreResult:
    """Idempotently hydrate missing Entries from verified WORM Checkpoints (ADR 0002)."""
    if not worm_by_ver:
        return RestoreResult(
            stream_key=stream_key,
            restored_versions=[],
            already_present_versions=[],
            new_head_version=None,
            dry_run=dry_run,
        )
    already_present = sorted(prod_by_ver)
    to_restore = [ver for ver in sorted(worm_by_ver) if ver not in prod_by_ver]
    if not dry_run:
        unpublished_docs = await storage.list_unpublished(ledger_id, stream_keys=[stream_key])
        unpublished_vers = {
            v for raw in unpublished_docs if (v := inspect_stored_entry(raw).version) is not None
        }
        already_to_mark = [v for v in already_present if v in worm_by_ver and v in unpublished_vers]
        if already_to_mark:
            await storage.mark_published(ledger_id, stream_key, already_to_mark)
        for ver in to_restore:
            cp = worm_by_ver[ver]
            try:
                await storage.append_entry(ledger_id, checkpoint_to_stored_entry(cp))
            except ConcurrentWriteError as exc:
                existing = await storage.get_history(
                    ledger_id, stream_key, min_version=ver, max_version=ver, limit=1
                )
                if not existing or inspect_stored_entry(existing[0]).entry_hash != cp.entry_hash:
                    raise LedgerTamperedError(stream_key, [f"fork_detected:v{ver}"]) from exc
            await storage.mark_published(ledger_id, stream_key, ver)
    return RestoreResult(
        stream_key=stream_key,
        restored_versions=to_restore,
        already_present_versions=already_present,
        new_head_version=max(worm_by_ver),
        dry_run=dry_run,
    )


def _select_acquisition_mode(
    worm_reader: WormReader,
    *,
    intent: ReconcileIntent,
    full_verify: bool,
    watermark: VerificationWatermark | None,
) -> _AcquisitionMode:
    if intent in ("inspect", "restore") or full_verify:
        return "full_load"
    if watermark is not None and isinstance(worm_reader, TailWormReader):
        return "incremental"
    if isinstance(worm_reader, CursorTipWormReader):
        return "cursor_tip"
    return "full_load"


@dataclass(frozen=True, slots=True)
class StreamInspection:
    """Side-effect-free single-Stream inspection result with fail-closed recovery actions."""

    report: ReconcileReport
    worm_records: tuple[CheckpointRecord, ...]
    cursor: StreamCursor | None
    halt_incident: SecurityIncident | None
    is_direct_records: bool
    _evidence: StreamEvidence
    _decision: StreamDecision
    _producer_storage: LedgerStorage
    _publisher: EventPublisher | None
    _topic_name: str
    _allowed_key_ids: frozenset[str] | None

    @property
    def ok(self) -> bool:
        """True iff the Stream is intact and in sync (or empty)."""
        return self.report.ok

    @property
    def status(self) -> StreamStatus:
        """Unified forensic status (includes 'halted')."""
        return self.report.status

    @property
    def problems(self) -> list[str]:
        """All integrity failure reasons observed for this Stream."""
        return self.report.problems

    @property
    def producer_docs(self) -> Mapping[int, dict[str, Any]]:
        """Verified producer Entry documents keyed by version."""
        return self._evidence.producer_docs

    def worm_record(self, version: int) -> CheckpointRecord | None:
        """Return the verified WORM CheckpointRecord at `version`, if loaded."""
        return self._evidence.worm_records_by_version.get(version)

    def require_intact_worm(self) -> None:
        """Raise LedgerTamperedError if WORM has missing versions or tamper reasons."""
        if self.report.missing_worm_versions:
            raise LedgerTamperedError(
                self.report.stream_key,
                [f"missing_worm_checkpoint:v{v}" for v in self.report.missing_worm_versions],
            )
        if self.report.worm_tamper_reasons:
            raise LedgerTamperedError(self.report.stream_key, list(self.report.worm_tamper_reasons))

    async def restore(self, *, dry_run: bool = False) -> RestoreResult:
        """Restore missing rolled-back Entries using the verified WORM snapshot (fail-closed)."""
        if self._decision.restore_rejection_reasons:
            raise LedgerTamperedError(
                self.report.stream_key, list(self._decision.restore_rejection_reasons)
            )
        return await _restore_entries_from_worm(
            self._producer_storage,
            self.report.ledger_id,
            self.report.stream_key,
            self._evidence.worm_records_by_version,
            self._evidence.producer_docs,
            dry_run=dry_run,
        )

    async def replay_ahead(self, *, dry_run: bool = False) -> list[int]:
        """Re-publish verified producer Entries beyond WORM head to EventPublisher."""
        if self._decision.replay_rejection_reasons:
            raise LedgerTamperedError(
                self.report.stream_key, list(self._decision.replay_rejection_reasons)
            )
        ahead = list(self._decision.ahead_versions)
        if not dry_run:
            await _publish_entries(
                self._producer_storage,
                self._publisher,
                self._topic_name,
                self.report.ledger_id,
                self.report.stream_key,
                self._evidence.producer_docs,
                ahead,
            )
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
        worm_by_ver = self._evidence.worm_records_by_version
        if not worm_by_ver:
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
        if self._allowed_key_ids is None and ledger.allowed_key_ids is not None:
            disallowed = [
                f"v{v}:key_id_not_allowed"
                for v, rec in sorted(worm_by_ver.items())
                if rec.key_id not in ledger.allowed_key_ids
            ]
            if disallowed:
                raise LedgerTamperedError(sk, disallowed)

        anchor = worm_by_ver[max(worm_by_ver)]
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
    """In-process Reconciliation orchestrator for pre-start gating and forensic inspection."""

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
        self._worm_reader: WormReader | None = (
            as_worm_reader(worm_reader) if worm_reader is not None else None
        )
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

    def _pinned_start(self, ledger_id: str, stream_key: str) -> int | None:
        if self._policy is None:
            return None
        return self._policy.expected_start_version(self._app_id, ledger_id, stream_key)

    async def _verify_producer_entries(
        self,
        ledger_id: str,
        stream_key: str,
        docs: Sequence[StoredEntry],
        *,
        allow_chain_reset: bool | Collection[int],
        start_version: int = 1,
    ) -> tuple[dict[int, dict[str, Any]], dict[int, tuple[str, ...]], list[str], tuple[str, ...]]:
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
        by_ver, reasons_by_ver, all_reasons, unversioned = index_producer_docs(docs, results)
        if self._policy is not None:
            mutable_reasons: dict[int, list[str]] = {
                v: list(rs) for v, rs in reasons_by_ver.items()
            }
            for ver, doc in sorted(by_ver.items()):
                decision = self._policy.is_authorized(
                    self._app_id, ledger_id, str(doc.get("key_id", ""))
                )
                if not decision:
                    reason = decision.detail or "unauthorized_producer"
                    mutable_reasons.setdefault(ver, []).append(reason)
                    all_reasons.append(f"v{ver}:{reason}")
            reasons_by_ver = {v: tuple(rs) for v, rs in mutable_reasons.items()}
        return by_ver, reasons_by_ver, all_reasons, unversioned

    async def _load_worm(
        self,
        reader: WormReader,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Sequence[int] | None = None,
    ) -> LoadedWormStream:
        probes = list(probe_versions or ())
        pinned = self._pinned_start(ledger_id, stream_key)
        if pinned is not None:
            probes.append(pinned)
        return await reader.load_stream(self._app_id, ledger_id, stream_key, probe_versions=probes)

    async def _read_producer_head(
        self,
        ledger_id: str,
        stream_key: str,
    ) -> tuple[int | None, str | None, StoredEntry | None, bool]:
        latest_raw = await self._producer_storage.get_latest(ledger_id, stream_key)
        try:
            prod_head = extract_stored_head(latest_raw)
        except (KeyError, TypeError, ValueError):
            return None, None, latest_raw, True
        if prod_head is None:
            return None, None, latest_raw, False
        return prod_head[0], prod_head[1], latest_raw, False

    async def _verify_producer_slice(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        worm_reader: CursorTipWormReader,
        worm_ver: int,
        can_reset_ahead: bool,
        start_version: int = 1,
        max_version: int | None = None,
        allow_reset_at_next: bool = False,
    ) -> tuple[
        dict[int, dict[str, Any]],
        dict[int, tuple[str, ...]],
        list[str],
        tuple[str, ...],
        dict[int, bool],
        set[int],
    ]:
        docs = await self._producer_storage.get_history(
            ledger_id, stream_key, min_version=start_version, max_version=max_version
        )
        if not docs:
            return {}, {}, [], (), {}, set()
        prod_is_reset: dict[int, bool] = {}
        for raw in docs:
            meta = inspect_stored_entry(raw)
            if meta.version is not None and meta.is_chain_reset():
                prod_is_reset[meta.version] = True
        reset_at_next = (
            allow_reset_at_next
            and can_reset_ahead
            and worm_ver >= 1
            and prod_is_reset.get(worm_ver + 1, False)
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
        prod_by_ver, reasons_by_ver, all_reasons, unversioned = await self._verify_producer_entries(
            ledger_id,
            stream_key,
            docs,
            allow_chain_reset=allow_reset,
            start_version=start_version,
        )
        return prod_by_ver, reasons_by_ver, all_reasons, unversioned, prod_is_reset, reset_versions

    async def _acquire_full_evidence(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        records: Sequence[CheckpointRecord | LedgerEntryAppendedEvent],
        cursor: StreamCursor | None,
        halt_incident: SecurityIncident | None,
        missing_worm: Sequence[int],
        policy_inspector: ProducerChainResetInspector,
        watermark: VerificationWatermark | None = None,
        producer_head_corrupted: bool = False,
    ) -> StreamEvidence:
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
        worm_reasons_by_ver: dict[int, list[str]] = {
            k: list(v) for k, v in worm_check.reasons_by_version.items()
        }
        for ver in missing_worm:
            worm_reasons_by_ver.setdefault(ver, []).append("missing_worm_checkpoint")
            worm_all_reasons.append(f"missing_worm_checkpoint:v{ver}")

        is_direct = bool(records) and isinstance(records[0], LedgerEntryAppendedEvent)
        worm_head = max(worm_by_ver, default=None)
        worm_head_rec = worm_by_ver.get(worm_head) if worm_head is not None else None
        wm_anchor: WatermarkAnchor | None = None
        if watermark is not None:
            wm_rec = worm_by_ver.get(watermark.verified_version)
            if wm_rec is not None:
                wm_anchor = WatermarkAnchor(
                    version=watermark.verified_version,
                    entry_hash=wm_rec.entry_hash,
                    checkpoint_hash=None if is_direct else wm_rec.checkpoint_hash,
                )

        pol = await policy_inspector.inspect(ledger_id)
        producer_docs = await self._producer_storage.get_history(ledger_id, stream_key)
        max_worm_ver = worm_head if worm_head is not None else 1
        worm_resets = frozenset(ver for ver, rec in worm_by_ver.items() if rec.chain_reset)
        prod_resets = set(worm_resets)
        prod_is_reset: dict[int, bool] = {}
        for raw_doc in producer_docs:
            meta = inspect_stored_entry(raw_doc)
            if meta.version is not None:
                if meta.is_chain_reset():
                    prod_is_reset[meta.version] = True
                if pol.allows_chain_reset and meta.version > max_worm_ver:
                    prod_resets.add(meta.version)

        (
            prod_by_ver,
            prod_reasons_by_ver,
            prod_all_reasons,
            unversioned,
        ) = await self._verify_producer_entries(
            ledger_id, stream_key, producer_docs, allow_chain_reset=prod_resets
        )
        if pol.tamper_reasons:
            prod_all_reasons = [*pol.tamper_reasons, *prod_all_reasons]

        is_halted = halt_incident is not None or (cursor is not None and cursor.status == "halted")
        halted_reason = (
            halt_incident.reason
            if halt_incident is not None
            else (
                cursor.halted_reason if cursor is not None and cursor.status == "halted" else None
            )
        )
        prod_head_ver = max(prod_by_ver) if prod_by_ver else None
        return StreamEvidence(
            app_id=self._app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            policy_status=pol,
            cursor=cursor,
            halt_incident=halt_incident,
            is_halted=is_halted,
            halted_reason=halted_reason,
            worm_head_version=worm_head,
            worm_head_entry_hash=worm_head_rec.entry_hash if worm_head_rec is not None else None,
            worm_head_checkpoint_hash=(
                None if (is_direct or worm_head_rec is None) else worm_head_rec.checkpoint_hash
            ),
            worm_start_version=min(worm_by_ver) if worm_by_ver else None,
            is_direct_records=is_direct,
            worm_hashes={v: r.entry_hash for v, r in worm_by_ver.items()},
            worm_records_by_version=worm_by_ver,
            worm_reasons_by_version={k: tuple(v) for k, v in worm_reasons_by_ver.items()},
            worm_tamper_reasons=tuple(worm_all_reasons),
            missing_worm_versions=tuple(missing_worm),
            worm_reset_versions=worm_resets,
            watermark_anchor=wm_anchor,
            producer_head_version=prod_head_ver,
            producer_head_entry_hash=(
                str(prod_by_ver[prod_head_ver].get("entry_hash"))
                if prod_head_ver is not None
                else None
            ),
            producer_head_corrupted=producer_head_corrupted,
            producer_docs=prod_by_ver,
            producer_reasons_by_version=prod_reasons_by_ver,
            producer_tamper_reasons=tuple(prod_all_reasons),
            unversioned_producer_reasons=unversioned,
            producer_is_reset=prod_is_reset,
            full_history_loaded=True,
        )

    async def _acquire_full_load(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        worm_reader: WormReader,
        policy_inspector: ProducerChainResetInspector,
        watermark: VerificationWatermark | None,
    ) -> StreamEvidence:
        prod_ver, _, _, corrupted = await self._read_producer_head(ledger_id, stream_key)
        if corrupted:
            return StreamEvidence(
                app_id=self._app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                policy_status=_CLEAN_POLICY,
                producer_head_corrupted=True,
            )
        probes = (prod_ver, prod_ver + 1) if prod_ver is not None else None
        loaded = await self._load_worm(worm_reader, ledger_id, stream_key, probe_versions=probes)
        evidence = await self._acquire_full_evidence(
            ledger_id,
            stream_key,
            records=loaded.records,
            cursor=loaded.cursor,
            halt_incident=loaded.halt,
            missing_worm=loaded.missing_versions,
            policy_inspector=policy_inspector,
            watermark=watermark,
        )
        # Preserve observed get_latest head when it diverges from get_history (vanishing head).
        if prod_ver is not None and evidence.producer_head_version != prod_ver:
            return StreamEvidence(
                **{
                    **{f: getattr(evidence, f) for f in evidence.__slots__},
                    "producer_head_version": prod_ver,
                }
            )
        return evidence

    async def _acquire_incremental(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        watermark: VerificationWatermark,
        worm_reader: TailWormReader,
        policy_inspector: ProducerChainResetInspector,
    ) -> StreamEvidence:
        sid = (self._app_id, ledger_id, stream_key)
        wm_ver = watermark.verified_version
        halt = await worm_reader.get_halt(*sid)
        if halt is not None and halt.halted:
            return StreamEvidence(
                app_id=self._app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                policy_status=_CLEAN_POLICY,
                halt_incident=halt,
                is_halted=True,
                halted_reason=halt.reason,
                worm_head_version=halt.version or wm_ver,
            )
        prod_ver, prod_hash, latest_raw, corrupted = await self._read_producer_head(
            ledger_id, stream_key
        )
        if corrupted:
            return StreamEvidence(
                app_id=self._app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                policy_status=_CLEAN_POLICY,
                worm_head_version=wm_ver,
                producer_head_corrupted=True,
            )
        base_anchor = WatermarkAnchor(
            version=wm_ver,
            entry_hash=watermark.verified_entry_hash,
            checkpoint_hash=watermark.verified_checkpoint_hash,
        )
        if prod_ver is None or prod_ver < wm_ver:
            return StreamEvidence(
                app_id=self._app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                policy_status=_CLEAN_POLICY,
                worm_head_version=wm_ver,
                watermark_anchor=base_anchor,
                producer_head_version=prod_ver,
            )
        if prod_ver == wm_ver and prod_hash != watermark.verified_entry_hash:
            return StreamEvidence(
                app_id=self._app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                policy_status=_CLEAN_POLICY,
                worm_head_version=wm_ver,
                worm_head_entry_hash=watermark.verified_entry_hash,
                worm_head_checkpoint_hash=watermark.verified_checkpoint_hash,
                worm_hashes={wm_ver: watermark.verified_entry_hash},
                watermark_anchor=base_anchor,
                producer_head_version=prod_ver,
                producer_head_entry_hash=prod_hash,
                producer_docs={wm_ver: {"entry_hash": prod_hash}},
            )

        pol = await policy_inspector.inspect(ledger_id)
        if pol.tamper_reasons:
            return StreamEvidence(
                app_id=self._app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                policy_status=pol,
                worm_head_version=wm_ver,
                watermark_anchor=base_anchor,
                producer_head_version=prod_ver,
            )

        if prod_ver == wm_ver:
            (
                prod_by_ver,
                prod_reasons_by_ver,
                prod_all_reasons,
                unversioned,
            ) = await self._verify_producer_entries(
                ledger_id,
                stream_key,
                [latest_raw] if latest_raw is not None else [],
                allow_chain_reset=False,
                start_version=wm_ver,
            )
            tail = await worm_reader.load_stream_tail(
                *sid, after_version=wm_ver, through_version=wm_ver
            )
            is_direct = (
                isinstance(tail.records[0], LedgerEntryAppendedEvent)
                if tail.records
                else watermark.verified_checkpoint_hash is None
            )
            worm_tip = max((r.entry.version for r in tail.records), default=wm_ver)
            worm_tamper: list[str] = [
                f"missing_worm_checkpoint:v{v}" for v in tail.missing_versions
            ]
            return StreamEvidence(
                app_id=self._app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                policy_status=pol,
                worm_head_version=worm_tip,
                worm_head_entry_hash=watermark.verified_entry_hash,
                worm_head_checkpoint_hash=None if is_direct else watermark.verified_checkpoint_hash,
                is_direct_records=is_direct,
                worm_hashes={wm_ver: watermark.verified_entry_hash},
                worm_tamper_reasons=tuple(worm_tamper),
                missing_worm_versions=tail.missing_versions,
                watermark_anchor=base_anchor,
                producer_head_version=prod_ver,
                producer_head_entry_hash=prod_hash,
                producer_docs=prod_by_ver,
                producer_reasons_by_version=prod_reasons_by_ver,
                producer_tamper_reasons=tuple(prod_all_reasons),
                unversioned_producer_reasons=unversioned,
            )

        # Load and verify WORM tail FIRST so Direct-to-WORM Chain Resets are normalized
        # before inspecting worm_reset_versions.
        tail = await worm_reader.load_stream_tail(
            *sid, after_version=wm_ver, through_version=prod_ver
        )
        tail_records = tail.records
        missing_worm = tail.missing_versions
        is_direct = (
            isinstance(tail_records[0], LedgerEntryAppendedEvent)
            if tail_records
            else watermark.verified_checkpoint_hash is None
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
        worm_by_ver = worm_check.records_by_version
        worm_tamper = [
            *(f"missing_worm_checkpoint:v{v}" for v in missing_worm),
            *worm_check.all_reasons,
        ]
        worm_resets = frozenset(v for v, rec in worm_by_ver.items() if rec.chain_reset)
        w_tip = max(worm_by_ver, default=wm_ver)
        w_tip_rec = worm_by_ver.get(w_tip)

        docs = await self._producer_storage.get_history(ledger_id, stream_key, min_version=wm_ver)
        prod_is_reset: dict[int, bool] = {}
        for d in docs:
            m = inspect_stored_entry(d)
            if m.version is not None and m.is_chain_reset():
                prod_is_reset[m.version] = True
        reset_at_next = pol.allows_chain_reset and prod_is_reset.get(w_tip + 1, False)
        if reset_at_next:
            verify_start = w_tip + 1
        elif worm_resets:
            verify_start = max(worm_resets)
        else:
            verify_start = wm_ver
        verify_docs = (
            [
                d
                for d in docs
                if (v := inspect_stored_entry(d).version) is not None and v >= verify_start
            ]
            if verify_start > wm_ver
            else docs
        )
        allow_reset = set(worm_resets)
        if pol.allows_chain_reset:
            allow_reset.update(
                v
                for d in verify_docs
                if (v := inspect_stored_entry(d).version) is not None and v > wm_ver
            )
        (
            prod_by_ver,
            prod_reasons_by_ver,
            prod_all_reasons,
            unversioned,
        ) = await self._verify_producer_entries(
            ledger_id,
            stream_key,
            verify_docs,
            allow_chain_reset=allow_reset,
            start_version=verify_start,
        )
        worm_hashes: dict[int, str] = {wm_ver: watermark.verified_entry_hash}
        for v, rec in worm_by_ver.items():
            worm_hashes[v] = rec.entry_hash

        return StreamEvidence(
            app_id=self._app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            policy_status=pol,
            worm_head_version=w_tip,
            worm_head_entry_hash=(
                w_tip_rec.entry_hash if w_tip_rec is not None else watermark.verified_entry_hash
            ),
            worm_head_checkpoint_hash=(
                None
                if is_direct
                else (
                    w_tip_rec.checkpoint_hash
                    if w_tip_rec is not None
                    else watermark.verified_checkpoint_hash
                )
            ),
            is_direct_records=is_direct,
            worm_hashes=worm_hashes,
            worm_records_by_version=worm_by_ver,
            worm_reasons_by_version={k: tuple(v) for k, v in worm_check.reasons_by_version.items()},
            worm_tamper_reasons=tuple(worm_tamper),
            missing_worm_versions=tuple(missing_worm),
            worm_reset_versions=worm_resets,
            watermark_anchor=base_anchor,
            producer_head_version=prod_ver,
            producer_head_entry_hash=prod_hash,
            producer_docs=prod_by_ver,
            producer_reasons_by_version=prod_reasons_by_ver,
            producer_tamper_reasons=tuple(prod_all_reasons),
            unversioned_producer_reasons=unversioned,
            producer_is_reset=prod_is_reset,
        )

    async def _acquire_cursor_tip(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        cursor: StreamCursor | None,
        worm_reader: CursorTipWormReader,
        policy_inspector: ProducerChainResetInspector,
        watermark: VerificationWatermark | None,
    ) -> StreamEvidence:
        if cursor is None:
            halt = await worm_reader.get_halt(self._app_id, ledger_id, stream_key)
            if halt is not None and halt.halted:
                return StreamEvidence(
                    app_id=self._app_id,
                    ledger_id=ledger_id,
                    stream_key=stream_key,
                    policy_status=_CLEAN_POLICY,
                    halt_incident=halt,
                    is_halted=True,
                    halted_reason=halt.reason,
                    worm_head_version=halt.version,
                )
        elif cursor.status == "halted":
            return StreamEvidence(
                app_id=self._app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                policy_status=_CLEAN_POLICY,
                cursor=cursor,
                is_halted=True,
                halted_reason=cursor.halted_reason or "stream_halted",
                worm_head_version=cursor.last_version or None,
            )

        prod_ver, prod_hash, _, corrupted = await self._read_producer_head(ledger_id, stream_key)
        if corrupted:
            return StreamEvidence(
                app_id=self._app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                policy_status=_CLEAN_POLICY,
                cursor=cursor,
                worm_head_version=cursor.last_version if cursor is not None else None,
                producer_head_corrupted=True,
            )

        if cursor is None:
            pinned = self._pinned_start(ledger_id, stream_key)
            probes = [
                v for v in ((prod_ver or 0) + 1, prod_ver, pinned, 1) if v is not None and v >= 1
            ]
            tip = await worm_reader.resolve_tip(
                self._app_id,
                ledger_id,
                stream_key,
                probe_versions=probes,
            )
            cursor = tip.cursor
            if tip.halt is not None or (cursor is not None and cursor.status == "halted"):
                return StreamEvidence(
                    app_id=self._app_id,
                    ledger_id=ledger_id,
                    stream_key=stream_key,
                    policy_status=_CLEAN_POLICY,
                    cursor=cursor,
                    halt_incident=tip.halt,
                    is_halted=True,
                    halted_reason=(
                        tip.halt.reason
                        if tip.halt is not None
                        else (cursor.halted_reason if cursor is not None else None)
                        or "stream_halted"
                    ),
                    worm_head_version=(
                        tip.halt.version
                        if tip.halt is not None
                        else (cursor.last_version or None if cursor is not None else None)
                    ),
                )

        worm_ver = cursor.last_version if cursor is not None else 0
        worm_head_ver = worm_ver if worm_ver > 0 else None
        worm_head_eh = cursor.last_entry_hash if (cursor is not None and worm_ver > 0) else None
        worm_head_cp = (
            (cursor.last_checkpoint_hash or None) if (cursor is not None and worm_ver > 0) else None
        )
        worm_hashes: dict[int, str] = (
            {worm_ver: cursor.last_entry_hash} if (cursor is not None and worm_ver > 0) else {}
        )

        wm_anchor: WatermarkAnchor | None = None
        if watermark is not None:
            wm_ver = watermark.verified_version
            if cursor is not None and worm_ver == wm_ver:
                wm_anchor = WatermarkAnchor(
                    version=wm_ver,
                    entry_hash=cursor.last_entry_hash,
                    checkpoint_hash=cursor.last_checkpoint_hash or None,
                )
            elif worm_ver > wm_ver:
                wm_cp = await worm_reader.get_checkpoint(
                    self._app_id, ledger_id, stream_key, wm_ver
                )
                if wm_cp is not None:
                    wm_anchor = WatermarkAnchor(
                        version=wm_ver,
                        entry_hash=wm_cp.entry_hash,
                        checkpoint_hash=wm_cp.checkpoint_hash,
                    )

        # Short-circuit empty, rolled-back, or tip-forked Streams before reading history.
        if (
            (prod_ver is None and worm_ver == 0)
            or (worm_ver > 0 and (prod_ver is None or prod_ver < worm_ver))
            or (
                watermark is not None
                and (
                    (worm_ver < watermark.verified_version)
                    or ((prod_ver or 0) < watermark.verified_version)
                )
            )
            or (
                worm_ver > 0
                and prod_ver == worm_ver
                and cursor is not None
                and prod_hash != cursor.last_entry_hash
            )
        ):
            early_docs: dict[int, dict[str, Any]] = (
                {prod_ver: {"entry_hash": prod_hash}}
                if (prod_ver is not None and prod_ver == worm_ver and prod_hash is not None)
                else {}
            )
            return StreamEvidence(
                app_id=self._app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                policy_status=_CLEAN_POLICY,
                cursor=cursor,
                worm_head_version=worm_head_ver,
                worm_head_entry_hash=worm_head_eh,
                worm_head_checkpoint_hash=worm_head_cp,
                worm_hashes=worm_hashes,
                watermark_anchor=wm_anchor,
                producer_head_version=prod_ver,
                producer_head_entry_hash=prod_hash,
                producer_docs=early_docs,
            )

        pol = await policy_inspector.inspect(ledger_id)
        if pol.tamper_reasons:
            return StreamEvidence(
                app_id=self._app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                policy_status=pol,
                cursor=cursor,
                worm_head_version=worm_head_ver,
                worm_head_entry_hash=worm_head_eh,
                worm_head_checkpoint_hash=worm_head_cp,
                worm_hashes=worm_hashes,
                watermark_anchor=wm_anchor,
                producer_head_version=prod_ver,
                producer_head_entry_hash=prod_hash,
            )

        cur_start = cursor.start_version if (cursor is not None and cursor.start_version > 1) else 1
        same_head = worm_ver > 0 and prod_ver == worm_ver and cursor is not None
        (
            prod_by_ver,
            prod_reasons_by_ver,
            prod_all_reasons,
            unversioned,
            prod_is_reset,
            worm_resets,
        ) = await self._verify_producer_slice(
            ledger_id,
            stream_key,
            worm_reader=worm_reader,
            worm_ver=worm_ver,
            can_reset_ahead=pol.allows_chain_reset,
            start_version=cur_start if (same_head or worm_ver > 1) else 1,
            max_version=worm_ver if same_head else None,
            allow_reset_at_next=not same_head,
        )
        return StreamEvidence(
            app_id=self._app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            policy_status=pol,
            cursor=cursor,
            worm_head_version=worm_head_ver,
            worm_head_entry_hash=worm_head_eh,
            worm_head_checkpoint_hash=worm_head_cp,
            worm_start_version=cursor.start_version if cursor is not None else None,
            worm_hashes=worm_hashes,
            worm_reset_versions=frozenset(worm_resets),
            watermark_anchor=wm_anchor,
            producer_head_version=prod_ver,
            producer_head_entry_hash=prod_hash,
            producer_docs=prod_by_ver,
            producer_reasons_by_version=prod_reasons_by_ver,
            producer_tamper_reasons=tuple(prod_all_reasons),
            unversioned_producer_reasons=unversioned,
            producer_is_reset=prod_is_reset,
        )

    async def _execute_gate_action(
        self,
        ledger_id: str,
        stream_key: str,
        evidence: StreamEvidence,
        decision: StreamDecision,
        *,
        intent: Literal["verify", "restore"],
        watermark: VerificationWatermark | None,
        replay_ahead: bool,
        dry_run: bool,
        fail_on_ahead: bool,
        max_ahead_age_seconds: float | None,
        clock: Callable[[], datetime],
    ) -> StreamGateOutcome:
        prod_ver = (
            decision.report.producer_head_version
            if decision.report is not None
            else evidence.producer_head_version
        )
        worm_ver = (
            decision.report.worm_head_version
            if decision.report is not None
            else evidence.worm_head_version
        )
        if not decision.can_proceed:
            return make_gate_outcome(
                stream_key,
                decision.status,
                False,
                prod=prod_ver,
                worm=worm_ver,
                reasons=decision.reasons,
            )

        restored_versions: list[int] = []
        if intent == "restore" and (decision.restore_versions or decision.status == "in_sync"):
            res = await _restore_entries_from_worm(
                self._producer_storage,
                ledger_id,
                stream_key,
                evidence.worm_records_by_version,
                evidence.producer_docs,
                dry_run=dry_run,
            )
            restored_versions = res.restored_versions
            if decision.status == "rollback_detected":
                prod_ver = res.new_head_version

        await advance_watermark(
            self._watermark_store,
            app_id=self._app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            target=decision.watermark_target,
            current=watermark,
            dry_run=dry_run,
        )

        if decision.ahead_versions:
            ahead = list(decision.ahead_versions)
            if replay_ahead and self._publisher is not None:
                if not dry_run:
                    await _publish_entries(
                        self._producer_storage,
                        self._publisher,
                        self._topic_name,
                        ledger_id,
                        stream_key,
                        evidence.producer_docs,
                        ahead,
                    )
                return make_gate_outcome(
                    stream_key,
                    "producer_ahead",
                    True,
                    prod=prod_ver,
                    worm=worm_ver,
                    replayed=ahead,
                )
            if intent == "verify":
                ok, ahead_reasons = check_ahead_policy(
                    ahead=ahead,
                    prod_by_ver=evidence.producer_docs,
                    fail_on_ahead=fail_on_ahead,
                    max_ahead_age_seconds=max_ahead_age_seconds,
                    now_fn=clock,
                )
                return make_gate_outcome(
                    stream_key,
                    "producer_ahead",
                    ok,
                    prod=prod_ver,
                    worm=worm_ver,
                    reasons=ahead_reasons,
                )
            return make_gate_outcome(
                stream_key,
                "producer_ahead",
                True,
                prod=prod_ver,
                worm=worm_ver,
            )

        if intent == "restore" and decision.status == "rollback_detected":
            return make_gate_outcome(
                stream_key,
                "restored",
                True,
                prod=prod_ver,
                worm=worm_ver,
                restored=restored_versions,
            )
        return make_gate_outcome(stream_key, decision.status, True, prod=prod_ver, worm=worm_ver)

    async def _run_gate(
        self,
        ledger_ids: str | Sequence[str],
        *,
        intent: Literal["verify", "restore"],
        stream_keys: Sequence[str] | None,
        replay_ahead: bool,
        dry_run: bool,
        fail_on_ahead: bool,
        max_ahead_age_seconds: float | None,
        full_verify: bool,
        now: Callable[[], datetime] | None,
    ) -> GateRunReport:
        if max_ahead_age_seconds is not None and (
            isinstance(max_ahead_age_seconds, bool)
            or not math.isfinite(max_ahead_age_seconds)
            or max_ahead_age_seconds < 0
        ):
            raise ValueError("max_ahead_age_seconds must be finite and >= 0")
        worm_reader = self._worm_reader
        if worm_reader is None:
            raise ValueError(f"{intent} requires a WormReader with stream discovery")
        clean_ledgers = _normalize_ledger_ids(ledger_ids)
        filter_streams = (
            [validate_identifier(s, field_name="stream_key") for s in stream_keys]
            if stream_keys
            else None
        )
        clock = now or (lambda: datetime.now(UTC))
        gate_inspector = self._policy_inspector.cached()
        ledger_reports: list[LedgerGateReport] = []

        for ledger_clean in clean_ledgers:
            try:
                discovered = await worm_reader.discover_streams(self._app_id, ledger_clean)
            except NotImplementedError as exc:
                raise ValueError(f"{intent} requires a WormReader with stream discovery") from exc
            cursor_by_stream = discovered.cursors
            wm_by_stream = (
                await self._watermark_store.list_watermarks(self._app_id, ledger_clean)
                if self._watermark_store is not None
                else {}
            )
            prod_keys = await self._producer_storage.list_stream_keys(ledger_clean)
            targets = (
                sorted(set(filter_streams))
                if filter_streams is not None
                else sorted(set(discovered.stream_keys) | set(prod_keys) | set(wm_by_stream))
            )
            outcomes: list[StreamGateOutcome] = []
            for sk in targets:
                wm = wm_by_stream.get(sk)
                mode = _select_acquisition_mode(
                    worm_reader,
                    intent=intent,
                    full_verify=full_verify,
                    watermark=wm,
                )
                if (
                    mode == "incremental"
                    and wm is not None
                    and isinstance(worm_reader, TailWormReader)
                ):
                    evidence = await self._acquire_incremental(
                        ledger_clean,
                        sk,
                        watermark=wm,
                        worm_reader=worm_reader,
                        policy_inspector=gate_inspector,
                    )
                elif mode == "cursor_tip" and isinstance(worm_reader, CursorTipWormReader):
                    evidence = await self._acquire_cursor_tip(
                        ledger_clean,
                        sk,
                        cursor=cursor_by_stream.get(sk),
                        worm_reader=worm_reader,
                        policy_inspector=gate_inspector,
                        watermark=wm,
                    )
                else:
                    evidence = await self._acquire_full_load(
                        ledger_clean,
                        sk,
                        worm_reader=worm_reader,
                        policy_inspector=gate_inspector,
                        watermark=wm,
                    )
                decision = evaluate_stream(
                    evidence,
                    intent=intent,
                    watermark=wm,
                    pinned_start_version=self._pinned_start(ledger_clean, sk),
                )
                out = await self._execute_gate_action(
                    ledger_clean,
                    sk,
                    evidence,
                    decision,
                    intent=intent,
                    watermark=wm,
                    replay_ahead=replay_ahead,
                    dry_run=dry_run,
                    fail_on_ahead=fail_on_ahead,
                    max_ahead_age_seconds=max_ahead_age_seconds,
                    clock=clock,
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
            mode=intent,
            dry_run=dry_run,
            ok=all(lr.ok for lr in ledger_reports),
            ledgers=ledger_reports,
        )

    async def verify(
        self,
        ledger_ids: str | Sequence[str],
        *,
        stream_keys: Sequence[str] | None = None,
        replay_ahead: bool = True,
        dry_run: bool = False,
        fail_on_ahead: bool = False,
        max_ahead_age_seconds: float | None = None,
        full_verify: bool = False,
        now: Callable[[], datetime] | None = None,
    ) -> GateRunReport:
        """Fail-closed pre-start or scheduled verification across one or more Ledgers."""
        return await self._run_gate(
            ledger_ids,
            intent="verify",
            stream_keys=stream_keys,
            replay_ahead=replay_ahead,
            dry_run=dry_run,
            fail_on_ahead=fail_on_ahead,
            max_ahead_age_seconds=max_ahead_age_seconds,
            full_verify=full_verify,
            now=now,
        )

    async def restore(
        self,
        ledger_ids: str | Sequence[str],
        *,
        stream_keys: Sequence[str] | None = None,
        replay_ahead: bool = True,
        dry_run: bool = False,
    ) -> GateRunReport:
        """Explicit disaster-recovery hydration from WORM (run with producer replicas at 0)."""
        return await self._run_gate(
            ledger_ids,
            intent="restore",
            stream_keys=stream_keys,
            replay_ahead=replay_ahead,
            dry_run=dry_run,
            fail_on_ahead=False,
            max_ahead_age_seconds=None,
            full_verify=True,
            now=None,
        )

    async def inspect(
        self,
        ledger_id: str,
        stream_key: str,
        *,
        worm_checkpoints: Sequence[CheckpointRecord | LedgerEntryAppendedEvent] | None = None,
        cursor: StreamCursor | None = None,
        halt_incident: SecurityIncident | None = None,
    ) -> StreamInspection:
        """Side-effect-free forensic inspection of one Stream against WORM Checkpoints."""
        ledger_clean = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        stream_clean = validate_identifier(stream_key, field_name="stream_key")
        if worm_checkpoints is None:
            if self._worm_reader is None:
                raise ValueError("inspect requires worm_reader or explicit worm_checkpoints")
            loaded = await self._load_worm(self._worm_reader, ledger_clean, stream_clean)
            records, cursor, halt_incident, missing_worm = (
                loaded.records,
                loaded.cursor,
                loaded.halt,
                loaded.missing_versions,
            )
        else:
            records, missing_worm = list(worm_checkpoints), []
        evidence = await self._acquire_full_evidence(
            ledger_clean,
            stream_clean,
            records=records,
            cursor=cursor,
            halt_incident=halt_incident,
            missing_worm=missing_worm,
            policy_inspector=self._policy_inspector,
        )
        decision = evaluate_stream(
            evidence,
            intent="inspect",
            pinned_start_version=self._pinned_start(ledger_clean, stream_clean),
        )
        inspected = cast(ReconcileReport, decision.report)
        return StreamInspection(
            report=inspected,
            worm_records=tuple(
                evidence.worm_records_by_version[v]
                for v in sorted(evidence.worm_records_by_version)
            ),
            cursor=cursor,
            halt_incident=halt_incident,
            is_direct_records=evidence.is_direct_records,
            _evidence=evidence,
            _decision=decision,
            _producer_storage=self._producer_storage,
            _publisher=self._publisher,
            _topic_name=self._topic_name,
            _allowed_key_ids=self._allowed_key_ids,
        )


async def async_main(
    argv: Sequence[str] | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    open_resources: GateResourceOpener = open_gate_resources,
) -> tuple[int, dict[str, Any]]:
    """Run the pre-start reconciliation gate and return (exit_code, report_dict)."""
    try:
        cfg = ReconcileGateConfig.from_env_and_args(argv, environ=environ)
    except (ValueError, OSError) as exc:
        return 1, {"ok": False, "error": type(exc).__name__, "detail": str(exc)}
    try:
        async with open_resources(cfg) as res:
            reconciler = Reconciler(
                app_id=cfg.app_id,
                producer_storage=res.storage,
                worm_reader=res.worm_reader,
                key_resolver=res.key_resolver,
                publisher=res.publisher,
                topic_name=cfg.topic_name,
                allowed_key_ids=cfg.allowed_key_ids,
                policy=res.policy,
                watermark_store=res.watermark_store,
            )
            if cfg.mode == "restore":
                report = await reconciler.restore(
                    cfg.ledger_ids,
                    stream_keys=cfg.streams or None,
                    replay_ahead=cfg.replay_ahead,
                    dry_run=cfg.dry_run,
                )
            else:
                report = await reconciler.verify(
                    cfg.ledger_ids,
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


def main(
    argv: Sequence[str] | None = None,
    *,
    open_resources: GateResourceOpener = open_gate_resources,
) -> int:
    """Console entrypoint for `dapr-ledger-reconcile` and `python -m dapr_ledger.reconcile`."""
    json_mode = (
        "--json" in (argv if argv is not None else sys.argv[1:])
        or os.environ.get("LOG_FORMAT", "").strip().lower() == "json"
    )
    try:
        code, payload = asyncio.run(async_main(argv, open_resources=open_resources))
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
