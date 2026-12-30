from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from typing import Any, Literal, cast

from dapr_ledger._internal import KeyedAsyncLock, _cap_str
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.attestation import AttestationEvaluator
from dapr_ledger.errors import (
    KeyResolutionTransientError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.incidents import (
    DEFAULT_GAP_STATE_TTL_SECONDS,
    DEFAULT_MAX_GAP_STATES,
    IncidentTracker,
    StreamId,
)
from dapr_ledger.models import (
    CheckpointRecord,
    HeadAttestationEvent,
    LedgerEntryAppendedEvent,
    MetricsSummary,
    SecurityIncident,
    SecurityIncidentPage,
    StreamCursor,
    StreamCursorPage,
    validate_identifier,
)
from dapr_ledger.receiver_policy import ReceiverChainResetSeal
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import (
    CheckpointStorage,
    encode_incident_cursor,
    validate_incident_query,
)
from dapr_ledger.verification import (
    IncomingResult,
    RejectedEvent,
    VerifiedEntry,
    VerifiedHeadAttestation,
    checkpoint_matches_event,
    verify_incoming,
    verify_incoming_attestation,
    verify_incoming_entry,
)
from dapr_ledger.worm_state import (
    ActiveStream,
    EmptyStream,
    HaltedStream,
    WormStreamCoordinator,
)

ProcessOutcome = Literal["written", "duplicate", "dropped", "retried", "attestation"]


@dataclass(frozen=True)
class ProcessResult:
    """Dapr pub/sub handler result telling the sidecar whether to accept, retry, or drop."""

    action: Literal["SUCCESS", "RETRY", "DROP"]
    detail: str
    incident: SecurityIncident | None = None
    outcome: ProcessOutcome | None = None
    app_id: str | None = None
    ledger_id: str | None = None
    source: str | None = None


def _clean_id(value: Any) -> str | None:
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned:
            return _cap_str(cleaned, 128)
    return None


def _rejected_stream_ids(rejected: RejectedEvent) -> tuple[str | None, str | None]:
    if isinstance(rejected.event, LedgerEntryAppendedEvent):
        return rejected.event.entry.app_id, rejected.event.entry.ledger_id
    if isinstance(rejected.event, HeadAttestationEvent):
        return rejected.event.attestation.app_id, rejected.event.attestation.ledger_id
    raw = rejected.raw_event
    entry = raw.get("entry")
    inner = entry if isinstance(entry, dict) else raw.get("attestation")
    if isinstance(inner, dict):
        return _clean_id(inner.get("app_id")), _clean_id(inner.get("ledger_id"))
    return None, None


_TRANSIENT_ERRORS = (StorageUnavailableError, PreconditionFailedError, KeyResolutionTransientError)


class CheckpointReceiver:
    """Framework-agnostic WORM Checkpoint Receiver verifying LedgerEntryAppended events."""

    def __init__(
        self,
        *,
        storage: CheckpointStorage,
        key_resolver: KeyResolver,
        policy: AllowlistPolicy,
        attestation_clock_skew_seconds: float = 60.0,
        gap_timeout_seconds: float | None = 60.0,
        max_gap_states: int = DEFAULT_MAX_GAP_STATES,
        gap_state_ttl_seconds: float | None = DEFAULT_GAP_STATE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        meter: Any = None,
    ) -> None:
        """`attestation_clock_skew_seconds` must exceed producer clock skew plus the time
        between taking an entry timestamp and committing the entry (includes signing)."""
        self._storage = storage
        self._key_resolver = key_resolver
        self._policy = policy
        self._stream_locks: KeyedAsyncLock[StreamId] = KeyedAsyncLock()
        self._incidents = IncidentTracker(
            storage,
            gap_timeout_seconds=gap_timeout_seconds,
            max_gap_states=max_gap_states,
            gap_state_ttl_seconds=gap_state_ttl_seconds,
            clock=clock,
            meter=meter,
        )
        self._worm = WormStreamCoordinator(storage, policy=policy, incidents=self._incidents)
        self._policy_seal = ReceiverChainResetSeal(storage, policy, worm=self._worm)
        self._attestations = AttestationEvaluator(
            storage=storage,
            policy=policy,
            policy_seal=self._policy_seal,
            incidents=self._incidents,
            worm=self._worm,
            stream_locks=self._stream_locks,
            clock_skew_seconds=attestation_clock_skew_seconds,
        )

    async def _defer_version_gap(
        self,
        *,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent,
        expected_version: int,
        detail: str,
    ) -> ProcessResult:
        incident = await self._incidents.defer_entry_gap(
            raw_event=raw_event,
            event=event,
            expected_version=expected_version,
        )
        return ProcessResult(
            action="RETRY",
            detail=detail,
            incident=incident,
            outcome="retried",
            app_id=event.entry.app_id,
            ledger_id=event.entry.ledger_id,
        )

    async def _drop_with_incident(
        self,
        *,
        reason: str,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent | None = None,
        key_id: str | None = None,
        event_id: str | None = None,
        halt_stream: bool = True,
        app_id: str | None = None,
        ledger_id: str | None = None,
        source: str | None = None,
    ) -> ProcessResult:
        if halt_stream and event is not None:
            incident = await self._worm.halt_stream(
                reason=reason,
                raw_event=raw_event,
                event=event,
            )
        else:
            incident = await self._incidents.record_incident(
                reason=reason,
                raw_event=raw_event,
                event=event,
                key_id=key_id,
                event_id=event_id,
                app_id=app_id,
                ledger_id=ledger_id,
            )
        return ProcessResult(
            action="DROP",
            detail=incident.reason,
            incident=incident,
            outcome="dropped",
            app_id=incident.app_id or app_id,
            ledger_id=incident.ledger_id or ledger_id,
            source=source,
        )

    async def _run_incoming(self, coro: Awaitable[IncomingResult]) -> ProcessResult:
        app_id: str | None = None
        ledger_id: str | None = None
        source: str | None = None
        try:
            outcome = await coro
            if isinstance(outcome, VerifiedEntry):
                entry = outcome.event.entry
                app_id, ledger_id, source = entry.app_id, entry.ledger_id, outcome.source
                async with self._stream_locks.acquire(
                    (entry.app_id, entry.ledger_id, entry.stream_key)
                ):
                    res = await self._apply_state_machine(outcome.raw_event, outcome.event)
                return replace(res, source=source) if source is not None else res
            if isinstance(outcome, VerifiedHeadAttestation):
                data = outcome.event.attestation
                app_id, ledger_id, source = data.app_id, data.ledger_id, outcome.source
                att = await self._attestations.apply(outcome)
                if att.incidents:
                    return ProcessResult(
                        action="DROP",
                        detail=f"attestation_incidents:{len(att.incidents)}:{att.summary}",
                        incident=att.incidents[0],
                        outcome="dropped",
                        app_id=app_id,
                        ledger_id=ledger_id,
                        source=source,
                    )
                return ProcessResult(
                    action="SUCCESS",
                    detail=f"attestation_checked:{att.summary}",
                    outcome="attestation",
                    app_id=app_id,
                    ledger_id=ledger_id,
                    source=source,
                )
            rejected = cast(RejectedEvent, outcome)
            rej_app, rej_ledger = _rejected_stream_ids(rejected)
            app_id, ledger_id, source = rej_app, rej_ledger, rejected.source
            entry_ev = (
                rejected.event if isinstance(rejected.event, LedgerEntryAppendedEvent) else None
            )
            return await self._drop_with_incident(
                reason=rejected.detail,
                raw_event=rejected.raw_event,
                event=entry_ev,
                key_id=rejected.key_id,
                event_id=rejected.event_id,
                halt_stream=False,
                app_id=rej_app,
                ledger_id=rej_ledger,
                source=source,
            )
        except _TRANSIENT_ERRORS as exc:
            return ProcessResult(
                action="RETRY",
                detail=str(exc),
                outcome="retried",
                app_id=app_id,
                ledger_id=ledger_id,
                source=source,
            )

    async def handle_bytes(self, raw: bytes) -> ProcessResult:
        """Decode raw JSON bytes and process a Dapr CloudEvent or unwrapped event."""
        return await self._run_incoming(
            verify_incoming(
                raw, key_resolver=self._key_resolver, policy=self._policy, accept_attestations=True
            )
        )

    async def handle_event(self, payload: dict[str, Any]) -> ProcessResult:
        """Process a Dapr CloudEvent envelope or unwrapped event dict."""
        return await self._run_incoming(
            verify_incoming(
                payload,
                key_resolver=self._key_resolver,
                policy=self._policy,
                accept_attestations=True,
            )
        )

    async def process_raw_event(self, raw_event: dict[str, Any]) -> ProcessResult:
        """Process an unwrapped LedgerEntryAppendedEvent dict."""
        return await self._run_incoming(
            verify_incoming_entry(raw_event, key_resolver=self._key_resolver, policy=self._policy)
        )

    async def _apply_state_machine(
        self, raw_event: dict[str, Any], event: LedgerEntryAppendedEvent
    ) -> ProcessResult:
        entry = event.entry
        stream_id = (entry.app_id, entry.ledger_id, entry.stream_key)
        state = await self._worm.heal(*stream_id, for_version=entry.version)
        if isinstance(state, HaltedStream):
            healed_inc = state.halt_incident if state.healed_halt else None
            if healed_inc is not None and healed_inc.event_id == _cap_str(event.event_id):
                return ProcessResult(
                    action="DROP",
                    detail=healed_inc.reason,
                    incident=healed_inc,
                    outcome="dropped",
                    app_id=entry.app_id,
                    ledger_id=entry.ledger_id,
                )
            return await self._drop_with_incident(
                reason=f"stream_halted:{state.cursor.halted_reason or ''}",
                raw_event=raw_event,
                event=event,
                halt_stream=False,
            )
        if isinstance(state, EmptyStream):
            return await self._handle_empty_stream(raw_event, event, state=state)

        can_reset = await self._policy_seal.allows_entry_chain_reset(entry)
        cursor, prev_cp = state.cursor, state.tip

        if entry.version < prev_cp.start_version:
            return await self._drop_with_incident(
                reason=f"version_before_start:{entry.version}<{prev_cp.start_version}",
                raw_event=raw_event,
                event=event,
            )

        if entry.version <= cursor.last_version:
            existing = await self._storage.get_checkpoint(*stream_id, entry.version)
            if existing is not None and checkpoint_matches_event(existing, event):
                self._incidents.record_duplicate_accepted()
                detail = (
                    "recovered_existing_checkpoint"
                    if state.cursor_advanced
                    else "duplicate_accepted"
                )
                return ProcessResult(
                    action="SUCCESS",
                    detail=detail,
                    outcome="duplicate",
                    app_id=entry.app_id,
                    ledger_id=entry.ledger_id,
                )
            return await self._drop_with_incident(
                reason=(
                    f"fork_detected:v{entry.version}"
                    if existing is not None
                    else f"checkpoint_missing_for_known_version:v{entry.version}"
                ),
                raw_event=raw_event,
                event=event,
            )

        if entry.version > cursor.last_version + 1:
            return await self._defer_version_gap(
                raw_event=raw_event,
                event=event,
                expected_version=cursor.last_version + 1,
                detail=f"version_gap:expected_{cursor.last_version + 1}_got_{entry.version}",
            )

        is_chain_reset = False
        if entry.prev_hash != prev_cp.entry_hash:
            recovery = await self._worm.recover_checkpoint(event, state=state)
            if recovery == "recovered":
                self._incidents.record_duplicate_accepted()
                return ProcessResult(
                    action="SUCCESS",
                    detail="recovered_existing_checkpoint",
                    outcome="duplicate",
                    app_id=entry.app_id,
                    ledger_id=entry.ledger_id,
                )
            if recovery == "fork":
                return await self._drop_with_incident(
                    reason=f"fork_detected:v{entry.version}",
                    raw_event=raw_event,
                    event=event,
                )
            if can_reset and entry.allow_chain_reset and entry.prev_hash is None:
                is_chain_reset = True
                await self._incidents.record_incident(
                    reason=f"chain_reset_detected:v{entry.version}_after_v{cursor.last_version}",
                    raw_event=raw_event,
                    event=event,
                )
            else:
                return await self._drop_with_incident(
                    reason="prev_hash_mismatch",
                    raw_event=raw_event,
                    event=event,
                )

        return await self._persist_checkpoint(
            raw_event=raw_event,
            event=event,
            state=state,
            chain_reset=is_chain_reset,
        )

    async def _handle_empty_stream(
        self,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent,
        *,
        state: EmptyStream,
    ) -> ProcessResult:
        entry = event.entry
        pinned = self._policy.expected_start_version(
            entry.app_id, entry.ledger_id, entry.stream_key
        )
        if pinned is not None and entry.version != pinned:
            if entry.version > pinned:
                return await self._defer_version_gap(
                    raw_event=raw_event,
                    event=event,
                    expected_version=pinned,
                    detail=f"waiting_for_pinned_start_version:{pinned}",
                )
            return await self._drop_with_incident(
                reason=f"start_version_below_pin:{entry.version}<{pinned}",
                raw_event=raw_event,
                event=event,
            )

        if entry.version == 1 and entry.prev_hash is not None:
            return await self._drop_with_incident(
                reason="invalid_genesis_prev_hash",
                raw_event=raw_event,
                event=event,
            )

        if entry.version > 1 and entry.prev_hash is None:
            return await self._drop_with_incident(
                reason="invalid_non_genesis_prev_hash",
                raw_event=raw_event,
                event=event,
            )

        await self._policy_seal.allows_entry_chain_reset(entry, is_empty_stream=True)
        return await self._persist_checkpoint(
            raw_event=raw_event,
            event=event,
            state=state,
        )

    async def _persist_checkpoint(
        self,
        *,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent,
        state: EmptyStream | ActiveStream,
        chain_reset: bool = False,
    ) -> ProcessResult:
        entry = event.entry
        result = await self._worm.commit_checkpoint(event, state=state, chain_reset=chain_reset)
        if result.outcome == "created":
            self._incidents.record_checkpoint_written(accepted_at=result.record.accepted_at)
            return ProcessResult(
                action="SUCCESS",
                detail="checkpoint_created",
                outcome="written",
                app_id=entry.app_id,
                ledger_id=entry.ledger_id,
            )
        if result.outcome == "recovered":
            self._incidents.record_duplicate_accepted()
            return ProcessResult(
                action="SUCCESS",
                detail="recovered_existing_checkpoint",
                outcome="duplicate",
                app_id=entry.app_id,
                ledger_id=entry.ledger_id,
            )
        if result.outcome == "missing":
            return await self._drop_with_incident(
                reason=f"checkpoint_missing_for_known_version:v{entry.version}",
                raw_event=raw_event,
                event=event,
            )
        return await self._drop_with_incident(
            reason=f"fork_detected:v{entry.version}", raw_event=raw_event, event=event
        )

    async def process_head_attestation(self, raw_event: dict[str, Any]) -> ProcessResult:
        """Compare a producer's signed Head Attestation with the checkpointed stream state.

        Unauthenticated or invalid attestations are recorded as incidents but never halt a
        stream. A validly signed attestation that shows an older head than the receiver has
        checkpointed (`rollback_detected`) or a different hash at a checkpointed version
        (`fork_detected`) records an incident and halts that stream.
        """
        return await self._run_incoming(
            verify_incoming_attestation(
                raw_event, key_resolver=self._key_resolver, policy=self._policy
            )
        )

    async def get_cursor(self, app_id: str, ledger_id: str, stream_key: str) -> StreamCursor | None:
        state = await self._worm.inspect(app_id, ledger_id, stream_key, fast_forward=True)
        return state.cursor

    async def list_cursors(
        self,
        *,
        app_id: str | None = None,
        ledger_id: str | None = None,
        status: Literal["active", "halted"] | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> StreamCursorPage:
        """List stream cursors with optional app/ledger/status filters and offset pagination."""
        if app_id is not None:
            app_id = validate_identifier(app_id, field_name="app_id")
        if ledger_id is not None:
            ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        if status is not None and status not in ("active", "halted"):
            raise ValueError(f"Unsupported cursor status filter: {status!r}")
        if limit < 1:
            raise ValueError("limit must be >= 1")
        if offset < 0:
            raise ValueError("offset must be >= 0")

        await self._policy_seal.sync_seals()
        cursors = await self._worm.list_cursors(app_id=app_id, ledger_id=ledger_id)
        filtered = cursors if status is None else [c for c in cursors if c.status == status]
        page = filtered[offset : offset + limit]
        return StreamCursorPage(
            items=page,
            total=len(filtered),
            limit=limit,
            offset=offset,
            has_more=(offset + len(page)) < len(filtered),
        )

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        return await self._storage.get_checkpoint(app_id, ledger_id, stream_key, version)

    async def list_incidents(
        self,
        *,
        app_id: str | None = None,
        ledger_id: str | None = None,
        stream_key: str | None = None,
        halted: bool | None = None,
        limit: int = 100,
        offset: int = 0,
        cursor: str | None = None,
    ) -> SecurityIncidentPage:
        """List security incidents with optional filters and offset or cursor pagination."""
        q = validate_incident_query(
            app_id=app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            halted=halted,
            limit=limit,
            offset=offset,
            cursor=cursor,
        )
        incidents = await self._storage.list_incidents(limit=None)
        filtered = [
            inc
            for inc in incidents
            if (q.app_id is None or inc.app_id == q.app_id)
            and (q.ledger_id is None or inc.ledger_id == q.ledger_id)
            and (q.stream_key is None or inc.stream_key == q.stream_key)
            and (q.halted is None or inc.halted is q.halted)
        ]
        total = len(filtered)
        if q.cursor_key is not None:
            remaining = [
                inc for inc in filtered if (inc.detected_at, inc.incident_id) < q.cursor_key
            ]
            page = remaining[: q.limit]
            has_more = len(remaining) > len(page)
        else:
            page = filtered[q.offset : q.offset + q.limit]
            has_more = (q.offset + len(page)) < total
        next_cursor = (
            encode_incident_cursor(page[-1].detected_at, page[-1].incident_id)
            if has_more and page
            else None
        )
        return SecurityIncidentPage(
            items=page,
            total=total,
            limit=q.limit,
            offset=q.offset,
            cursor=q.cursor,
            next_cursor=next_cursor,
            has_more=has_more,
        )

    async def get_metrics(self) -> MetricsSummary:
        await self._policy_seal.sync_seals()
        cursors = await self._worm.list_cursors()
        return self._incidents.build_metrics_summary(cursors)
