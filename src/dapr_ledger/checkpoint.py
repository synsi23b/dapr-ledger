from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal, cast

from dapr_ledger._internal import KeyedAsyncLock, _cap_str, parse_utc_timestamp, utc_now_iso
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.attestation import AttestationEvaluator
from dapr_ledger.errors import (
    BlobAlreadyExistsError,
    KeyResolutionTransientError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.incidents import IncidentTracker, StreamId
from dapr_ledger.models import (
    CheckpointRecord,
    LedgerEntryAppendedEvent,
    MetricsSummary,
    SecurityIncident,
    StreamCursor,
    StreamCursorPage,
    validate_identifier,
)
from dapr_ledger.policy import ReceiverChainResetSeal
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import CheckpointStorage, validate_incident_limit
from dapr_ledger.verification import (
    IncomingResult,
    RejectedEvent,
    VerifiedEntry,
    VerifiedHeadAttestation,
    checkpoint_matches_event,
    compute_checkpoint_hash,
    verify_incoming,
    verify_incoming_attestation,
    verify_incoming_entry,
)
from dapr_ledger.worm_state import (
    active_cursor,
    checked_tip,
    heal_worm_stream,
    resolve_authoritative_cursors,
    resolve_worm_stream,
)


@dataclass(frozen=True)
class ProcessResult:
    """Dapr pub/sub handler result telling the sidecar whether to accept, retry, or drop."""

    action: Literal["SUCCESS", "RETRY", "DROP"]
    detail: str
    incident: SecurityIncident | None = None


_TRANSIENT_ERRORS = (StorageUnavailableError, PreconditionFailedError, KeyResolutionTransientError)
_BASELINE_RESERVATION_TTL_SECONDS = 30.0
_BASELINE_RESERVATION_SKEW_SECONDS = 5.0


def _reservation_active(current: StreamCursor, *, pinned: int | None, now_iso: str) -> bool:
    if pinned is not None and current.start_version != pinned:
        return False
    try:
        _, now_dt = parse_utc_timestamp(now_iso)
        _, res_dt = parse_utc_timestamp(current.updated_at)
    except (TypeError, ValueError):
        return False
    age = (now_dt - res_dt).total_seconds()
    return -_BASELINE_RESERVATION_SKEW_SECONDS <= age <= _BASELINE_RESERVATION_TTL_SECONDS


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
        clock: Callable[[], float] = time.monotonic,
        meter: Any = None,
    ) -> None:
        """`attestation_clock_skew_seconds` must exceed producer clock skew plus the time
        between taking an entry timestamp and committing the entry (includes signing)."""
        self._storage = storage
        self._key_resolver = key_resolver
        self._policy = policy
        self._stream_locks: KeyedAsyncLock[StreamId] = KeyedAsyncLock()
        self._policy_seal = ReceiverChainResetSeal(storage, policy)
        self._incidents = IncidentTracker(
            storage,
            gap_timeout_seconds=gap_timeout_seconds,
            clock=clock,
            meter=meter,
        )
        self._attestations = AttestationEvaluator(
            storage=storage,
            policy=policy,
            policy_seal=self._policy_seal,
            incidents=self._incidents,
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
        return ProcessResult(action="RETRY", detail=detail, incident=incident)

    async def _drop_with_incident(
        self,
        *,
        reason: str,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent | None = None,
        key_id: str | None = None,
        event_id: str | None = None,
        halt_stream: bool = True,
    ) -> ProcessResult:
        incident = await self._incidents.record_incident(
            reason=reason,
            raw_event=raw_event,
            event=event,
            key_id=key_id,
            event_id=event_id,
            halt_stream=halt_stream,
        )
        return ProcessResult(action="DROP", detail=incident.reason, incident=incident)

    async def _run_incoming(self, coro: Awaitable[IncomingResult]) -> ProcessResult:
        try:
            outcome = await coro
            if isinstance(outcome, VerifiedEntry):
                entry = outcome.event.entry
                async with self._stream_locks.acquire(
                    (entry.app_id, entry.ledger_id, entry.stream_key)
                ):
                    return await self._apply_state_machine(outcome.raw_event, outcome.event)
            if isinstance(outcome, VerifiedHeadAttestation):
                att = await self._attestations.apply(outcome)
                if att.incidents:
                    return ProcessResult(
                        action="DROP",
                        detail=f"attestation_incidents:{len(att.incidents)}:{att.summary}",
                        incident=att.incidents[0],
                    )
                return ProcessResult(action="SUCCESS", detail=f"attestation_checked:{att.summary}")
            rejected = cast(RejectedEvent, outcome)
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
            )
        except _TRANSIENT_ERRORS as exc:
            return ProcessResult(action="RETRY", detail=str(exc))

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
        pinned = self._policy.expected_start_version(*stream_id)
        probes = (1, entry.version - 1, entry.version, pinned or 1)
        state = await heal_worm_stream(
            self._storage,
            *stream_id,
            probe_versions=probes,
            fast_forward_if_above=entry.version,
        )
        self._incidents.observe_worm_state(stream_id, state)
        if state.status == "halted":
            healed_inc = state.halt_incident if state.healed_halt else None
            if healed_inc is not None and healed_inc.event_id == _cap_str(event.event_id):
                return ProcessResult(action="DROP", detail=healed_inc.reason, incident=healed_inc)
            halted_reason = state.cursor.halted_reason if state.cursor is not None else ""
            return await self._drop_with_incident(
                reason=f"stream_halted:{halted_reason}",
                raw_event=raw_event,
                event=event,
                halt_stream=False,
            )
        if state.status == "empty" or state.cursor is None or state.tip is None:
            return await self._handle_empty_stream(raw_event, event, etag=state.etag)

        can_reset = await self._policy_seal.allows_entry_chain_reset(entry)
        cursor, etag, prev_cp = state.cursor, state.etag, state.tip

        if entry.version < prev_cp.start_version:
            return await self._drop_with_incident(
                reason=f"version_before_start:{entry.version}<{prev_cp.start_version}",
                raw_event=raw_event,
                event=event,
            )

        if entry.version <= cursor.last_version:
            existing = await self._storage.get_checkpoint(*stream_id, entry.version)
            if existing is not None and checkpoint_matches_event(existing, event):
                if state.cursor_advanced:
                    self._incidents.record_checkpoint_recovered(stream_id)
                    return ProcessResult(action="SUCCESS", detail="recovered_existing_checkpoint")
                self._incidents.record_duplicate_accepted()
                return ProcessResult(action="SUCCESS", detail="duplicate_accepted")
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
            existing = await self._storage.get_checkpoint(*stream_id, entry.version)
            if existing is not None:
                if (
                    existing.start_version == prev_cp.start_version
                    and existing.prev_checkpoint_hash == prev_cp.checkpoint_hash
                    and checkpoint_matches_event(existing, event)
                ):
                    tip = await checked_tip(self._storage, existing)
                    await self._storage.put_cursor(
                        active_cursor(tip, updated_at=utc_now_iso()), etag
                    )
                    self._incidents.record_checkpoint_recovered(stream_id)
                    return ProcessResult(action="SUCCESS", detail="recovered_existing_checkpoint")
                if existing.prev_checkpoint_hash == prev_cp.checkpoint_hash:
                    await heal_worm_stream(self._storage, *stream_id, fast_forward=True)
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
                    halt_stream=False,
                )
            else:
                return await self._drop_with_incident(
                    reason="prev_hash_mismatch",
                    raw_event=raw_event,
                    event=event,
                )

        return await self._persist_checkpoint_and_cursor(
            raw_event=raw_event,
            event=event,
            start_version=prev_cp.start_version,
            prev_checkpoint_hash=prev_cp.checkpoint_hash,
            chain_reset=is_chain_reset,
            etag=etag,
        )

    async def _handle_empty_stream(
        self,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent,
        *,
        etag: str | None = None,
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
        return await self._persist_checkpoint_and_cursor(
            raw_event=raw_event,
            event=event,
            start_version=entry.version,
            prev_checkpoint_hash=None,
            etag=etag,
        )

    async def _persist_checkpoint_and_cursor(
        self,
        *,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent,
        start_version: int,
        prev_checkpoint_hash: str | None,
        chain_reset: bool = False,
        etag: str | None,
    ) -> ProcessResult:
        entry = event.entry
        stream_id = (entry.app_id, entry.ledger_id, entry.stream_key)
        now = utc_now_iso()
        checkpoint_hash = compute_checkpoint_hash(
            entry_hash=event.entry_hash,
            prev_checkpoint_hash=prev_checkpoint_hash,
            start_version=start_version,
            key_id=event.key_id,
            algorithm=event.algorithm,
            signature=event.signature,
            chain_reset=chain_reset,
        )
        record = CheckpointRecord(
            format_version=1,
            entry=entry,
            entry_hash=event.entry_hash,
            checkpoint_hash=checkpoint_hash,
            prev_checkpoint_hash=prev_checkpoint_hash,
            start_version=start_version,
            chain_reset=chain_reset,
            key_id=event.key_id,
            algorithm=event.algorithm,
            signature=event.signature,
            accepted_at=now,
        )

        if prev_checkpoint_hash is None:
            # Reserve the baseline with cursor CAS before writing any version-specific blob.
            # A retry may finish a crashed initializer, but only at its reserved version.
            pending = active_cursor(record).model_copy(
                update={"last_version": 0, "last_entry_hash": "", "last_checkpoint_hash": ""}
            )
            current, seen = await self._storage.get_cursor(*stream_id)
            if seen != etag:
                raise PreconditionFailedError("Concurrent stream initialization")
            if (
                current
                and current.status == "active"
                and current.last_version == 0
                and _reservation_active(
                    current,
                    pinned=self._policy.expected_start_version(*stream_id),
                    now_iso=now,
                )
            ):
                if current.start_version != start_version:
                    raise PreconditionFailedError("Waiting for reserved stream baseline")
            else:
                await self._storage.put_cursor(pending, etag)
                current, etag = await self._storage.get_cursor(*stream_id)
                if current != pending or etag is None:
                    raise PreconditionFailedError("Concurrent stream initialization")

        created_blob = False
        try:
            await self._storage.put_checkpoint_if_absent(record)
            created_blob = True
        except BlobAlreadyExistsError:
            existing = await self._storage.get_checkpoint(*stream_id, entry.version)
            if existing is None:
                return await self._drop_with_incident(
                    reason=f"checkpoint_missing_for_known_version:v{entry.version}",
                    raw_event=raw_event,
                    event=event,
                )
            if (
                existing.start_version != start_version
                or existing.prev_checkpoint_hash != prev_checkpoint_hash
                or existing.chain_reset != chain_reset
                or not checkpoint_matches_event(existing, event)
            ):
                if existing.prev_checkpoint_hash == prev_checkpoint_hash:
                    await heal_worm_stream(self._storage, *stream_id, fast_forward=True)
                return await self._drop_with_incident(
                    reason=f"fork_detected:v{entry.version}", raw_event=raw_event, event=event
                )
            record = await checked_tip(self._storage, existing)

        await self._storage.put_cursor(active_cursor(record, updated_at=now), etag)

        if created_blob:
            self._incidents.record_checkpoint_written(stream_id, accepted_at=now)
            return ProcessResult(action="SUCCESS", detail="checkpoint_created")

        self._incidents.record_checkpoint_recovered(stream_id)
        return ProcessResult(action="SUCCESS", detail="recovered_existing_checkpoint")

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
        state = await resolve_worm_stream(
            self._storage, app_id, ledger_id, stream_key, fast_forward=True
        )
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
        cursors = await resolve_authoritative_cursors(self._storage)
        filtered = [
            c
            for c in cursors
            if (app_id is None or c.app_id == app_id)
            and (ledger_id is None or c.ledger_id == ledger_id)
            and (status is None or c.status == status)
        ]
        filtered.sort(key=lambda c: (c.app_id, c.ledger_id, c.stream_key))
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

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        if validate_incident_limit(limit) == 0:
            return []
        return await self._storage.list_incidents(limit=limit)

    async def get_metrics(self) -> MetricsSummary:
        await self._policy_seal.sync_seals()
        cursors = await resolve_authoritative_cursors(self._storage)
        return self._incidents.build_metrics_summary(cursors)
