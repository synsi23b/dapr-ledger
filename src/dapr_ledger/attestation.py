from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal

from dapr_ledger._internal import KeyedAsyncLock, parse_utc_timestamp
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.incidents import IncidentTracker, StreamId
from dapr_ledger.models import (
    CheckpointRecord,
    HeadAttestationEvent,
    LedgerEntryData,
    SecurityIncident,
    StreamCursor,
    StreamHead,
)
from dapr_ledger.policy import ReceiverChainResetSeal
from dapr_ledger.storage import CheckpointStorage
from dapr_ledger.verification import VerifiedHeadAttestation
from dapr_ledger.worm_state import heal_worm_stream, resolve_authoritative_cursors

MAX_INFLIGHT_ATTESTATION_CHUNKS = 64
AttestationBatchKey = tuple[str, str, str, str, int]
RollbackSkewDecision = Literal["skipped", "stale", "rollback"]


def evaluate_rollback_skew(
    lost_timestamp: str, *, attested_at: datetime, clock_skew: timedelta
) -> RollbackSkewDecision:
    """Classify whether an attested head older than a checkpointed entry is stale or a rollback."""
    try:
        lost_at = parse_utc_timestamp(lost_timestamp)[1]
    except (TypeError, ValueError):
        return "skipped"
    if lost_at + clock_skew > attested_at:
        return "stale"
    return "rollback"


@dataclass(frozen=True, slots=True)
class AttestationOutcome:
    counts: dict[str, int]
    incidents: tuple[SecurityIncident, ...] = ()

    @property
    def summary(self) -> str:
        return ",".join(f"{k}={v}" for k, v in sorted(self.counts.items())) or "empty"


class AttestationEvaluator:
    """Evaluates signed Head Attestations and reassembles multi-chunk batches."""

    def __init__(
        self,
        *,
        storage: CheckpointStorage,
        policy: AllowlistPolicy,
        policy_seal: ReceiverChainResetSeal,
        incidents: IncidentTracker,
        stream_locks: KeyedAsyncLock[StreamId],
        clock_skew_seconds: float = 60.0,
    ) -> None:
        if clock_skew_seconds < 0:
            raise ValueError("attestation_clock_skew_seconds must be >= 0")
        self._storage = storage
        self._policy = policy
        self._policy_seal = policy_seal
        self._incidents = incidents
        self._stream_locks = stream_locks
        self.clock_skew = timedelta(seconds=clock_skew_seconds)
        self._chunks: dict[AttestationBatchKey, dict[int, set[str]]] = {}

    @property
    def inflight_batch_count(self) -> int:
        return len(self._chunks)

    def record_chunk(
        self,
        *,
        app_id: str,
        ledger_id: str,
        batch_id: str | None,
        attested_at_iso: str,
        chunk_index: int | None,
        total_chunks: int | None,
        stream_keys: set[str],
    ) -> tuple[AttestationBatchKey | None, set[str] | None]:
        """Record an attestation chunk and return all stream keys when the batch is complete."""
        eff_index = chunk_index if chunk_index is not None else 0
        eff_total = total_chunks if total_chunks is not None else 1
        if eff_total == 1:
            return None, stream_keys
        batch_key = (app_id, ledger_id, batch_id or "", attested_at_iso, eff_total)
        if batch_key not in self._chunks and len(self._chunks) >= MAX_INFLIGHT_ATTESTATION_CHUNKS:
            self._chunks.pop(next(iter(self._chunks)), None)
        chunk_map = self._chunks.setdefault(batch_key, {})
        chunk_map[eff_index] = stream_keys
        complete_keys = set().union(*chunk_map.values()) if len(chunk_map) == eff_total else None
        return batch_key, complete_keys

    async def apply(self, verified: VerifiedHeadAttestation) -> AttestationOutcome:
        await self._policy_seal.sync_seals()
        event = verified.event
        raw_event = verified.raw_event
        data = event.attestation
        attested_at_dt = verified.attested_at

        self._incidents.record_attestation_verified()
        counts: dict[str, int] = {}
        incidents: list[SecurityIncident] = []

        def _tally(outcome: str | SecurityIncident) -> None:
            if isinstance(outcome, SecurityIncident):
                incidents.append(outcome)
                label = "incident"
            else:
                label = outcome
            counts[label] = counts.get(label, 0) + 1

        for head in data.heads:
            async with self._stream_locks.acquire((data.app_id, data.ledger_id, head.stream_key)):
                _tally(await self.check_head(raw_event, event, head, attested_at=attested_at_dt))

        batch_key, complete_keys = self.record_chunk(
            app_id=data.app_id,
            ledger_id=data.ledger_id,
            batch_id=data.batch_id,
            attested_at_iso=verified.attested_at_iso,
            chunk_index=data.chunk_index,
            total_chunks=data.total_chunks,
            stream_keys={h.stream_key for h in data.heads},
        )
        if complete_keys is not None:
            cursors = await resolve_authoritative_cursors(self._storage)
            for cur in cursors:
                if (
                    cur.app_id == data.app_id
                    and cur.ledger_id == data.ledger_id
                    and cur.status == "active"
                    and cur.stream_key not in complete_keys
                ):
                    async with self._stream_locks.acquire(
                        (data.app_id, data.ledger_id, cur.stream_key)
                    ):
                        _tally(
                            await self.check_missing_stream(
                                raw_event,
                                event,
                                cur.stream_key,
                                attested_at=attested_at_dt,
                                probe_versions=(1, cur.start_version, cur.last_version),
                            )
                        )
            if batch_key is not None:
                self._chunks.pop(batch_key, None)

        return AttestationOutcome(counts=counts, incidents=tuple(incidents))

    async def check_head(
        self,
        raw_event: dict[str, Any],
        event: HeadAttestationEvent,
        head: StreamHead,
        *,
        attested_at: datetime,
    ) -> str | SecurityIncident:
        data = event.attestation
        stream_id = (data.app_id, data.ledger_id, head.stream_key)
        pinned = self._policy.expected_start_version(data.app_id, data.ledger_id, head.stream_key)
        probes = [1, head.version]
        if pinned is not None and pinned > 1:
            probes.append(pinned)

        state = await heal_worm_stream(
            self._storage,
            data.app_id,
            data.ledger_id,
            head.stream_key,
            probe_versions=probes,
            fast_forward=True,
        )
        self._incidents.observe_worm_state(stream_id, state)
        if state.status == "halted":
            return "skipped"
        if state.status == "empty" or state.cursor is None:
            if pinned is not None and head.version < pinned:
                return "skipped"
            expected_v = pinned if pinned is not None else 0
            exp_label = str(expected_v) if expected_v >= 1 else "start"
            incident = await self._incidents.check_gap_timeout(
                stream_id=stream_id,
                expected_version=expected_v,
                reason=f"version_gap_timeout:expected_{exp_label}_attested_{head.version}",
                raw_event=raw_event,
                version=head.version,
                key_id=event.key_id,
                event_id=event.event_id,
            )
            return incident if incident is not None else "unknown_stream"

        cursor = state.cursor
        if head.version < cursor.start_version:
            first_cp = await self._storage.get_checkpoint(
                data.app_id, data.ledger_id, head.stream_key, cursor.start_version
            )
            if first_cp is None:
                return "skipped"
            return await self._check_rollback_skew(
                raw_event=raw_event,
                event=event,
                cursor=cursor,
                lost_cp=first_cp,
                attested_at=attested_at,
                reason=f"rollback_detected:attested_v{head.version}_checkpointed_v{cursor.last_version}",
            )
        if head.version > cursor.last_version:
            expected_v = cursor.last_version + 1
            incident = await self._incidents.check_gap_timeout(
                stream_id=stream_id,
                expected_version=expected_v,
                reason=f"version_gap_timeout:expected_{expected_v}_attested_{head.version}",
                raw_event=raw_event,
                version=head.version,
                key_id=event.key_id,
                event_id=event.event_id,
            )
            return incident if incident is not None else "producer_ahead"

        checkpoint = await self._storage.get_checkpoint(
            data.app_id, data.ledger_id, head.stream_key, head.version
        )
        if checkpoint is None:
            return "skipped"
        if checkpoint.entry_hash != head.entry_hash:
            can_reset = await self._policy_seal.allows_chain_reset(data.app_id, data.ledger_id)
            return await self._incidents.record_incident(
                reason=f"fork_detected:attested_v{head.version}_hash_differs",
                raw_event=raw_event,
                entry=checkpoint.entry,
                key_id=event.key_id,
                event_id=event.event_id,
                halt_stream=not can_reset,
            )
        if head.version == cursor.last_version:
            self._incidents.clear_gap(stream_id)
            return "in_sync"

        next_cp = await self._storage.get_checkpoint(
            data.app_id, data.ledger_id, head.stream_key, head.version + 1
        )
        if next_cp is None:
            return "skipped"
        return await self._check_rollback_skew(
            raw_event=raw_event,
            event=event,
            cursor=cursor,
            lost_cp=next_cp,
            attested_at=attested_at,
            reason=f"rollback_detected:attested_v{head.version}_checkpointed_v{cursor.last_version}",
            ref_entry=checkpoint.entry,
        )

    async def _check_rollback_skew(
        self,
        *,
        raw_event: dict[str, Any],
        event: HeadAttestationEvent,
        cursor: StreamCursor,
        lost_cp: CheckpointRecord,
        attested_at: datetime,
        reason: str,
        ref_entry: LedgerEntryData | None = None,
    ) -> str | SecurityIncident:
        decision = evaluate_rollback_skew(
            lost_cp.entry.timestamp, attested_at=attested_at, clock_skew=self.clock_skew
        )
        if decision != "rollback":
            return decision
        if ref_entry is None:
            data = event.attestation
            latest_cp = (
                await self._storage.get_checkpoint(
                    data.app_id, data.ledger_id, cursor.stream_key, cursor.last_version
                )
                if cursor.last_version != lost_cp.entry.version
                else lost_cp
            )
            ref_entry = (latest_cp or lost_cp).entry
        can_reset = await self._policy_seal.allows_chain_reset(
            event.attestation.app_id, event.attestation.ledger_id
        )
        return await self._incidents.record_incident(
            reason=reason,
            raw_event=raw_event,
            entry=ref_entry,
            key_id=event.key_id,
            event_id=event.event_id,
            halt_stream=not can_reset,
        )

    async def check_missing_stream(
        self,
        raw_event: dict[str, Any],
        event: HeadAttestationEvent,
        stream_key: str,
        *,
        attested_at: datetime,
        probe_versions: Iterable[int] = (),
    ) -> str | SecurityIncident:
        data = event.attestation
        stream_id = (data.app_id, data.ledger_id, stream_key)
        pinned = self._policy.expected_start_version(data.app_id, data.ledger_id, stream_key)
        probes = [1, *probe_versions]
        if pinned is not None and pinned > 1:
            probes.append(pinned)
        state = await heal_worm_stream(
            self._storage,
            data.app_id,
            data.ledger_id,
            stream_key,
            probe_versions=probes,
            fast_forward=True,
        )
        self._incidents.observe_worm_state(stream_id, state)
        if state.status != "active" or state.cursor is None:
            return "skipped"
        cursor = state.cursor
        first_cp = await self._storage.get_checkpoint(
            data.app_id, data.ledger_id, stream_key, cursor.start_version
        )
        if first_cp is None:
            return "skipped"
        return await self._check_rollback_skew(
            raw_event=raw_event,
            event=event,
            cursor=cursor,
            lost_cp=first_cp,
            attested_at=attested_at,
            reason=f"rollback_detected:attested_missing_checkpointed_v{cursor.last_version}",
        )
