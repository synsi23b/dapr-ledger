from __future__ import annotations

import hashlib
import json
import logging
import sys
import time
import uuid
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from dapr_ledger._internal import _cap_str, utc_now_iso
from dapr_ledger.jcs import MAX_SAFE_INT
from dapr_ledger.models import (
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    MetricsSummary,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.storage import CheckpointStorage
from dapr_ledger.version import __version__
from dapr_ledger.worm_state import WormStreamState, heal_worm_stream, persist_halted_cursor

StreamId = tuple[str, str, str]
MAX_UNTRUSTED_RAW_BYTES = 4096
MAX_RAW_EVENT_DEPTH = 64
INCIDENT_LOGGER_NAME = "dapr_ledger.checkpoint"
OTEL_METER_NAME = "dapr_ledger.checkpoint"

logger = logging.getLogger(INCIDENT_LOGGER_NAME)


def _needs_raw_summary(obj: Any, max_depth: int = MAX_RAW_EVENT_DEPTH) -> bool:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, (dict, list, tuple)):
            if depth >= max_depth:
                return True
            vals = cur.values() if isinstance(cur, dict) else cur
            for v in vals:
                if isinstance(v, (dict, list, tuple)):
                    stack.append((v, depth + 1))
                elif isinstance(v, int) and not isinstance(v, bool) and abs(v) > MAX_SAFE_INT:
                    return True
    return False


def cap_raw_event(raw_event: dict[str, Any]) -> dict[str, Any]:
    """Bound what an unauthenticated sender can make us persist per incident."""
    try:
        encoded = json.dumps(raw_event, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (RecursionError, ValueError, TypeError):
        return {"truncated": True, "unserializable": True}
    if len(encoded) <= MAX_UNTRUSTED_RAW_BYTES and not _needs_raw_summary(raw_event):
        return raw_event
    return {
        "truncated": True,
        "size_bytes": len(encoded),
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "prefix": encoded[:MAX_UNTRUSTED_RAW_BYTES].decode("utf-8", errors="replace"),
    }


@dataclass(slots=True)
class GapState:
    expected_version: int
    first_seen: float
    incident_recorded: bool = False


def _incident_metric_reason(reason: str) -> str:
    return reason.split(":", 1)[0] or "unknown"


def resolve_otel_meter(meter: Any) -> Any:
    if meter is not None:
        return meter
    if "opentelemetry" not in sys.modules:
        return None
    try:
        from opentelemetry import metrics

        return metrics.get_meter(OTEL_METER_NAME, __version__)
    except Exception:
        return None


class IncidentTracker:
    """Tracks Security Incidents, gap-timeout state, receiver metrics, and OTel counters."""

    def __init__(
        self,
        storage: CheckpointStorage,
        *,
        gap_timeout_seconds: float | None = 60.0,
        clock: Callable[[], float] = time.monotonic,
        meter: Any = None,
    ) -> None:
        if gap_timeout_seconds is not None and gap_timeout_seconds <= 0:
            raise ValueError("gap_timeout_seconds must be > 0 or None")
        self._storage = storage
        self._gap_timeout_seconds = gap_timeout_seconds
        self._clock = clock
        self._meter = meter
        self._otel_counters: dict[str, Any] = {}
        self._gap_states: dict[StreamId, GapState] = {}
        self._checkpoints_written = 0
        self._duplicates_accepted = 0
        self._gaps_deferred = 0
        self._gap_timeouts = 0
        self._incidents_recorded = 0
        self._last_accepted_at: str | None = None
        self._attestations_verified = 0
        self._last_attestation_at: str | None = None

    @property
    def pending_gaps(self) -> dict[StreamId, GapState]:
        """Return a snapshot copy of currently tracked version-gap states."""
        return dict(self._gap_states)

    def emit_counter(
        self, name: str, amount: int = 1, attributes: dict[str, Any] | None = None
    ) -> None:
        meter = resolve_otel_meter(self._meter)
        if meter is None:
            return
        try:
            counter = self._otel_counters.get(name)
            if counter is None:
                counter = meter.create_counter(name)
                self._otel_counters[name] = counter
            if attributes:
                counter.add(amount, attributes=attributes)
            else:
                counter.add(amount)
        except Exception:
            return

    async def record_incident(
        self,
        *,
        reason: str,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent | None = None,
        entry: LedgerEntryData | None = None,
        app_id: str | None = None,
        ledger_id: str | None = None,
        stream_key: str | None = None,
        version: int | None = None,
        key_id: str | None = None,
        event_id: str | None = None,
        halt_stream: bool = True,
    ) -> SecurityIncident:
        """Record an incident. Only callers holding a validly signed event may halt a stream;
        non-halting incidents store a size-capped summary of the (untrusted) raw event."""
        if event is not None:
            entry, key_id, event_id = event.entry, event.key_id, event.event_id
        now = utc_now_iso()
        safe_reason = _cap_str(reason, 490) or "unknown"
        halted = bool(halt_stream and entry is not None)
        incident = SecurityIncident(
            incident_id=uuid.uuid4().hex,
            detected_at=now,
            reason=safe_reason,
            app_id=entry.app_id if entry is not None else _cap_str(app_id, 128),
            ledger_id=entry.ledger_id if entry is not None else _cap_str(ledger_id, 128),
            stream_key=entry.stream_key if entry is not None else _cap_str(stream_key, 128),
            version=entry.version if entry is not None else version,
            halted=halted,
            key_id=_cap_str(key_id),
            event_id=_cap_str(event_id),
            raw_event=cap_raw_event(raw_event),
        )
        await self._storage.put_incident(incident)
        self._incidents_recorded += 1
        self.emit_counter(
            "dapr_ledger.incidents_recorded",
            attributes={"reason": _incident_metric_reason(safe_reason), "halted": halted},
        )
        logger.error(
            "Security incident recorded (%s): %s",
            incident.incident_id,
            safe_reason,
            extra={
                "event": "security_incident",
                "incident_id": incident.incident_id,
                "detected_at": incident.detected_at,
                "reason": safe_reason,
                "halt_stream": halted,
                "severity": "critical" if halted else "warning",
                "app_id": incident.app_id,
                "ledger_id": incident.ledger_id,
                "stream_key": incident.stream_key,
                "version": incident.version,
                "key_id": incident.key_id,
                "event_id": incident.event_id,
            },
        )

        if halt_stream and entry is not None:
            await persist_halted_cursor(
                self._storage,
                entry.app_id,
                entry.ledger_id,
                entry.stream_key,
                start_version=entry.version,
                reason=safe_reason,
                halted_at=now,
            )
            self._gap_states.pop((entry.app_id, entry.ledger_id, entry.stream_key), None)
        return incident

    async def check_gap_timeout(
        self,
        *,
        stream_id: StreamId,
        expected_version: int,
        reason: str,
        raw_event: dict[str, Any],
        entry: LedgerEntryData | None = None,
        version: int | None = None,
        key_id: str | None = None,
        event_id: str | None = None,
    ) -> SecurityIncident | None:
        now = self._clock()
        state = self._gap_states.get(stream_id)
        if state is None or state.expected_version != expected_version:
            state = GapState(expected_version=expected_version, first_seen=now)
            self._gap_states[stream_id] = state
        if (
            self._gap_timeout_seconds is None
            or state.incident_recorded
            or (now - state.first_seen) < self._gap_timeout_seconds
        ):
            return None
        incident = await self.record_incident(
            reason=reason,
            raw_event=raw_event,
            entry=entry,
            app_id=stream_id[0],
            ledger_id=stream_id[1],
            stream_key=stream_id[2],
            version=version,
            key_id=key_id,
            event_id=event_id,
            halt_stream=False,
        )
        state.incident_recorded = True
        self._gap_timeouts += 1
        self.emit_counter("dapr_ledger.gap_timeouts")
        return incident

    async def defer_entry_gap(
        self,
        *,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent,
        expected_version: int,
    ) -> SecurityIncident | None:
        self._gaps_deferred += 1
        self.emit_counter("dapr_ledger.gaps_deferred")
        entry = event.entry
        return await self.check_gap_timeout(
            stream_id=(entry.app_id, entry.ledger_id, entry.stream_key),
            expected_version=expected_version,
            reason=f"version_gap_timeout:expected_{expected_version}_got_{entry.version}",
            raw_event=raw_event,
            entry=entry,
            key_id=event.key_id,
            event_id=event.event_id,
        )

    async def heal_stream(
        self,
        stream_id: StreamId,
        *,
        probe_versions: Iterable[int] = (),
        pinned: int | None = None,
        fast_forward: bool = False,
        fast_forward_if_above: int | None = None,
    ) -> WormStreamState:
        """Heal a WORM Stream and clear any tracked version gap when it advances or halts."""
        probes = (*probe_versions, pinned) if pinned is not None and pinned > 1 else probe_versions
        state = await heal_worm_stream(
            self._storage,
            *stream_id,
            probe_versions=probes,
            fast_forward=fast_forward,
            fast_forward_if_above=fast_forward_if_above,
        )
        if state.cursor_advanced or state.status == "halted":
            self._gap_states.pop(stream_id, None)
        return state

    def clear_gap(self, stream_id: StreamId) -> None:
        self._gap_states.pop(stream_id, None)

    def record_checkpoint_written(self, stream_id: StreamId, *, accepted_at: str) -> None:
        self._gap_states.pop(stream_id, None)
        self._checkpoints_written += 1
        self.emit_counter("dapr_ledger.checkpoints_written")
        self._last_accepted_at = accepted_at

    def record_checkpoint_recovered(self, stream_id: StreamId) -> None:
        self._gap_states.pop(stream_id, None)
        self._duplicates_accepted += 1
        self.emit_counter("dapr_ledger.duplicates_accepted")

    def record_duplicate_accepted(self) -> None:
        self._duplicates_accepted += 1
        self.emit_counter("dapr_ledger.duplicates_accepted")

    def record_attestation_verified(self) -> None:
        self._attestations_verified += 1
        self.emit_counter("dapr_ledger.attestations_verified")
        self._last_attestation_at = utc_now_iso()

    def build_metrics_summary(self, cursors: Sequence[StreamCursor]) -> MetricsSummary:
        halted = sum(1 for c in cursors if c.status == "halted")
        return MetricsSummary(
            total_streams=len(cursors),
            active_streams=len(cursors) - halted,
            halted_streams=halted,
            checkpoints_written=self._checkpoints_written,
            duplicates_accepted=self._duplicates_accepted,
            gaps_deferred=self._gaps_deferred,
            gap_timeouts=self._gap_timeouts,
            incidents_recorded=self._incidents_recorded,
            last_accepted_at=self._last_accepted_at,
            attestations_verified=self._attestations_verified,
            last_attestation_at=self._last_attestation_at,
        )
