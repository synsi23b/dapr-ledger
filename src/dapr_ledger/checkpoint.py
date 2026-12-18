from __future__ import annotations

import hashlib
import json
import logging
import sys
import time
import uuid
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal, cast

from dapr_ledger._internal import KeyedAsyncLock, _cap_str, parse_utc_timestamp, utc_now_iso
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.errors import (
    BlobAlreadyExistsError,
    KeyResolutionTransientError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.jcs import _MAX_SAFE_INT
from dapr_ledger.models import (
    AllowlistConfig,
    CheckpointRecord,
    HeadAttestationEvent,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    LedgerPolicyMarker,
    LedgerPolicyRecord,
    MetricsSummary,
    SecurityIncident,
    StreamCursor,
    StreamCursorPage,
    StreamHead,
    validate_identifier,
)
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import CheckpointStorage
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
from dapr_ledger.version import __version__

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ProcessResult:
    """Dapr pub/sub handler result telling the sidecar whether to accept, retry, or drop."""

    action: Literal["SUCCESS", "RETRY", "DROP"]
    detail: str
    incident: SecurityIncident | None = None


def _parse_utc(ts: str) -> datetime:
    return parse_utc_timestamp(ts)[1]


_TRANSIENT_ERRORS = (StorageUnavailableError, PreconditionFailedError, KeyResolutionTransientError)
_MAX_UNTRUSTED_RAW_BYTES = 4096
_MAX_INFLIGHT_ATTESTATION_CHUNKS = 64
_MAX_RAW_EVENT_DEPTH = 64


def _needs_raw_summary(obj: Any, max_depth: int = _MAX_RAW_EVENT_DEPTH) -> bool:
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
                elif isinstance(v, int) and not isinstance(v, bool) and abs(v) > _MAX_SAFE_INT:
                    return True
    return False


def _cap_raw_event(raw_event: dict[str, Any]) -> dict[str, Any]:
    """Bound what an unauthenticated sender can make us persist per incident."""
    try:
        encoded = json.dumps(raw_event, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (RecursionError, ValueError, TypeError):
        return {"truncated": True, "unserializable": True}
    if len(encoded) <= _MAX_UNTRUSTED_RAW_BYTES and not _needs_raw_summary(raw_event):
        return raw_event
    return {
        "truncated": True,
        "size_bytes": len(encoded),
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "prefix": encoded[:_MAX_UNTRUSTED_RAW_BYTES].decode("utf-8", errors="replace"),
    }


@dataclass
class _GapState:
    expected_version: int
    first_seen: float
    incident_recorded: bool = False


@dataclass(frozen=True)
class _ResolvedStreamState:
    status: Literal["empty", "active", "halted"]
    cursor: StreamCursor | None = None
    etag: str | None = None
    tip: CheckpointRecord | None = None
    healed_halt_incident: SecurityIncident | None = None


def _build_halted_cursor(
    cursor: StreamCursor | None,
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    start_version: int,
    reason: str,
    halted_at: str,
    updated_at: str | None = None,
) -> StreamCursor:
    if cursor is None:
        return StreamCursor(
            app_id=app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            start_version=start_version,
            last_version=0,
            last_entry_hash="",
            last_checkpoint_hash="",
            status="halted",
            halted_reason=reason,
            halted_at=halted_at,
            updated_at=updated_at or halted_at,
        )
    if cursor.status == "halted":
        return cursor
    updates: dict[str, Any] = {
        "status": "halted",
        "halted_reason": cursor.halted_reason or reason,
        "halted_at": cursor.halted_at or halted_at,
    }
    if updated_at is not None:
        updates["updated_at"] = updated_at
    return cursor.model_copy(update=updates)


def _incident_metric_reason(reason: str) -> str:
    return reason.split(":", 1)[0] or "unknown"


def _resolve_otel_meter(meter: Any) -> Any:
    if meter is not None:
        return meter
    if "opentelemetry" not in sys.modules:
        return None
    try:
        from opentelemetry import metrics

        return metrics.get_meter("dapr_ledger.checkpoint", __version__)
    except Exception:
        return None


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
        if attestation_clock_skew_seconds < 0:
            raise ValueError("attestation_clock_skew_seconds must be >= 0")
        if gap_timeout_seconds is not None and gap_timeout_seconds <= 0:
            raise ValueError("gap_timeout_seconds must be > 0 or None")
        self._storage = storage
        self._key_resolver = key_resolver
        self._policy = policy
        self._attestation_skew = timedelta(seconds=attestation_clock_skew_seconds)
        self._gap_timeout_seconds = gap_timeout_seconds
        self._clock = clock
        self._meter = meter
        self._otel_counters: dict[str, Any] = {}
        self._stream_locks: KeyedAsyncLock[tuple[str, str, str]] = KeyedAsyncLock()
        self._ledger_locks: KeyedAsyncLock[tuple[str, str]] = KeyedAsyncLock()
        self._sealed_ledgers: set[tuple[str, str]] = set()
        self._warned_policy_ledgers: set[tuple[str, str]] = set()
        self._last_synced_cfg: AllowlistConfig | None = None
        self._gap_states: dict[tuple[str, str, str], _GapState] = {}
        self._attestation_chunks: dict[tuple[str, str, str, str, int], dict[int, set[str]]] = {}
        self._checkpoints_written = 0
        self._duplicates_accepted = 0
        self._gaps_deferred = 0
        self._gap_timeouts = 0
        self._incidents_recorded = 0
        self._last_accepted_at: str | None = None
        self._attestations_verified = 0
        self._last_attestation_at: str | None = None

    async def _seal_ledger_worm(self, app_id: str, ledger_id: str) -> None:
        pair = (app_id, ledger_id)
        if pair in self._sealed_ledgers:
            return
        await self._storage.put_ledger_policy_if_absent(
            LedgerPolicyRecord(
                app_id=app_id,
                ledger_id=ledger_id,
                marker="sealed",
                recorded_at=utc_now_iso(),
            )
        )
        self._sealed_ledgers.add(pair)

    async def _sync_policy_seals(self) -> None:
        cfg = self._policy.active_config()
        if cfg is self._last_synced_cfg:
            return
        for app_id, entry in cfg.apps.items():
            reset_allowed = set(entry.chain_reset_ledgers)
            for ledger_id in entry.ledgers:
                if ledger_id not in reset_allowed:
                    async with self._ledger_locks.acquire((app_id, ledger_id)):
                        await self._seal_ledger_worm(app_id, ledger_id)
        self._last_synced_cfg = cfg

    async def _resolve_ledger_chain_reset(
        self,
        app_id: str,
        ledger_id: str,
        *,
        entry_allows: bool | None = None,
        is_empty_stream_v1: bool = False,
    ) -> bool:
        await self._sync_policy_seals()
        pair = (app_id, ledger_id)
        async with self._ledger_locks.acquire(pair):
            policy_allows = self._policy.allows_chain_reset(app_id, ledger_id)
            if entry_allows is False or not policy_allows:
                await self._seal_ledger_worm(app_id, ledger_id)
                if entry_allows is True and pair not in self._warned_policy_ledgers:
                    self._warned_policy_ledgers.add(pair)
                    logger.error(
                        "Producer sent allow_chain_reset=True for strict/sealed ledger "
                        "%s/%s; sealing WORM policy",
                        app_id,
                        ledger_id,
                    )
                return False
            markers: frozenset[LedgerPolicyMarker] = frozenset()
            if pair not in self._sealed_ledgers:
                markers = await self._storage.get_ledger_policy(app_id, ledger_id)
                if "sealed" in markers:
                    self._sealed_ledgers.add(pair)
            if pair in self._sealed_ledgers:
                if pair not in self._warned_policy_ledgers:
                    self._warned_policy_ledgers.add(pair)
                    logger.error(
                        "chain_reset_ledgers ignored for WORM-sealed ledger "
                        "%s/%s; enforcing strict mode",
                        app_id,
                        ledger_id,
                    )
                return False
            if "opt_in" in markers:
                return True
            existing_cursors = await self._authoritative_cursors()
            has_existing = any(
                c.app_id == app_id and c.ledger_id == ledger_id for c in existing_cursors
            )
            if has_existing or not is_empty_stream_v1:
                await self._seal_ledger_worm(app_id, ledger_id)
                if pair not in self._warned_policy_ledgers:
                    self._warned_policy_ledgers.add(pair)
                    logger.error(
                        "chain_reset_ledgers rejected for non-empty or non-genesis ledger "
                        "%s/%s; sealed WORM policy",
                        app_id,
                        ledger_id,
                    )
                return False
            await self._storage.put_ledger_policy_if_absent(
                LedgerPolicyRecord(
                    app_id=app_id,
                    ledger_id=ledger_id,
                    marker="opt_in",
                    recorded_at=utc_now_iso(),
                )
            )
            return True

    def _emit_counter(
        self, name: str, amount: int = 1, attributes: dict[str, Any] | None = None
    ) -> None:
        meter = _resolve_otel_meter(self._meter)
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

    async def _persist_halted_cursor(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        start_version: int,
        reason: str,
        halted_at: str,
        cursor: StreamCursor | None = None,
        etag: str | None = None,
        fetch_first: bool = True,
        max_retries: int = 3,
    ) -> tuple[StreamCursor, str | None]:
        now = utc_now_iso()
        cur, cur_etag = cursor, etag
        for attempt in range(max_retries):
            if fetch_first or attempt > 0:
                cur, cur_etag = await self._storage.get_cursor(app_id, ledger_id, stream_key)
            if cur is not None and not fetch_first and cur.status == "halted":
                return cur, cur_etag
            halted = _build_halted_cursor(
                cur,
                app_id=app_id,
                ledger_id=ledger_id,
                stream_key=stream_key,
                start_version=start_version,
                reason=reason,
                halted_at=halted_at,
                updated_at=now,
            )
            try:
                await self._storage.put_cursor(halted, cur_etag)
                return halted, None
            except PreconditionFailedError:
                if attempt == max_retries - 1:
                    raise
        raise AssertionError("unreachable")  # pragma: no cover

    async def _record_incident(
        self,
        *,
        reason: str,
        raw_event: dict[str, Any],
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
        now = utc_now_iso()
        safe_reason = _cap_str(reason, 490) or "unknown"
        halted = bool(halt_stream and entry is not None)
        incident = SecurityIncident(
            incident_id=uuid.uuid4().hex,
            detected_at=now,
            reason=safe_reason,
            app_id=entry.app_id if entry is not None else app_id,
            ledger_id=entry.ledger_id if entry is not None else ledger_id,
            stream_key=entry.stream_key if entry is not None else stream_key,
            version=entry.version if entry is not None else version,
            halted=halted,
            key_id=_cap_str(key_id),
            event_id=_cap_str(event_id),
            raw_event=_cap_raw_event(raw_event),
        )
        await self._storage.put_incident(incident)
        self._incidents_recorded += 1
        self._emit_counter(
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
            await self._persist_halted_cursor(
                entry.app_id,
                entry.ledger_id,
                entry.stream_key,
                start_version=entry.version,
                reason=safe_reason,
                halted_at=now,
            )
            self._gap_states.pop((entry.app_id, entry.ledger_id, entry.stream_key), None)
        return incident

    async def _maybe_record_gap_timeout(
        self,
        *,
        stream_id: tuple[str, str, str],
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
            state = _GapState(expected_version=expected_version, first_seen=now)
            self._gap_states[stream_id] = state
        if (
            self._gap_timeout_seconds is None
            or state.incident_recorded
            or (now - state.first_seen) < self._gap_timeout_seconds
        ):
            return None
        incident = await self._record_incident(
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
        self._emit_counter("dapr_ledger.gap_timeouts")
        return incident

    async def _defer_version_gap(
        self,
        *,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent,
        expected_version: int,
        detail: str,
    ) -> ProcessResult:
        self._gaps_deferred += 1
        self._emit_counter("dapr_ledger.gaps_deferred")
        entry = event.entry
        incident = await self._maybe_record_gap_timeout(
            stream_id=(entry.app_id, entry.ledger_id, entry.stream_key),
            expected_version=expected_version,
            reason=f"version_gap_timeout:expected_{expected_version}_got_{entry.version}",
            raw_event=raw_event,
            entry=entry,
            key_id=event.key_id,
            event_id=event.event_id,
        )
        return ProcessResult(action="RETRY", detail=detail, incident=incident)

    async def _drop_with_incident(
        self,
        *,
        reason: str,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent | None = None,
        entry: LedgerEntryData | None = None,
        key_id: str | None = None,
        event_id: str | None = None,
        halt_stream: bool = True,
    ) -> ProcessResult:
        if event is not None:
            entry, key_id, event_id = event.entry, event.key_id, event.event_id
        incident = await self._record_incident(
            reason=reason,
            raw_event=raw_event,
            entry=entry,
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
                return await self._apply_verified_attestation(outcome)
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

    async def _scan_worm_tip(self, start_cp: CheckpointRecord) -> CheckpointRecord:
        e = start_cp.entry
        lo = e.version
        nxt = await self._storage.get_checkpoint(e.app_id, e.ledger_id, e.stream_key, lo + 1)
        if nxt is None:
            return start_cp
        tip, lo, step = nxt, lo + 1, 2
        while True:
            cand = await self._storage.get_checkpoint(
                e.app_id, e.ledger_id, e.stream_key, lo + step
            )
            if cand is None:
                hi = lo + step
                break
            tip, lo = cand, lo + step
            step *= 2
        while lo + 1 < hi:
            mid = (lo + hi) // 2
            cand = await self._storage.get_checkpoint(e.app_id, e.ledger_id, e.stream_key, mid)
            if cand is None:
                hi = mid
            else:
                tip, lo = cand, mid
        return tip

    async def _advance_cursor_to_checkpoint(
        self, tip: CheckpointRecord, etag: str | None = None
    ) -> tuple[StreamCursor | None, str | None]:
        restored = StreamCursor(
            app_id=tip.entry.app_id,
            ledger_id=tip.entry.ledger_id,
            stream_key=tip.entry.stream_key,
            start_version=tip.start_version,
            last_version=tip.entry.version,
            last_entry_hash=tip.entry_hash,
            last_checkpoint_hash=tip.checkpoint_hash,
            status="active",
            updated_at=utc_now_iso(),
        )
        try:
            await self._storage.put_cursor(restored, etag)
            self._gap_states.pop(
                (tip.entry.app_id, tip.entry.ledger_id, tip.entry.stream_key), None
            )
        except PreconditionFailedError:
            pass
        return await self._storage.get_cursor(
            tip.entry.app_id, tip.entry.ledger_id, tip.entry.stream_key
        )

    async def _fast_forward_stale_cursor(
        self, cursor: StreamCursor, etag: str | None
    ) -> tuple[StreamCursor, str | None]:
        nxt = await self._storage.get_checkpoint(
            cursor.app_id, cursor.ledger_id, cursor.stream_key, cursor.last_version + 1
        )
        if nxt is None:
            return cursor, etag
        tip = await self._scan_worm_tip(nxt)
        updated, new_etag = await self._advance_cursor_to_checkpoint(tip, etag)
        return (updated, new_etag) if updated is not None else (cursor, etag)

    async def _recover_cursor_if_worm_exists(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Iterable[int],
        etag: str | None = None,
    ) -> tuple[StreamCursor | None, str | None]:
        for ver in sorted({v for v in probe_versions if v >= 1}, reverse=True):
            cp = await self._storage.get_checkpoint(app_id, ledger_id, stream_key, ver)
            if cp is not None:
                tip = await self._scan_worm_tip(cp)
                return await self._advance_cursor_to_checkpoint(tip, etag)
        cp = await self._storage.get_latest_checkpoint(app_id, ledger_id, stream_key)
        if cp is not None:
            tip = await self._scan_worm_tip(cp)
            return await self._advance_cursor_to_checkpoint(tip, etag)
        return None, etag

    async def _recover_active_cursor_readonly(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Iterable[int] = (),
    ) -> StreamCursor | None:
        cp: CheckpointRecord | None = None
        for ver in sorted({v for v in probe_versions if v >= 1}, reverse=True):
            cp = await self._storage.get_checkpoint(app_id, ledger_id, stream_key, ver)
            if cp is not None:
                break
        if cp is None:
            cp = await self._storage.get_latest_checkpoint(app_id, ledger_id, stream_key)
        if cp is None:
            return None
        tip = await self._scan_worm_tip(cp)
        return StreamCursor(
            app_id=app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            start_version=tip.start_version,
            last_version=tip.entry.version,
            last_entry_hash=tip.entry_hash,
            last_checkpoint_hash=tip.checkpoint_hash,
            status="active",
            updated_at=tip.accepted_at,
        )

    async def _resolve_stream_state(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Iterable[int] = (),
        fast_forward: bool = False,
        fast_forward_if_above: int | None = None,
    ) -> _ResolvedStreamState:
        """Resolve authoritative stream state from mutable cursor plus immutable WORM state."""
        cursor, etag = await self._storage.get_cursor(app_id, ledger_id, stream_key)
        halt_inc = await self._storage.get_halt(app_id, ledger_id, stream_key)
        if halt_inc is not None and halt_inc.halted:
            if cursor is not None and cursor.status == "halted":
                return _ResolvedStreamState("halted", cursor=cursor, etag=etag)
            halted, new_etag = await self._persist_halted_cursor(
                app_id,
                ledger_id,
                stream_key,
                start_version=halt_inc.version or 1,
                reason=halt_inc.reason,
                halted_at=halt_inc.detected_at,
                cursor=cursor,
                etag=etag,
                fetch_first=False,
            )
            return _ResolvedStreamState(
                "halted", cursor=halted, etag=new_etag, healed_halt_incident=halt_inc
            )

        if cursor is not None and cursor.status == "halted":
            cursor, etag = await self._recover_cursor_if_worm_exists(
                app_id,
                ledger_id,
                stream_key,
                probe_versions=[*probe_versions, 1, cursor.start_version, cursor.last_version],
                etag=etag,
            )
        elif cursor is None and probe_versions:
            cursor, etag = await self._recover_cursor_if_worm_exists(
                app_id, ledger_id, stream_key, probe_versions=probe_versions, etag=etag
            )
        if cursor is None:
            return _ResolvedStreamState("empty", etag=etag)

        tip = (
            await self._storage.get_checkpoint(app_id, ledger_id, stream_key, cursor.last_version)
            if cursor.last_version >= 1
            else None
        )
        if tip is None or (tip.start_version, tip.entry_hash, tip.checkpoint_hash) != (
            cursor.start_version,
            cursor.last_entry_hash,
            cursor.last_checkpoint_hash,
        ):
            cursor, etag = await self._recover_cursor_if_worm_exists(
                app_id,
                ledger_id,
                stream_key,
                probe_versions=[1, cursor.start_version, cursor.last_version],
                etag=etag,
            )
            if cursor is None:
                return _ResolvedStreamState("empty", etag=etag)
            tip = await self._storage.get_checkpoint(
                app_id, ledger_id, stream_key, cursor.last_version
            )
            if tip is None:
                return _ResolvedStreamState("empty", etag=etag)

        if fast_forward or (
            fast_forward_if_above is not None and fast_forward_if_above > cursor.last_version + 1
        ):
            cursor, etag = await self._fast_forward_stale_cursor(cursor, etag)
            if cursor.last_version != tip.entry.version:
                refreshed = await self._storage.get_checkpoint(
                    app_id, ledger_id, stream_key, cursor.last_version
                )
                if refreshed is None:
                    raise StorageUnavailableError("WORM checkpoint vanished during fast-forward")
                tip = refreshed

        return _ResolvedStreamState("active", cursor=cursor, etag=etag, tip=tip)

    async def _apply_state_machine(
        self, raw_event: dict[str, Any], event: LedgerEntryAppendedEvent
    ) -> ProcessResult:
        entry = event.entry
        pinned = self._policy.expected_start_version(
            entry.app_id, entry.ledger_id, entry.stream_key
        )
        probes: list[int] = []
        if entry.version > 1 or pinned != 1:
            probes = [1, entry.version - 1, entry.version]
            if pinned is not None and pinned > 1:
                probes.append(pinned)

        state = await self._resolve_stream_state(
            entry.app_id,
            entry.ledger_id,
            entry.stream_key,
            probe_versions=probes,
            fast_forward_if_above=entry.version,
        )
        if state.status == "halted":
            healed_inc = state.healed_halt_incident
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

        can_reset = await self._resolve_ledger_chain_reset(
            entry.app_id,
            entry.ledger_id,
            entry_allows=entry.allow_chain_reset,
            is_empty_stream_v1=False,
        )
        cursor, etag, prev_cp = state.cursor, state.etag, state.tip

        if entry.version < prev_cp.start_version:
            return await self._drop_with_incident(
                reason=f"version_before_start:{entry.version}<{prev_cp.start_version}",
                raw_event=raw_event,
                event=event,
            )

        if entry.version <= cursor.last_version:
            existing = await self._storage.get_checkpoint(
                entry.app_id, entry.ledger_id, entry.stream_key, entry.version
            )
            if existing is not None and checkpoint_matches_event(existing, event):
                self._duplicates_accepted += 1
                self._emit_counter("dapr_ledger.duplicates_accepted")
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
            if can_reset and entry.allow_chain_reset and entry.prev_hash is None:
                is_chain_reset = True
                await self._record_incident(
                    reason=f"chain_reset_detected:v{entry.version}_after_v{cursor.last_version}",
                    raw_event=raw_event,
                    entry=entry,
                    key_id=event.key_id,
                    event_id=event.event_id,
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

        await self._resolve_ledger_chain_reset(
            entry.app_id,
            entry.ledger_id,
            entry_allows=entry.allow_chain_reset,
            is_empty_stream_v1=(entry.version == 1),
        )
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

        created_blob = False
        try:
            await self._storage.put_checkpoint_if_absent(record)
            created_blob = True
        except BlobAlreadyExistsError:
            existing = await self._storage.get_checkpoint(
                entry.app_id, entry.ledger_id, entry.stream_key, entry.version
            )
            if existing is None:
                return await self._drop_with_incident(
                    reason=f"checkpoint_missing_for_known_version:v{entry.version}",
                    raw_event=raw_event,
                    event=event,
                )
            tip = await self._scan_worm_tip(existing)
            if not checkpoint_matches_event(existing, event):
                if etag is None or tip.entry.version > entry.version:
                    await self._advance_cursor_to_checkpoint(tip, etag)
                return await self._drop_with_incident(
                    reason=f"fork_detected:v{entry.version}",
                    raw_event=raw_event,
                    event=event,
                )
            record = tip

        new_cursor = StreamCursor(
            app_id=entry.app_id,
            ledger_id=entry.ledger_id,
            stream_key=entry.stream_key,
            start_version=record.start_version,
            last_version=record.entry.version,
            last_entry_hash=record.entry_hash,
            last_checkpoint_hash=record.checkpoint_hash,
            status="active",
            updated_at=now,
        )
        await self._storage.put_cursor(new_cursor, etag)
        self._gap_states.pop((entry.app_id, entry.ledger_id, entry.stream_key), None)

        if created_blob:
            self._checkpoints_written += 1
            self._emit_counter("dapr_ledger.checkpoints_written")
            self._last_accepted_at = now
            return ProcessResult(action="SUCCESS", detail="checkpoint_created")

        self._duplicates_accepted += 1
        self._emit_counter("dapr_ledger.duplicates_accepted")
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

    async def _apply_verified_attestation(self, verified: VerifiedHeadAttestation) -> ProcessResult:
        await self._sync_policy_seals()
        event = verified.event
        raw_event = verified.raw_event
        data = event.attestation
        attested_at_iso = verified.attested_at_iso
        attested_at_dt = verified.attested_at

        self._attestations_verified += 1
        self._emit_counter("dapr_ledger.attestations_verified")
        self._last_attestation_at = utc_now_iso()
        counts: dict[str, int] = {}
        incidents: list[SecurityIncident] = []
        for head in data.heads:
            async with self._stream_locks.acquire((data.app_id, data.ledger_id, head.stream_key)):
                outcome = await self._check_attested_head(
                    raw_event, event, head, attested_at=attested_at_dt
                )
            if isinstance(outcome, SecurityIncident):
                incidents.append(outcome)
                outcome = "incident"
            counts[outcome] = counts.get(outcome, 0) + 1

        eff_index = data.chunk_index if data.chunk_index is not None else 0
        eff_total = data.total_chunks if data.total_chunks is not None else 1
        chunk_keys = {h.stream_key for h in data.heads}
        batch_key: tuple[str, str, str, str, int] | None = None
        complete_keys: set[str] | None
        if eff_total == 1:
            complete_keys = chunk_keys
        else:
            batch_key = (
                data.app_id,
                data.ledger_id,
                data.batch_id or "",
                attested_at_iso,
                eff_total,
            )
            if (
                batch_key not in self._attestation_chunks
                and len(self._attestation_chunks) >= _MAX_INFLIGHT_ATTESTATION_CHUNKS
            ):
                self._attestation_chunks.pop(next(iter(self._attestation_chunks)), None)
            chunk_map = self._attestation_chunks.setdefault(batch_key, {})
            chunk_map[eff_index] = chunk_keys
            complete_keys = (
                set().union(*chunk_map.values()) if len(chunk_map) == eff_total else None
            )

        if complete_keys is not None:
            cursors = await self._authoritative_cursors()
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
                        outcome = await self._check_missing_attested_stream(
                            raw_event, event, cur.stream_key, attested_at=attested_at_dt
                        )
                    if isinstance(outcome, SecurityIncident):
                        incidents.append(outcome)
                        outcome = "incident"
                    counts[outcome] = counts.get(outcome, 0) + 1
            if batch_key is not None:
                self._attestation_chunks.pop(batch_key, None)

        summary = ",".join(f"{k}={v}" for k, v in sorted(counts.items())) or "empty"
        if incidents:
            return ProcessResult(
                action="DROP",
                detail=f"attestation_incidents:{len(incidents)}:{summary}",
                incident=incidents[0],
            )
        return ProcessResult(action="SUCCESS", detail=f"attestation_checked:{summary}")

    async def _check_attested_head(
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

        state = await self._resolve_stream_state(
            data.app_id,
            data.ledger_id,
            head.stream_key,
            probe_versions=probes,
            fast_forward=True,
        )
        if state.status == "halted":
            self._gap_states.pop(stream_id, None)
            return "skipped"
        if state.status == "empty" or state.cursor is None:
            if pinned is not None and head.version < pinned:
                return "skipped"
            expected_v = pinned if pinned is not None else 0
            exp_label = str(expected_v) if expected_v >= 1 else "start"
            incident = await self._maybe_record_gap_timeout(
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
            incident = await self._maybe_record_gap_timeout(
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
            can_reset = await self._resolve_ledger_chain_reset(
                data.app_id, data.ledger_id, entry_allows=None, is_empty_stream_v1=False
            )
            return await self._record_incident(
                reason=f"fork_detected:attested_v{head.version}_hash_differs",
                raw_event=raw_event,
                entry=checkpoint.entry,
                key_id=event.key_id,
                event_id=event.event_id,
                halt_stream=not can_reset,
            )
        if head.version == cursor.last_version:
            self._gap_states.pop(stream_id, None)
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
        try:
            lost_at = _parse_utc(lost_cp.entry.timestamp)
        except (TypeError, ValueError):
            return "skipped"
        if lost_at + self._attestation_skew > attested_at:
            return "stale"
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
        can_reset = await self._resolve_ledger_chain_reset(
            event.attestation.app_id,
            event.attestation.ledger_id,
            entry_allows=None,
            is_empty_stream_v1=False,
        )
        return await self._record_incident(
            reason=reason,
            raw_event=raw_event,
            entry=ref_entry,
            key_id=event.key_id,
            event_id=event.event_id,
            halt_stream=not can_reset,
        )

    async def _check_missing_attested_stream(
        self,
        raw_event: dict[str, Any],
        event: HeadAttestationEvent,
        stream_key: str,
        *,
        attested_at: datetime,
    ) -> str | SecurityIncident:
        data = event.attestation
        stream_id = (data.app_id, data.ledger_id, stream_key)
        state = await self._resolve_stream_state(
            data.app_id, data.ledger_id, stream_key, fast_forward=True
        )
        if state.status != "active" or state.cursor is None:
            if state.status == "halted":
                self._gap_states.pop(stream_id, None)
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

    @staticmethod
    def _overlay_worm_halt(cursor: StreamCursor | None, h: SecurityIncident) -> StreamCursor:
        return _build_halted_cursor(
            cursor,
            app_id=h.app_id or "",
            ledger_id=h.ledger_id or "",
            stream_key=h.stream_key or "",
            start_version=h.version or 1,
            reason=h.reason,
            halted_at=h.detected_at,
        )

    async def get_cursor(self, app_id: str, ledger_id: str, stream_key: str) -> StreamCursor | None:
        cursor, _ = await self._storage.get_cursor(app_id, ledger_id, stream_key)
        halt_inc = await self._storage.get_halt(app_id, ledger_id, stream_key)
        if halt_inc is not None and halt_inc.halted:
            return (
                cursor
                if (cursor is not None and cursor.status == "halted")
                else self._overlay_worm_halt(cursor, halt_inc)
            )
        if cursor is not None and cursor.status == "halted":
            return await self._recover_active_cursor_readonly(
                app_id,
                ledger_id,
                stream_key,
                probe_versions=(1, cursor.start_version, cursor.last_version),
            )
        return cursor

    async def _authoritative_cursors(self) -> list[StreamCursor]:
        cursors = await self._storage.list_cursors()
        halts = await self._storage.list_halts()
        halt_by_sid = {
            (h.app_id, h.ledger_id, h.stream_key): h
            for h in halts
            if h.halted and h.app_id and h.ledger_id and h.stream_key
        }
        by_sid: dict[tuple[str, str, str], StreamCursor] = {}
        for c in cursors:
            sid = (c.app_id, c.ledger_id, c.stream_key)
            if c.status == "halted" and sid not in halt_by_sid:
                active_c = await self._recover_active_cursor_readonly(
                    c.app_id,
                    c.ledger_id,
                    c.stream_key,
                    probe_versions=(1, c.start_version, c.last_version),
                )
                if active_c is not None:
                    by_sid[sid] = active_c
            else:
                by_sid[sid] = c
        for sid, h in halt_by_sid.items():
            by_sid[sid] = self._overlay_worm_halt(by_sid.get(sid), h)
        return [by_sid[sid] for sid in sorted(by_sid)]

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

        await self._sync_policy_seals()
        cursors = await self._authoritative_cursors()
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
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise ValueError("limit must be a non-negative integer")
        if limit == 0:
            return []
        return await self._storage.list_incidents(limit=limit)

    async def get_metrics(self) -> MetricsSummary:
        await self._sync_policy_seals()
        cursors = await self._authoritative_cursors()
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
