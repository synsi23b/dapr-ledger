from __future__ import annotations

import asyncio
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal, cast

from dapr_ledger._internal import parse_utc_timestamp, utc_now_iso
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.errors import (
    BlobAlreadyExistsError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.incidents import IncidentTracker
from dapr_ledger.models import (
    CheckpointRecord,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    SecurityIncident,
    StreamCursor,
)
from dapr_ledger.storage import CheckpointStorage, WormStreamReader, halt_stream_id
from dapr_ledger.verification import checkpoint_matches_event, compute_checkpoint_hash

_UNSET: Any = object()
_BASELINE_RESERVATION_TTL_SECONDS = 30.0
_BASELINE_RESERVATION_SKEW_SECONDS = 5.0
CheckpointRecoveryOutcome = Literal["absent", "recovered", "fork"]
CheckpointCommitOutcome = Literal["created", "recovered", "fork", "missing"]


@dataclass(frozen=True, slots=True)
class EmptyStream:
    """Authoritative WORM Stream has neither Checkpoints nor a Halt Marker."""

    etag: str | None = None
    cursor: None = None
    status: Literal["empty"] = "empty"


@dataclass(frozen=True, slots=True)
class ActiveStream:
    """Authoritative WORM Stream with a verified Checkpoint tip and Stream Cursor."""

    cursor: StreamCursor
    tip: CheckpointRecord
    etag: str | None = None
    cursor_advanced: bool = False
    status: Literal["active"] = "active"


@dataclass(frozen=True, slots=True)
class HaltedStream:
    """Authoritative WORM Stream frozen by a write-once Halt Marker."""

    cursor: StreamCursor
    halt_incident: SecurityIncident
    etag: str | None = None
    healed_halt: bool = False
    status: Literal["halted"] = "halted"


WormStreamState = EmptyStream | ActiveStream | HaltedStream


@dataclass(frozen=True, slots=True)
class CheckpointCommitResult:
    """Outcome of persisting a new WORM Checkpoint and advancing its Stream Cursor."""

    outcome: CheckpointCommitOutcome
    record: CheckpointRecord


def _halted_cursor(
    existing: StreamCursor | None,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    *,
    start_version: int,
    reason: str,
    halted_at: str,
    updated_at: str | None = None,
) -> StreamCursor:
    if existing is None:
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
    if existing.status == "halted":
        return existing
    updates: dict[str, Any] = {
        "status": "halted",
        "halted_reason": existing.halted_reason or reason,
        "halted_at": existing.halted_at or halted_at,
    }
    if updated_at is not None:
        updates["updated_at"] = updated_at
    return existing.model_copy(update=updates)


def _active_cursor(tip: CheckpointRecord, *, updated_at: str | None = None) -> StreamCursor:
    e = tip.entry
    return StreamCursor(
        app_id=e.app_id,
        ledger_id=e.ledger_id,
        stream_key=e.stream_key,
        start_version=tip.start_version,
        last_version=e.version,
        last_entry_hash=tip.entry_hash,
        last_checkpoint_hash=tip.checkpoint_hash,
        status="active",
        updated_at=updated_at or tip.accepted_at,
    )


async def _scan_worm_tip(reader: WormStreamReader, start_cp: CheckpointRecord) -> CheckpointRecord:
    """Locate the highest contiguous Checkpoint >= start_cp.entry.version in O(log N) probes."""
    e = start_cp.entry
    sid = e.app_id, e.ledger_id, e.stream_key
    tip = start_cp

    async def probe(step: int) -> bool:
        nonlocal tip
        v = tip.entry.version + step
        candidate = await reader.get_checkpoint(*sid, v)
        if candidate is None:
            return False
        prev = tip if step == 1 else await reader.get_checkpoint(*sid, v - 1)
        if prev is None or candidate.start_version != start_cp.start_version:
            raise StorageUnavailableError("Conflicting WORM baselines or missing predecessor")
        _check_link(prev, candidate)
        tip = candidate
        return True

    # Larger jumps amortize the extra read for each candidate's predecessor.
    step = 1
    while await probe(step):
        step *= 4
    while step := step // 2:
        await probe(step)
    return tip


def _check_link(prev: CheckpointRecord, cp: CheckpointRecord) -> None:
    e = cp.entry
    if (
        cp.start_version != prev.start_version
        or e.version != prev.entry.version + 1
        or cp.prev_checkpoint_hash != prev.checkpoint_hash
        or (
            e.prev_hash is not None or not e.allow_chain_reset
            if cp.chain_reset
            else e.prev_hash != prev.entry_hash
        )
    ):
        raise StorageUnavailableError("Incompatible WORM checkpoint chain")


async def _checked_tip(reader: WormStreamReader, tip: CheckpointRecord) -> CheckpointRecord:
    """Check every link before extending an accepted checkpoint."""
    e = tip.entry
    while nxt := await reader.get_checkpoint(
        e.app_id, e.ledger_id, e.stream_key, tip.entry.version + 1
    ):
        _check_link(tip, nxt)
        tip = nxt
    return tip


async def _advance_cursor_to_checkpoint(
    storage: CheckpointStorage, tip: CheckpointRecord, etag: str | None = None
) -> tuple[StreamCursor | None, str | None, bool]:
    """CAS-advance a mutable Stream Cursor to tip and return (cursor, etag, advanced)."""
    e = tip.entry
    advanced = False
    try:
        await storage.put_cursor(_active_cursor(tip, updated_at=utc_now_iso()), etag)
        advanced = True
    except PreconditionFailedError:
        pass
    cur, new_etag = await storage.get_cursor(e.app_id, e.ledger_id, e.stream_key)
    return cur, new_etag, advanced


async def _persist_halted_cursor(
    storage: CheckpointStorage,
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
    """Persist a halted Stream Cursor with bounded ETag CAS retries."""
    now = utc_now_iso()
    cur, cur_etag = cursor, etag
    for attempt in range(max_retries):
        if fetch_first or attempt > 0:
            cur, cur_etag = await storage.get_cursor(app_id, ledger_id, stream_key)
        if cur is not None and cur.status == "halted":
            return cur, cur_etag
        halted = _halted_cursor(
            cur,
            app_id,
            ledger_id,
            stream_key,
            start_version=start_version,
            reason=reason,
            halted_at=halted_at,
            updated_at=now,
        )
        try:
            await storage.put_cursor(halted, cur_etag)
            return halted, None
        except PreconditionFailedError:
            if attempt == max_retries - 1:
                raise
    raise AssertionError("unreachable")  # pragma: no cover


async def _recover_tip(
    reader: WormStreamReader,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    probe_versions: Iterable[int],
) -> CheckpointRecord | None:
    sid = app_id, ledger_id, stream_key
    for ver in sorted({v for v in probe_versions if v >= 1}):
        cp = await reader.get_checkpoint(*sid, ver)
        if cp is not None:
            break
    else:
        cp = await reader.get_latest_checkpoint(*sid)
    if cp is None:
        return None
    if cp.entry.version != cp.start_version:
        prev = await reader.get_checkpoint(*sid, cp.entry.version - 1)
        if prev is None or cp.entry.version < cp.start_version:
            raise StorageUnavailableError("Missing WORM predecessor")
        _check_link(prev, cp)
        cp = await reader.get_checkpoint(*sid, cp.start_version)
    if (
        cp is None
        or cp.entry.version != cp.start_version
        or cp.prev_checkpoint_hash is not None
        or cp.chain_reset
        or (cp.entry.version == 1) != (cp.entry.prev_hash is None)
    ):
        raise StorageUnavailableError("Invalid WORM baseline")
    return await _scan_worm_tip(reader, cp)


async def _resolve_halted_stream(
    heal_storage: CheckpointStorage | None,
    sid: tuple[str, str, str],
    cursor: StreamCursor | None,
    etag: str | None,
    halt_inc: SecurityIncident,
) -> HaltedStream:
    if cursor is not None and cursor.status == "halted":
        return HaltedStream(cursor=cursor, halt_incident=halt_inc, etag=etag)
    if heal_storage is not None:
        halted, etag = await _persist_halted_cursor(
            heal_storage,
            *sid,
            start_version=halt_inc.version or 1,
            reason=halt_inc.reason,
            halted_at=halt_inc.detected_at,
            cursor=cursor,
            etag=etag,
            fetch_first=False,
        )
    else:
        halted = _halted_cursor(
            cursor,
            *sid,
            start_version=halt_inc.version or 1,
            reason=halt_inc.reason,
            halted_at=halt_inc.detected_at,
        )
    return HaltedStream(cursor=halted, halt_incident=halt_inc, etag=etag, healed_halt=True)


async def _commit_healed_cursor(
    reader: WormStreamReader,
    heal_storage: CheckpointStorage,
    sid: tuple[str, str, str],
    found: CheckpointRecord,
    etag: str | None,
    *,
    recovering: bool,
) -> WormStreamState:
    conflict = "Concurrent cursor conflict during WORM heal"
    updated, new_etag, adv = await _advance_cursor_to_checkpoint(heal_storage, found, etag)
    if updated is None:
        raise PreconditionFailedError(conflict)
    if updated.status == "halted":
        halt = await reader.get_halt(*sid)
        if halt is not None and halt.halted:
            return HaltedStream(cursor=updated, halt_incident=halt, etag=new_etag)
        raise PreconditionFailedError(conflict)
    if updated.last_version < found.entry.version:
        raise PreconditionFailedError(conflict)
    if not recovering or updated.last_version > found.entry.version:
        refreshed = await reader.get_checkpoint(*sid, updated.last_version)
        if refreshed is None:
            if recovering:
                raise PreconditionFailedError(conflict)
            raise StorageUnavailableError("WORM checkpoint vanished during fast-forward")
        found = refreshed
    if (updated.start_version, updated.last_entry_hash, updated.last_checkpoint_hash) != (
        found.start_version,
        found.entry_hash,
        found.checkpoint_hash,
    ):
        raise PreconditionFailedError(conflict)
    return ActiveStream(cursor=updated, tip=found, etag=new_etag, cursor_advanced=adv)


async def _resolve_stream_impl(
    reader: WormStreamReader,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    *,
    probe_versions: Iterable[int] = (),
    fast_forward: bool = False,
    fast_forward_if_above: int | None = None,
    heal_storage: CheckpointStorage | None = None,
    known_cursor: Any = _UNSET,
    known_halt: Any = _UNSET,
) -> WormStreamState:
    sid = app_id, ledger_id, stream_key
    if known_cursor is _UNSET:
        cursor, etag = await reader.get_cursor(*sid)
    else:
        cursor, etag = cast(StreamCursor | None, known_cursor), None
    halt_inc = await reader.get_halt(*sid) if known_halt is _UNSET else known_halt
    if halt_inc is not None and halt_inc.halted:
        return await _resolve_halted_stream(heal_storage, sid, cursor, etag, halt_inc)

    tip = (
        await reader.get_checkpoint(*sid, cursor.last_version)
        if cursor is not None and cursor.status == "active" and cursor.last_version
        else None
    )
    if (
        cursor is None
        or tip is None
        or (tip.start_version, tip.entry_hash, tip.checkpoint_hash)
        != (cursor.start_version, cursor.last_entry_hash, cursor.last_checkpoint_hash)
    ):
        if cursor is not None:
            probe_versions = (*probe_versions, 1, cursor.start_version, cursor.last_version)
        found = await _recover_tip(reader, *sid, probe_versions) if probe_versions else None
        if found is None:
            return EmptyStream(etag=etag)
        recovering = True
    else:
        recovering = False
        if fast_forward or (fast_forward_if_above or 0) > cursor.last_version + 1:
            scan = _checked_tip if heal_storage else _scan_worm_tip
            found = await scan(reader, tip)
        else:
            found = tip
        if found is tip:
            return ActiveStream(cursor=cursor, tip=tip, etag=etag)

    if heal_storage is None:
        return ActiveStream(cursor=_active_cursor(found), tip=found, etag=etag)
    return await _commit_healed_cursor(
        reader, heal_storage, sid, found, etag, recovering=recovering
    )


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


async def _reserve_stream_baseline(
    storage: CheckpointStorage,
    record: CheckpointRecord,
    *,
    etag: str | None,
    pinned: int | None,
    now: str,
) -> str | None:
    e = record.entry
    sid = (e.app_id, e.ledger_id, e.stream_key)
    # Reserve the baseline with cursor CAS before writing any version-specific blob.
    # A retry may finish a crashed initializer, but only at its reserved version.
    pending = _active_cursor(record).model_copy(
        update={"last_version": 0, "last_entry_hash": "", "last_checkpoint_hash": ""}
    )
    current, seen = await storage.get_cursor(*sid)
    if seen != etag:
        raise PreconditionFailedError("Concurrent stream initialization")
    if (
        current
        and current.status == "active"
        and current.last_version == 0
        and _reservation_active(current, pinned=pinned, now_iso=now)
    ):
        if current.start_version != record.start_version:
            raise PreconditionFailedError("Waiting for reserved stream baseline")
        return etag
    await storage.put_cursor(pending, etag)
    current, etag = await storage.get_cursor(*sid)
    if current != pending or etag is None:
        raise PreconditionFailedError("Concurrent stream initialization")
    return etag


async def _recover_existing_checkpoint(
    storage: CheckpointStorage,
    event: LedgerEntryAppendedEvent,
    *,
    start_version: int,
    prev_checkpoint_hash: str | None,
    etag: str | None,
    chain_reset: bool | None = None,
    updated_at: str | None = None,
) -> CheckpointRecoveryOutcome:
    """Recover an already-written WORM Checkpoint matching event, or fast-forward on fork."""
    e = event.entry
    sid = (e.app_id, e.ledger_id, e.stream_key)
    existing = await storage.get_checkpoint(*sid, e.version)
    if existing is None:
        return "absent"
    if (
        existing.start_version == start_version
        and existing.prev_checkpoint_hash == prev_checkpoint_hash
        and (chain_reset is None or existing.chain_reset == chain_reset)
        and checkpoint_matches_event(existing, event)
    ):
        tip = await _checked_tip(storage, existing)
        await storage.put_cursor(_active_cursor(tip, updated_at=updated_at or utc_now_iso()), etag)
        return "recovered"
    if existing.prev_checkpoint_hash == prev_checkpoint_hash:
        await _resolve_stream_impl(storage, *sid, fast_forward=True, heal_storage=storage)
    return "fork"


class WormStreamView:
    """Narrow read-only seam over a WormStreamReader. Never mutates storage."""

    def __init__(self, reader: WormStreamReader) -> None:
        self._reader = reader

    @staticmethod
    def from_records(
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        tip: CheckpointRecord | None = None,
        halt: SecurityIncident | None = None,
    ) -> WormStreamState:
        """Purely derive WormStreamState from an already-loaded WORM tip and Halt Marker."""
        active = _active_cursor(tip) if tip is not None else None
        if halt is not None and halt.halted:
            return HaltedStream(
                cursor=_halted_cursor(
                    active,
                    app_id,
                    ledger_id,
                    stream_key,
                    start_version=halt.version or 1,
                    reason=halt.reason,
                    halted_at=halt.detected_at,
                ),
                halt_incident=halt,
            )
        if tip is not None and active is not None:
            return ActiveStream(cursor=active, tip=tip)
        return EmptyStream()

    async def inspect(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Iterable[int] = (),
        fast_forward: bool = False,
    ) -> WormStreamState:
        """Resolve authoritative WORM Stream state read-only (never writes cursors)."""
        return await _resolve_stream_impl(
            self._reader,
            app_id,
            ledger_id,
            stream_key,
            probe_versions=probe_versions,
            fast_forward=fast_forward,
        )

    async def refresh_cursors(
        self,
        cursors: Iterable[StreamCursor],
        *,
        concurrency: int = 16,
    ) -> list[StreamCursor]:
        """Verify and O(log N) fast-forward a batch of listed Stream Cursors in two passes."""
        if isinstance(concurrency, bool) or not isinstance(concurrency, int) or concurrency < 1:
            raise ValueError("concurrency must be >= 1")
        sem = asyncio.Semaphore(concurrency)

        async def _refresh(cursor: StreamCursor) -> StreamCursor | None:
            if cursor.status == "halted":
                return cursor
            async with sem:
                state = await _resolve_stream_impl(
                    self._reader,
                    cursor.app_id,
                    cursor.ledger_id,
                    cursor.stream_key,
                    fast_forward=True,
                    known_cursor=cursor,
                    known_halt=None,
                )
                if state.cursor is not None:
                    return state.cursor
                server_cur, _ = await self._reader.get_cursor(
                    cursor.app_id, cursor.ledger_id, cursor.stream_key
                )
                if server_cur is None or server_cur.status == "halted":
                    return server_cur
                verified = await _resolve_stream_impl(
                    self._reader,
                    cursor.app_id,
                    cursor.ledger_id,
                    cursor.stream_key,
                    fast_forward=True,
                    known_cursor=server_cur,
                    known_halt=None,
                )
            return verified.cursor

        gathered = await asyncio.gather(*(_refresh(c) for c in cursors))
        return [c for c in gathered if c is not None]


class WormStreamCoordinator(WormStreamView):
    """Deep stateful coordinator owning WORM Stream healing, commits, halts, and discovery."""

    def __init__(
        self,
        storage: CheckpointStorage,
        *,
        policy: AllowlistPolicy | None = None,
        incidents: IncidentTracker | None = None,
    ) -> None:
        super().__init__(storage)
        self._storage = storage
        self._policy = policy
        self._incidents = incidents

    def _pinned_start(self, app_id: str, ledger_id: str, stream_key: str) -> int | None:
        if self._policy is None:
            return None
        return self._policy.expected_start_version(app_id, ledger_id, stream_key)

    def _policy_probes(self, app_id: str, ledger_id: str, stream_key: str) -> tuple[int, ...]:
        if self._policy is None:
            return ()
        pinned = self._policy.expected_start_version(app_id, ledger_id, stream_key)
        return (1, pinned) if pinned is not None and pinned > 1 else (1,)

    def _clear_gap(self, app_id: str, ledger_id: str, stream_key: str) -> None:
        if self._incidents is not None:
            self._incidents.clear_gap((app_id, ledger_id, stream_key))

    async def inspect(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Iterable[int] = (),
        fast_forward: bool = False,
    ) -> WormStreamState:
        """Resolve authoritative WORM Stream state read-only with automatic Allowlist pinning."""
        probes = (*self._policy_probes(app_id, ledger_id, stream_key), *probe_versions)
        return await super().inspect(
            app_id, ledger_id, stream_key, probe_versions=probes, fast_forward=fast_forward
        )

    async def heal(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        for_version: int | None = None,
        hint: int | StreamCursor | None = None,
    ) -> WormStreamState:
        """Resolve and heal a WORM Stream, clearing pending version-gap state on advance or halt.

        Pass `for_version` on the sequential append hot path (fast-forwards only when
        `for_version > cursor.last_version + 1`), or `hint` for unconditional checked
        fast-forward (e.g. during Head Attestation).
        """
        if for_version is not None and hint is not None:
            raise ValueError("Specify either for_version or hint, not both")
        probes = list(self._policy_probes(app_id, ledger_id, stream_key))
        if for_version is not None:
            probes.extend((1, for_version - 1, for_version))
            fast_forward = False
            fast_forward_if_above: int | None = for_version
        else:
            fast_forward = True
            fast_forward_if_above = None
            if isinstance(hint, StreamCursor):
                probes.extend((1, hint.start_version, hint.last_version))
            elif isinstance(hint, int):
                probes.extend((1, hint))
        state = await _resolve_stream_impl(
            self._storage,
            app_id,
            ledger_id,
            stream_key,
            probe_versions=probes,
            fast_forward=fast_forward,
            fast_forward_if_above=fast_forward_if_above,
            heal_storage=self._storage,
        )
        if isinstance(state, HaltedStream) or (
            isinstance(state, ActiveStream) and state.cursor_advanced
        ):
            self._clear_gap(app_id, ledger_id, stream_key)
        return state

    async def recover_checkpoint(
        self,
        event: LedgerEntryAppendedEvent,
        *,
        state: ActiveStream,
    ) -> CheckpointRecoveryOutcome:
        """Recover an already-written WORM Checkpoint matching event, or heal forward on fork."""
        outcome = await _recover_existing_checkpoint(
            self._storage,
            event,
            start_version=state.tip.start_version,
            prev_checkpoint_hash=state.tip.checkpoint_hash,
            etag=state.etag,
        )
        if outcome == "recovered":
            e = event.entry
            self._clear_gap(e.app_id, e.ledger_id, e.stream_key)
        return outcome

    async def commit_checkpoint(
        self,
        event: LedgerEntryAppendedEvent,
        *,
        state: EmptyStream | ActiveStream,
        chain_reset: bool = False,
    ) -> CheckpointCommitResult:
        """Persist a new WORM Checkpoint and advance its Stream Cursor, recovering on races."""
        entry = event.entry
        if isinstance(state, EmptyStream):
            if chain_reset:
                raise ValueError("Cannot set chain_reset=True on an empty stream")
            start_version = entry.version
            prev_checkpoint_hash: str | None = None
            etag = state.etag
        else:
            start_version = state.tip.start_version
            prev_checkpoint_hash = state.tip.checkpoint_hash
            etag = state.etag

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
            pinned = self._pinned_start(entry.app_id, entry.ledger_id, entry.stream_key)
            etag = await _reserve_stream_baseline(
                self._storage, record, etag=etag, pinned=pinned, now=now
            )
        try:
            await self._storage.put_checkpoint_if_absent(record)
        except BlobAlreadyExistsError:
            outcome = await _recover_existing_checkpoint(
                self._storage,
                event,
                start_version=start_version,
                prev_checkpoint_hash=prev_checkpoint_hash,
                etag=etag,
                chain_reset=chain_reset,
                updated_at=now,
            )
            if outcome == "recovered":
                self._clear_gap(entry.app_id, entry.ledger_id, entry.stream_key)
                return CheckpointCommitResult("recovered", record)
            return CheckpointCommitResult("missing" if outcome == "absent" else "fork", record)
        await self._storage.put_cursor(_active_cursor(record, updated_at=now), etag)
        self._clear_gap(entry.app_id, entry.ledger_id, entry.stream_key)
        return CheckpointCommitResult("created", record)

    async def halt_stream(
        self,
        *,
        reason: str,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent | None = None,
        entry: LedgerEntryData | None = None,
        key_id: str | None = None,
        event_id: str | None = None,
    ) -> SecurityIncident:
        """Atomically halt a Stream: write Halt Marker, persist halted cursor, and clear gap."""
        if self._incidents is None:
            raise RuntimeError("halt_stream requires an IncidentTracker")
        if event is not None:
            entry, key_id, event_id = event.entry, event.key_id, event.event_id
        if entry is None:
            raise ValueError("halt_stream requires a verified event or entry")
        target_entry = entry

        async def _persist_halt(inc: SecurityIncident) -> None:
            await _persist_halted_cursor(
                self._storage,
                target_entry.app_id,
                target_entry.ledger_id,
                target_entry.stream_key,
                start_version=target_entry.version,
                reason=inc.reason,
                halted_at=inc.detected_at,
                fetch_first=True,
            )

        return await self._incidents.record_halt_incident(
            reason=reason,
            raw_event=raw_event,
            entry=target_entry,
            key_id=key_id,
            event_id=event_id,
            on_halted=_persist_halt,
        )

    async def list_cursors(
        self,
        *,
        app_id: str | None = None,
        ledger_id: str | None = None,
    ) -> list[StreamCursor]:
        """List authoritative Stream Cursors without probing healthy active Streams."""
        cursors = await self._storage.list_cursors()
        halts = await self._storage.list_halts()
        halt_by_sid = {
            sid: h
            for h in halts
            if (sid := halt_stream_id(h)) is not None
            and (app_id is None or sid[0] == app_id)
            and (ledger_id is None or sid[1] == ledger_id)
        }
        by_sid: dict[tuple[str, str, str], StreamCursor] = {}
        for c in cursors:
            if (app_id is not None and c.app_id != app_id) or (
                ledger_id is not None and c.ledger_id != ledger_id
            ):
                continue
            sid = (c.app_id, c.ledger_id, c.stream_key)
            if (c.status == "halted" or not c.last_version) and sid not in halt_by_sid:
                st = await _resolve_stream_impl(
                    self._storage,
                    *sid,
                    probe_versions=self._policy_probes(*sid),
                    known_cursor=c,
                    known_halt=None,
                )
                if st.cursor is not None:
                    by_sid[sid] = st.cursor
            else:
                by_sid[sid] = c
        for sid, h in halt_by_sid.items():
            by_sid[sid] = _halted_cursor(
                by_sid.get(sid),
                *sid,
                start_version=h.version or 1,
                reason=h.reason,
                halted_at=h.detected_at,
            )
        return [by_sid[sid] for sid in sorted(by_sid)]

    async def is_ledger_empty(self, app_id: str, ledger_id: str) -> bool:
        """Return True iff Ledger has zero halted Streams and zero Checkpoint-backed Streams."""
        if await self._storage.has_ledger_checkpoints(app_id, ledger_id):
            return False
        for c in await self.list_cursors(app_id=app_id, ledger_id=ledger_id):
            if c.status == "halted":
                return False
            st = await _resolve_stream_impl(
                self._storage,
                app_id,
                ledger_id,
                c.stream_key,
                probe_versions=self._policy_probes(app_id, ledger_id, c.stream_key),
                known_cursor=c,
                known_halt=None,
            )
            if not isinstance(st, EmptyStream):
                return False
        return True
