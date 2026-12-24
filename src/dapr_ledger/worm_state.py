from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

from dapr_ledger._internal import utc_now_iso
from dapr_ledger.errors import PreconditionFailedError, StorageUnavailableError
from dapr_ledger.models import CheckpointRecord, SecurityIncident, StreamCursor
from dapr_ledger.storage import CheckpointStorage, WormStreamReader, halt_stream_id

_UNSET: Any = object()


@dataclass(frozen=True, slots=True)
class WormStreamState:
    """Authoritative WORM Stream state resolved from Stream Cursor and immutable WORM state."""

    status: Literal["empty", "active", "halted"]
    cursor: StreamCursor | None = None
    etag: str | None = None
    tip: CheckpointRecord | None = None
    halt_incident: SecurityIncident | None = None
    healed_halt: bool = False
    cursor_advanced: bool = False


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


def active_cursor(tip: CheckpointRecord, *, updated_at: str | None = None) -> StreamCursor:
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


def synthesize_cursor(
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    tip: CheckpointRecord | None = None,
    halt: SecurityIncident | None = None,
    existing: StreamCursor | None = None,
    updated_at: str | None = None,
) -> StreamCursor | None:
    """Derive a Stream Cursor from a WORM tip, Halt Marker, or existing cursor."""
    active = active_cursor(tip, updated_at=updated_at) if tip is not None else None
    if halt is not None:
        return _halted_cursor(
            existing if existing is not None else active,
            app_id,
            ledger_id,
            stream_key,
            start_version=halt.version or 1,
            reason=halt.reason,
            halted_at=halt.detected_at,
            updated_at=updated_at,
        )
    return active


async def scan_worm_tip(reader: WormStreamReader, start_cp: CheckpointRecord) -> CheckpointRecord:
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


async def checked_tip(reader: WormStreamReader, tip: CheckpointRecord) -> CheckpointRecord:
    """Check every link before extending an accepted checkpoint."""
    e = tip.entry
    while nxt := await reader.get_checkpoint(
        e.app_id, e.ledger_id, e.stream_key, tip.entry.version + 1
    ):
        _check_link(tip, nxt)
        tip = nxt
    return tip


async def advance_cursor_to_checkpoint(
    storage: CheckpointStorage, tip: CheckpointRecord, etag: str | None = None
) -> tuple[StreamCursor | None, str | None, bool]:
    """CAS-advance a mutable Stream Cursor to tip and return (cursor, etag, advanced)."""
    e = tip.entry
    advanced = False
    try:
        await storage.put_cursor(active_cursor(tip, updated_at=utc_now_iso()), etag)
        advanced = True
    except PreconditionFailedError:
        pass
    cur, new_etag = await storage.get_cursor(e.app_id, e.ledger_id, e.stream_key)
    return cur, new_etag, advanced


async def persist_halted_cursor(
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
        if cur is not None and not fetch_first and cur.status == "halted":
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
    return await scan_worm_tip(reader, cp)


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
    cursor, etag = await reader.get_cursor(*sid) if known_cursor is _UNSET else (known_cursor, None)
    halt_inc = await reader.get_halt(*sid) if known_halt is _UNSET else known_halt
    if halt_inc is not None and halt_inc.halted:
        if cursor is not None and cursor.status == "halted":
            return WormStreamState("halted", cursor=cursor, etag=etag, halt_incident=halt_inc)
        if heal_storage is not None:
            halted, etag = await persist_halted_cursor(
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
        return WormStreamState(
            "halted", cursor=halted, etag=etag, halt_incident=halt_inc, healed_halt=True
        )

    tip = None
    if cursor is not None and cursor.status == "active" and cursor.last_version:
        tip = await reader.get_checkpoint(*sid, cursor.last_version)
    recovering = tip is None or (tip.start_version, tip.entry_hash, tip.checkpoint_hash) != (
        cursor.start_version,
        cursor.last_entry_hash,
        cursor.last_checkpoint_hash,
    )
    if recovering:
        if cursor is not None:
            probe_versions = (*probe_versions, 1, cursor.start_version, cursor.last_version)
        found = await _recover_tip(reader, *sid, probe_versions) if probe_versions else None
        if found is None:
            return WormStreamState("empty", etag=etag)
    elif fast_forward or (fast_forward_if_above or 0) > cursor.last_version + 1:
        scan = checked_tip if heal_storage else scan_worm_tip
        found = await scan(reader, tip)
    else:
        found = tip

    if not recovering and found is tip:
        return WormStreamState("active", cursor, etag, tip)
    if heal_storage is None:
        return WormStreamState("active", active_cursor(found), etag, found)

    conflict = "Concurrent cursor conflict during WORM heal"
    updated, new_etag, adv = await advance_cursor_to_checkpoint(heal_storage, found, etag)
    if updated is None:
        raise PreconditionFailedError(conflict)
    if updated.status == "halted":
        halt = await reader.get_halt(*sid)
        if halt is not None and halt.halted:
            return WormStreamState("halted", updated, new_etag, halt_incident=halt)
        raise PreconditionFailedError(conflict)
    if updated.last_version < found.entry.version:
        raise PreconditionFailedError(conflict)
    if not recovering or updated.last_version > found.entry.version:
        found = await reader.get_checkpoint(*sid, updated.last_version)
        if found is None:
            if recovering:
                raise PreconditionFailedError(conflict)
            raise StorageUnavailableError("WORM checkpoint vanished during fast-forward")
    if (updated.start_version, updated.last_entry_hash, updated.last_checkpoint_hash) != (
        found.start_version,
        found.entry_hash,
        found.checkpoint_hash,
    ):
        raise PreconditionFailedError(conflict)
    return WormStreamState("active", updated, new_etag, found, cursor_advanced=adv)


async def resolve_worm_stream(
    reader: WormStreamReader,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    *,
    probe_versions: Iterable[int] = (),
    fast_forward: bool = False,
    known_cursor: Any = _UNSET,
    known_halt: Any = _UNSET,
) -> WormStreamState:
    """Resolve authoritative WORM Stream state read-only (never writes cursors)."""
    return await _resolve_stream_impl(
        reader,
        app_id,
        ledger_id,
        stream_key,
        probe_versions=probe_versions,
        fast_forward=fast_forward,
        known_cursor=known_cursor,
        known_halt=known_halt,
    )


async def heal_worm_stream(
    storage: CheckpointStorage,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    *,
    probe_versions: Iterable[int] = (),
    fast_forward: bool = False,
    fast_forward_if_above: int | None = None,
) -> WormStreamState:
    """Resolve authoritative WORM Stream state and write back healed or advanced cursors."""
    return await _resolve_stream_impl(
        storage,
        app_id,
        ledger_id,
        stream_key,
        probe_versions=probe_versions,
        fast_forward=fast_forward,
        fast_forward_if_above=fast_forward_if_above,
        heal_storage=storage,
    )


async def resolve_authoritative_cursors(storage: CheckpointStorage) -> list[StreamCursor]:
    """List authoritative Stream Cursors without probing healthy active Streams."""
    cursors = await storage.list_cursors()
    halts = await storage.list_halts()
    halt_by_sid = {sid: h for h in halts if (sid := halt_stream_id(h)) is not None}
    by_sid: dict[tuple[str, str, str], StreamCursor] = {}
    for c in cursors:
        sid = (c.app_id, c.ledger_id, c.stream_key)
        if (c.status == "halted" or not c.last_version) and sid not in halt_by_sid:
            st = await resolve_worm_stream(
                storage,
                *sid,
                probe_versions=(1, c.start_version, c.last_version),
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
