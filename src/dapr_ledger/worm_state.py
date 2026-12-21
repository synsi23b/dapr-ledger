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
    active = _active_cursor(tip, updated_at=updated_at) if tip is not None else None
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
    lo = e.version
    nxt = await reader.get_checkpoint(e.app_id, e.ledger_id, e.stream_key, lo + 1)
    if nxt is None:
        return start_cp
    tip, lo, step = nxt, lo + 1, 2
    while True:
        cand = await reader.get_checkpoint(e.app_id, e.ledger_id, e.stream_key, lo + step)
        if cand is None:
            hi = lo + step
            break
        tip, lo = cand, lo + step
        step *= 2
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        cand = await reader.get_checkpoint(e.app_id, e.ledger_id, e.stream_key, mid)
        if cand is None:
            hi = mid
        else:
            tip, lo = cand, mid
    return tip


async def advance_cursor_to_checkpoint(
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
    for ver in sorted({v for v in probe_versions if v >= 1}, reverse=True):
        cp = await reader.get_checkpoint(app_id, ledger_id, stream_key, ver)
        if cp is not None:
            return await scan_worm_tip(reader, cp)
    cp = await reader.get_latest_checkpoint(app_id, ledger_id, stream_key)
    return await scan_worm_tip(reader, cp) if cp is not None else None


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
    cursor, etag = (
        await reader.get_cursor(app_id, ledger_id, stream_key)
        if known_cursor is _UNSET
        else (known_cursor, None)
    )
    halt_inc = (
        await reader.get_halt(app_id, ledger_id, stream_key) if known_halt is _UNSET else known_halt
    )
    if halt_inc is not None and halt_inc.halted:
        if cursor is not None and cursor.status == "halted":
            return WormStreamState("halted", cursor=cursor, etag=etag, halt_incident=halt_inc)
        if heal_storage is not None:
            halted, etag = await persist_halted_cursor(
                heal_storage,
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
        else:
            halted = _halted_cursor(
                cursor,
                app_id,
                ledger_id,
                stream_key,
                start_version=halt_inc.version or 1,
                reason=halt_inc.reason,
                halted_at=halt_inc.detected_at,
            )
        return WormStreamState(
            "halted", cursor=halted, etag=etag, halt_incident=halt_inc, healed_halt=True
        )

    cursor_advanced = False
    tip: CheckpointRecord | None = None

    async def _check_cas_halted(
        updated: StreamCursor | None, new_etag: str | None, adv: bool
    ) -> WormStreamState | None:
        if not adv and updated is not None and updated.status == "halted":
            halt_now = await reader.get_halt(app_id, ledger_id, stream_key)
            if halt_now is not None and halt_now.halted:
                return WormStreamState(
                    "halted", cursor=updated, etag=new_etag, halt_incident=halt_now
                )
            raise PreconditionFailedError("Concurrent cursor conflict during WORM heal")
        return None

    async def _recover(
        probes: Iterable[int],
    ) -> tuple[StreamCursor | None, str | None, WormStreamState | None]:
        nonlocal cursor_advanced, tip
        found = await _recover_tip(reader, app_id, ledger_id, stream_key, probes)
        if found is None:
            tip = None
            return None, etag, None
        if heal_storage is not None:
            updated, new_etag, adv = await advance_cursor_to_checkpoint(heal_storage, found, etag)
            if (halted_state := await _check_cas_halted(updated, new_etag, adv)) is not None:
                return updated, new_etag, halted_state
            cursor_advanced |= adv
            tip = (
                found
                if updated is not None and updated.last_version == found.entry.version
                else None
            )
            return updated, new_etag, None
        tip = found
        return _active_cursor(found), etag, None

    if cursor is not None and cursor.status == "halted":
        cursor, etag, halted_state = await _recover(
            (*probe_versions, 1, cursor.start_version, cursor.last_version)
        )
        if halted_state is not None:
            return halted_state
    elif cursor is None and probe_versions:
        cursor, etag, halted_state = await _recover(probe_versions)
        if halted_state is not None:
            return halted_state
    if cursor is None:
        return WormStreamState("empty", etag=etag)

    if tip is None and cursor.last_version >= 1:
        tip = await reader.get_checkpoint(app_id, ledger_id, stream_key, cursor.last_version)
    if tip is None or (tip.start_version, tip.entry_hash, tip.checkpoint_hash) != (
        cursor.start_version,
        cursor.last_entry_hash,
        cursor.last_checkpoint_hash,
    ):
        cursor, etag, halted_state = await _recover((1, cursor.start_version, cursor.last_version))
        if halted_state is not None:
            return halted_state
        if cursor is None:
            return WormStreamState("empty", etag=etag)
        if tip is None:
            tip = await reader.get_checkpoint(app_id, ledger_id, stream_key, cursor.last_version)
            if tip is None:
                return WormStreamState("empty", etag=etag)

    if fast_forward or (
        fast_forward_if_above is not None and fast_forward_if_above > cursor.last_version + 1
    ):
        nxt = await reader.get_checkpoint(app_id, ledger_id, stream_key, cursor.last_version + 1)
        if nxt is not None:
            scanned = await scan_worm_tip(reader, nxt)
            if heal_storage is not None:
                updated, new_etag, adv = await advance_cursor_to_checkpoint(
                    heal_storage, scanned, etag
                )
                if (halted_state := await _check_cas_halted(updated, new_etag, adv)) is not None:
                    return halted_state
                cursor_advanced |= adv
                if updated is not None:
                    cursor, etag = updated, new_etag
                if cursor.last_version != tip.entry.version:
                    refreshed = await reader.get_checkpoint(
                        app_id, ledger_id, stream_key, cursor.last_version
                    )
                    if refreshed is None:
                        raise StorageUnavailableError(
                            "WORM checkpoint vanished during fast-forward"
                        )
                    tip = refreshed
            else:
                tip, cursor = scanned, _active_cursor(scanned)

    return WormStreamState(
        "active", cursor=cursor, etag=etag, tip=tip, cursor_advanced=cursor_advanced
    )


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
        if c.status == "halted" and sid not in halt_by_sid:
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
