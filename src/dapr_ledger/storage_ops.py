from __future__ import annotations

import asyncio
import math
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from dapr_ledger._internal import utc_now_iso
from dapr_ledger.dapr_state import DaprStateLedgerStorage, state_ledger_metadata
from dapr_ledger.models import validate_identifier
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.postgres import PostgresLedgerStorage, _require_psycopg
from dapr_ledger.storage import (
    LedgerStorage,
    PublishCursor,
    encode_storage_segment,
    inspect_stored_entry,
)
from dapr_ledger.testing import InMemoryLedgerStorage

__all__ = [
    "QuiescenceReport",
    "StreamOutboxStatus",
    "check_producer_quiescence",
    "list_outbox_status",
]


@dataclass(frozen=True, slots=True)
class StreamOutboxStatus:
    """Outbox, lease, and snapshot status for one stream in producer storage."""

    stream_key: str
    head_version: int
    head_hash: str | None
    published_through: int
    extra_published: tuple[int, ...]
    unpublished_count: int
    lease_owner: str | None
    lease_expires_at: float | None
    lease_active: bool
    latest_snapshot_version: int | None


@dataclass(frozen=True, slots=True)
class QuiescenceReport:
    """Result of probing whether producer writes and publisher leases are quiescent."""

    quiescent: bool
    checked_at: str
    active_leases: tuple[dict[str, Any], ...]
    head_snapshot: dict[str, dict[str, int]]
    drifted_streams: tuple[str, ...]


def _valid_int(val: Any) -> int | None:
    return val if isinstance(val, int) and not isinstance(val, bool) and val >= 0 else None


def _valid_pos_int(val: Any) -> int | None:
    return val if isinstance(val, int) and not isinstance(val, bool) and val >= 1 else None


def _build_status(
    stream_key: str,
    head_version: int,
    head_hash: str | None,
    cursor: PublishCursor,
    lease_owner: str | None,
    lease_expires_at: Any,
    latest_snapshot_version: int | None,
    ts: float,
) -> StreamOutboxStatus:
    extra_sorted = tuple(sorted(cursor.extra))
    in_range = sum(1 for v in extra_sorted if cursor.published_through < v <= head_version)
    unpublished = max(0, head_version - cursor.published_through - in_range)
    valid_exp = (
        float(lease_expires_at)
        if isinstance(lease_expires_at, (int, float))
        and not isinstance(lease_expires_at, bool)
        and math.isfinite(lease_expires_at)
        else None
    )
    owner = lease_owner if isinstance(lease_owner, str) and lease_owner else None
    lease_active = owner is not None and valid_exp is not None and valid_exp > ts
    return StreamOutboxStatus(
        stream_key=stream_key,
        head_version=head_version,
        head_hash=head_hash,
        published_through=cursor.published_through,
        extra_published=extra_sorted,
        unpublished_count=unpublished,
        lease_owner=owner,
        lease_expires_at=valid_exp,
        lease_active=lease_active,
        latest_snapshot_version=latest_snapshot_version,
    )


async def _mongo_outbox_status(
    storage: MongoLedgerStorage, ledger_id: str, ts: float
) -> list[StreamOutboxStatus]:
    db = storage.database
    head_docs = await db[storage.heads_collection].find({"ledger_id": ledger_id}).to_list()
    cur_docs = await db[storage.cursors_collection].find({"ledger_id": ledger_id}).to_list()
    snap_col = db[f"{ledger_id}__snapshots"]
    pipeline = [
        {"$sort": {"snapshot.stream_key": 1, "snapshot.version": -1}},
        {"$group": {"_id": "$snapshot.stream_key", "doc": {"$first": "$$ROOT"}}},
    ]
    snap_rows = await snap_col.aggregate(pipeline).to_list(length=None)
    heads = {
        str(d["stream_key"]): (_valid_int(d.get("head_version")) or 0, d.get("head_hash"))
        for d in head_docs
        if isinstance(d.get("stream_key"), str)
    }
    cursors = {str(d["stream_key"]): d for d in cur_docs if isinstance(d.get("stream_key"), str)}
    snaps: dict[str, int] = {}
    for row in snap_rows:
        sk = row.get("_id")
        snap_body = (row.get("doc") or {}).get("snapshot") or {}
        ver = _valid_pos_int(snap_body.get("version"))
        if isinstance(sk, str) and ver is not None:
            snaps[sk] = ver
    out: list[StreamOutboxStatus] = []
    for sk in sorted(set(heads) | set(cursors) | set(snaps)):
        hv, hh = heads.get(sk, (0, None))
        cdoc = cursors.get(sk) or {}
        out.append(
            _build_status(
                sk,
                hv,
                str(hh) if isinstance(hh, str) and hh else None,
                PublishCursor.from_raw(cdoc),
                cdoc.get("lease_owner"),
                cdoc.get("lease_expires_at"),
                snaps.get(sk),
                ts,
            )
        )
    return out


async def _postgres_outbox_status(
    storage: PostgresLedgerStorage, ledger_id: str, ts: float
) -> list[StreamOutboxStatus]:
    sql, _, _ = _require_psycopg()
    heads_tbl = sql.Identifier(storage.schema, storage.heads_table)
    cursors_tbl = sql.Identifier(storage.schema, storage.cursors_table)
    snaps_tbl = sql.Identifier(storage.schema, storage.snapshots_table)
    pool = await storage.get_pool()
    async with pool.connection() as conn:
        h_rows = await (
            await conn.execute(
                sql.SQL(
                    "SELECT stream_key, head_version, head_hash FROM {t} WHERE ledger_id = %s"
                ).format(t=heads_tbl),
                (ledger_id,),
            )
        ).fetchall()
        c_rows = await (
            await conn.execute(
                sql.SQL(
                    "SELECT stream_key, published_through, extra, lease_owner, lease_expires_at "
                    "FROM {t} WHERE ledger_id = %s"
                ).format(t=cursors_tbl),
                (ledger_id,),
            )
        ).fetchall()
        s_rows = await (
            await conn.execute(
                sql.SQL(
                    "SELECT stream_key, MAX(version) FROM {t} "
                    "WHERE ledger_id = %s GROUP BY stream_key"
                ).format(t=snaps_tbl),
                (ledger_id,),
            )
        ).fetchall()
    heads = {str(r[0]): (_valid_int(r[1]) or 0, r[2]) for r in h_rows}
    cursors = {str(r[0]): r for r in c_rows}
    snaps = {str(r[0]): ver for r in s_rows if (ver := _valid_pos_int(r[1])) is not None}
    out: list[StreamOutboxStatus] = []
    for sk in sorted(set(heads) | set(cursors) | set(snaps)):
        hv, hh = heads.get(sk, (0, None))
        crow = cursors.get(sk)
        if crow is not None:
            cursor = PublishCursor.from_fields(crow[1], crow[2])
            owner, exp = crow[3], crow[4]
        else:
            cursor, owner, exp = PublishCursor(), None, None
        out.append(
            _build_status(
                sk,
                hv,
                str(hh) if isinstance(hh, str) and hh else None,
                cursor,
                owner,
                exp,
                snaps.get(sk),
                ts,
            )
        )
    return out


def _dapr_state_key(prefix: str, kind: str, ledger_id: str, stream_key: str) -> str:
    return (
        f"{prefix}:{kind}:{encode_storage_segment(ledger_id)}:{encode_storage_segment(stream_key)}"
    )


async def _dapr_outbox_status(
    storage: DaprStateLedgerStorage, ledger_id: str, ts: float
) -> list[StreamOutboxStatus]:
    streams = await storage.list_stream_keys(ledger_id)
    if not streams:
        return []
    meta = state_ledger_metadata(ledger_id)
    h_keys = [storage.head_key(ledger_id, sk) for sk in streams]
    c_keys = [storage.pub_cursor_key(ledger_id, sk) for sk in streams]
    l_keys = [_dapr_state_key(storage.key_prefix, "pub-lease", ledger_id, sk) for sk in streams]
    s_keys = [_dapr_state_key(storage.key_prefix, "snapshot", ledger_id, sk) for sk in streams]
    fetched = await storage.http_client.state_bulk_get(
        storage.store_name, h_keys + c_keys + l_keys + s_keys, metadata=meta
    )
    out: list[StreamOutboxStatus] = []
    for sk, hk, ck, lk, skey in zip(streams, h_keys, c_keys, l_keys, s_keys, strict=True):
        head = fetched.get(hk)
        hv = (_valid_int(head.get("version")) or 0) if isinstance(head, dict) else 0
        hh = head.get("entry_hash") if isinstance(head, dict) else None
        raw_lease = fetched.get(lk)
        lease = raw_lease if isinstance(raw_lease, dict) else {}
        snap = fetched.get(skey)
        snap_ver = (
            _valid_pos_int(snap["snapshot"].get("version"))
            if isinstance(snap, dict) and isinstance(snap.get("snapshot"), dict)
            else None
        )
        out.append(
            _build_status(
                sk,
                hv,
                str(hh) if isinstance(hh, str) and hh else None,
                PublishCursor.from_raw(fetched.get(ck)),
                lease.get("owner"),
                lease.get("expires_at"),
                snap_ver,
                ts,
            )
        )
    return out


async def _inmemory_outbox_status(
    storage: InMemoryLedgerStorage, ledger_id: str, ts: float
) -> list[StreamOutboxStatus]:
    heads = await storage.list_stream_heads(ledger_id)
    cur_keys = {sk for lid, sk in storage.pub_cursors if lid == ledger_id}
    lease_keys = {sk for lid, sk in storage.leases if lid == ledger_id}
    snap_keys = {sk for lid, sk in storage.snapshots if lid == ledger_id}
    out: list[StreamOutboxStatus] = []
    for sk in sorted(set(heads) | cur_keys | lease_keys | snap_keys):
        meta = inspect_stored_entry(heads[sk]) if sk in heads else None
        hv = meta.version or 0 if meta is not None else 0
        hh = meta.entry_hash if meta is not None else None
        cursor = PublishCursor.from_raw(storage.pub_cursors.get((ledger_id, sk)))
        lease = storage.leases.get((ledger_id, sk))
        owner, exp = (lease[0], lease[1]) if lease is not None else (None, None)
        snap = storage.snapshots.get((ledger_id, sk))
        snap_ver = snap.snapshot.version if snap is not None else None
        out.append(_build_status(sk, hv, hh, cursor, owner, exp, snap_ver, ts))
    return out


async def list_outbox_status(
    storage: LedgerStorage, ledger_id: str, *, now: float | None = None
) -> list[StreamOutboxStatus]:
    """Return sorted per-stream outbox, lease, and snapshot status for ledger_id."""
    clean_lid = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
    ts = time.time() if now is None else now
    if isinstance(storage, MongoLedgerStorage):
        return await _mongo_outbox_status(storage, clean_lid, ts)
    if isinstance(storage, PostgresLedgerStorage):
        return await _postgres_outbox_status(storage, clean_lid, ts)
    if isinstance(storage, DaprStateLedgerStorage):
        return await _dapr_outbox_status(storage, clean_lid, ts)
    if isinstance(storage, InMemoryLedgerStorage):
        return await _inmemory_outbox_status(storage, clean_lid, ts)
    raise TypeError(f"Unsupported LedgerStorage type: {type(storage).__name__}")


def _collect_leases(
    statuses_by_ledger: dict[str, list[StreamOutboxStatus]],
) -> dict[tuple[str, str], dict[str, Any]]:
    leases: dict[tuple[str, str], dict[str, Any]] = {}
    for lid, statuses in statuses_by_ledger.items():
        for st in statuses:
            if st.lease_active:
                leases[(lid, st.stream_key)] = {
                    "ledger_id": lid,
                    "stream_key": st.stream_key,
                    "owner": st.lease_owner,
                    "expires_at": st.lease_expires_at,
                }
    return leases


async def check_producer_quiescence(
    storage: LedgerStorage,
    ledger_ids: Sequence[str],
    *,
    probe_seconds: float = 0.0,
    now: Callable[[], float] | None = None,
) -> QuiescenceReport:
    """Check whether producer heads are stable and no publisher leases are active."""
    if (
        isinstance(probe_seconds, bool)
        or not isinstance(probe_seconds, (int, float))
        or not math.isfinite(probe_seconds)
        or probe_seconds < 0
    ):
        raise ValueError("probe_seconds must be finite and >= 0")
    clean_lids = [
        validate_identifier(lid, field_name="ledger_id", is_ledger_id=True) for lid in ledger_ids
    ]
    clock = time.time if now is None else now
    pass1 = {lid: await list_outbox_status(storage, lid, now=clock()) for lid in clean_lids}
    snap1 = {lid: {st.stream_key: st.head_version for st in sts} for lid, sts in pass1.items()}
    leases = _collect_leases(pass1)
    drifted: list[str] = []
    if probe_seconds > 0:
        await asyncio.sleep(probe_seconds)
        pass2 = {lid: await list_outbox_status(storage, lid, now=clock()) for lid in clean_lids}
        snap2 = {lid: {st.stream_key: st.head_version for st in sts} for lid, sts in pass2.items()}
        leases.update(_collect_leases(pass2))
        for lid in clean_lids:
            all_sks = set(snap1[lid]) | set(snap2[lid])
            for sk in all_sks:
                if snap1[lid].get(sk, 0) != snap2[lid].get(sk, 0):
                    drifted.append(f"{lid}:{sk}")
        head_snapshot = snap2
    else:
        head_snapshot = snap1
    drifted_sorted = tuple(sorted(set(drifted)))
    active_sorted = tuple(leases[k] for k in sorted(leases))
    return QuiescenceReport(
        quiescent=not active_sorted and not drifted_sorted,
        checked_at=utc_now_iso(),
        active_leases=active_sorted,
        head_snapshot=head_snapshot,
        drifted_streams=drifted_sorted,
    )
