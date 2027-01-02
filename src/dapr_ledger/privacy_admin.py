from __future__ import annotations

import base64
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, cast

from dapr_ledger._internal import validate_pos_int
from dapr_ledger._privacy_dapr import DaprStateSubjectStore
from dapr_ledger.dapr_http import first_write_item
from dapr_ledger.errors import PreconditionFailedError
from dapr_ledger.models import validate_identifier
from dapr_ledger.postgres import PostgresLedgerStorage, _validate_pg_ident
from dapr_ledger.privacy import (
    _KEY_ID_RE,
    _KW_PREFIX,
    InMemorySubjectStore,
    LocalAesKeyWrapper,
    SubjectRecord,
    SubjectStore,
)
from dapr_ledger.privacy_cache import CachingSubjectStore
from dapr_ledger.privacy_stores import MongoSubjectStore, PostgresSubjectStore, _mongo_rec, _pg_row

__all__ = [
    "KekInventory",
    "RewrapBatchResult",
    "SubjectPage",
    "SubjectSummary",
    "bump_cache_epoch",
    "get_cache_epoch",
    "get_kek_inventory",
    "grant_mongo_ops_role_js",
    "grant_mongo_producer_subjects_role_js",
    "grant_postgres_ops_role_sql",
    "grant_postgres_producer_subjects_role_sql",
    "list_subjects",
    "parse_wrapped_dek_key_id",
    "rewrap_subject_deks",
    "unwrap_subject_store",
]

_PG_LIST_ALL = (
    "SELECT subject_id, external_id, wrapped_dek, stream_epochs "
    "FROM {tbl} ORDER BY external_id ASC, subject_id ASC"
)
_PG_LIST_QUERY = (
    "SELECT subject_id, external_id, wrapped_dek, stream_epochs FROM {tbl} "
    "WHERE external_id ILIKE %s ESCAPE '\\' OR subject_id LIKE %s ESCAPE '\\' "
    "ORDER BY external_id ASC, subject_id ASC"
)
_PG_REWRAP_CAS = (
    "UPDATE {tbl} SET wrapped_dek = %s WHERE subject_id = %s AND wrapped_dek = %s "
    "RETURNING subject_id"
)


def parse_wrapped_dek_key_id(wrapped_dek: bytes) -> str | None:
    """Extract the KEK key_id from a kw:v1:<key_id>:... wrapped DEK without unwrapping."""
    if not isinstance(wrapped_dek, (bytes, bytearray)) or not wrapped_dek.startswith(_KW_PREFIX):
        return None
    rest = bytes(wrapped_dek[len(_KW_PREFIX) :])
    if b":" not in rest:
        return None
    kid_b, blob = rest.split(b":", 1)
    if not blob:
        return None
    try:
        kid = kid_b.decode("ascii")
    except UnicodeDecodeError:
        return None
    return kid if _KEY_ID_RE.fullmatch(kid) else None


@dataclass(frozen=True, slots=True)
class SubjectSummary:
    """Non-secret administrative view of one SubjectRecord (excludes wrapped DEK)."""

    subject_id: str
    external_id: str
    kek_key_id: str | None
    stream_epochs: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        object.__setattr__(self, "stream_epochs", MappingProxyType(dict(self.stream_epochs)))


@dataclass(frozen=True, slots=True)
class SubjectPage:
    """Paginated result of administrative subject listing."""

    items: tuple[SubjectSummary, ...]
    total: int
    limit: int
    offset: int
    has_more: bool


@dataclass(frozen=True, slots=True)
class KekInventory:
    """Counts of subject wrapped DEKs grouped by KEK key_id."""

    counts: Mapping[str, int]
    total_subjects: int
    unprefixed_count: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "counts", MappingProxyType(dict(self.counts)))


@dataclass(frozen=True, slots=True)
class RewrapBatchResult:
    """Summary of one batched KEK re-wrapping run."""

    scanned: int
    rewrapped: int
    skipped: int
    conflicts: int
    target_key_id: str
    remaining_source_count: int


def unwrap_subject_store(store: SubjectStore) -> SubjectStore:
    """Unwrap any nested CachingSubjectStore wrappers to reach the concrete backend."""
    cur: Any = store
    while isinstance(cur, CachingSubjectStore):
        cur = cur.inner
    return cast(SubjectStore, cur)


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _matches_query(rec: SubjectRecord, query: str | None) -> bool:
    if not query:
        return True
    return query.lower() in rec.external_id.lower() or rec.subject_id.startswith(query)


def _to_summary(rec: SubjectRecord) -> SubjectSummary:
    return SubjectSummary(
        subject_id=rec.subject_id,
        external_id=rec.external_id,
        kek_key_id=parse_wrapped_dek_key_id(rec.wrapped_dek),
        stream_epochs=rec.stream_epochs,
    )


async def _load_records(
    backend: SubjectStore, *, query: str | None = None
) -> tuple[list[SubjectRecord], int | None]:
    if isinstance(backend, MongoSubjectStore):
        col = backend._collection()
        filt: dict[str, Any] = {}
        if query:
            esc = re.escape(query)
            filt = {
                "$or": [
                    {"external_id": {"$regex": esc, "$options": "i"}},
                    {"subject_id": {"$regex": f"^{esc}"}},
                ]
            }
        docs = await col.find(filt, sort=[("external_id", 1), ("subject_id", 1)]).to_list()
        total_hint: int | None = None
        if callable(getattr(col, "count_documents", None)):
            total_hint = int(await col.count_documents(filt))
        return [_mongo_rec(d) for d in docs], total_hint
    if isinstance(backend, PostgresSubjectStore):
        pool, sql, _, tbl = await backend._ready()
        if query:
            esc = _escape_like(query)
            stmt = sql.SQL(_PG_LIST_QUERY).format(tbl=tbl)
            params: tuple[Any, ...] = (f"%{esc}%", f"{esc}%")
        else:
            stmt = sql.SQL(_PG_LIST_ALL).format(tbl=tbl)
            params = ()
        async with pool.connection() as conn:
            rows = await (await conn.execute(stmt, params)).fetchall()
        return [_pg_row(r) for r in rows], None
    if isinstance(backend, DaprStateSubjectStore):
        sids = await backend.list_subject_ids()
        if not sids:
            return [], None
        recs = list((await backend.get_many_by_subject_ids(sids)).values())
        return [r for r in recs if _matches_query(r, query)], None
    if isinstance(backend, InMemorySubjectStore):
        async with backend._lock:
            recs = list(backend._by_sid.values())
        return [r for r in recs if _matches_query(r, query)], None
    raise TypeError(f"Unsupported SubjectStore type: {type(backend).__name__}")


async def list_subjects(
    store: SubjectStore,
    *,
    query: str | None = None,
    kek_key_id: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> SubjectPage:
    """List subject summaries without exposing wrapped DEKs."""
    validate_pos_int("limit", limit)
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be >= 0")
    clean_query = query.strip() if isinstance(query, str) and query.strip() else None
    backend = unwrap_subject_store(store)
    recs, total_hint = await _load_records(backend, query=clean_query)
    if kek_key_id is not None:
        recs = [r for r in recs if parse_wrapped_dek_key_id(r.wrapped_dek) == kek_key_id]
        total = len(recs)
    else:
        total = total_hint if total_hint is not None else len(recs)
    recs.sort(key=lambda r: (r.external_id, r.subject_id))
    page = recs[offset : offset + limit]
    items = tuple(_to_summary(r) for r in page)
    return SubjectPage(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        has_more=(offset + len(items)) < total,
    )


async def get_kek_inventory(store: SubjectStore) -> KekInventory:
    """Count subject wrapped DEKs grouped by KEK key_id prefix without unwrapping."""
    backend = unwrap_subject_store(store)
    recs, _ = await _load_records(backend)
    counts: dict[str, int] = {}
    unprefixed = 0
    for rec in recs:
        kid = parse_wrapped_dek_key_id(rec.wrapped_dek)
        if kid is None:
            unprefixed += 1
        else:
            counts[kid] = counts.get(kid, 0) + 1
    return KekInventory(
        counts=dict(sorted(counts.items())),
        total_subjects=len(recs),
        unprefixed_count=unprefixed,
    )


async def _cas_replace_dek(
    backend: SubjectStore, subject_id: str, old_dek: bytes, new_dek: bytes
) -> bool:
    if isinstance(backend, MongoSubjectStore):
        res = await backend._collection().update_one(
            {"subject_id": subject_id, "wrapped_dek": old_dek},
            {"$set": {"wrapped_dek": new_dek}},
        )
        return bool(res.matched_count == 1)
    if isinstance(backend, PostgresSubjectStore):
        pool, sql, _, tbl = await backend._ready()
        stmt = sql.SQL(_PG_REWRAP_CAS).format(tbl=tbl)
        async with pool.connection() as conn:
            cur = await PostgresLedgerStorage._execute_write(
                conn, stmt, (new_dek, subject_id, old_dek)
            )
            return (await cur.fetchone()) is not None
    if isinstance(backend, DaprStateSubjectStore):
        id_key = backend._id_key(subject_id)
        raw, etag = await backend._get(id_key)
        if not isinstance(raw, Mapping):
            return False
        try:
            cur_dek = base64.b64decode(str(raw["wrapped_dek"]).encode("ascii"), validate=True)
        except (KeyError, ValueError):
            return False
        if cur_dek != old_dek:
            return False
        updated = {**raw, "wrapped_dek": base64.b64encode(new_dek).decode("ascii")}
        try:
            await backend.http_client.state_save(
                backend.store_name,
                [first_write_item(id_key, updated, etag)],
                metadata=backend._meta,
            )
            return True
        except PreconditionFailedError:
            return False
    if isinstance(backend, InMemorySubjectStore):
        async with backend._lock:
            cur = backend._by_sid.get(subject_id)
            if cur is None or cur.wrapped_dek != old_dek:
                return False
            backend._by_sid[subject_id] = SubjectRecord(
                cur.subject_id, cur.external_id, new_dek, cur.stream_epochs
            )
            return True
    raise TypeError(f"Unsupported SubjectStore type: {type(backend).__name__}")


async def rewrap_subject_deks(
    store: SubjectStore,
    key_wrapper: LocalAesKeyWrapper,
    *,
    source_key_id: str | None = None,
    batch_size: int = 200,
    dry_run: bool = False,
) -> RewrapBatchResult:
    """Re-wrap subject DEKs to key_wrapper.active_key_id with CAS conflict detection."""
    validate_pos_int("batch_size", batch_size)
    target_key_id = key_wrapper.active_key_id
    if source_key_id is not None and source_key_id not in key_wrapper.key_ids:
        raise ValueError(f"Unknown source_key_id {source_key_id!r}")
    backend = unwrap_subject_store(store)
    recs, _ = await _load_records(backend)
    recs.sort(key=lambda r: (r.external_id, r.subject_id))
    rewrapped = skipped = conflicts = remaining = 0
    for rec in recs:
        kid = parse_wrapped_dek_key_id(rec.wrapped_dek)
        matches = kid == source_key_id if source_key_id is not None else kid != target_key_id
        if not matches:
            skipped += 1
            continue
        if dry_run or (rewrapped + conflicts) >= batch_size:
            remaining += 1
            continue
        dek = await key_wrapper.unwrap(rec.wrapped_dek)
        new_dek = await key_wrapper.wrap(dek)
        if await _cas_replace_dek(backend, rec.subject_id, rec.wrapped_dek, new_dek):
            rewrapped += 1
            if source_key_id is not None and source_key_id == target_key_id:
                remaining += 1
        else:
            conflicts += 1
            remaining += 1
    return RewrapBatchResult(
        scanned=len(recs),
        rewrapped=rewrapped,
        skipped=skipped,
        conflicts=conflicts,
        target_key_id=target_key_id,
        remaining_source_count=remaining,
    )


async def get_cache_epoch(store: SubjectStore) -> int:
    """Read the subject cache invalidation epoch from the underlying SubjectStore."""
    backend = unwrap_subject_store(store)
    reader = getattr(backend, "get_cache_epoch", None)
    if not callable(reader):
        raise TypeError(f"SubjectStore {type(backend).__name__} does not support cache epochs")
    return int(await reader())


async def bump_cache_epoch(store: SubjectStore) -> int:
    """Increment and return the subject cache invalidation epoch on the underlying store."""
    backend = unwrap_subject_store(store)
    bumper = getattr(backend, "bump_cache_epoch", None)
    if not callable(bumper):
        raise TypeError(f"SubjectStore {type(backend).__name__} does not support cache epochs")
    return int(await bumper())


def _validate_mongo_role(role_name: str, database: str) -> tuple[str, str]:
    if (
        not isinstance(role_name, str)
        or not role_name.strip()
        or any(ord(c) < 0x20 for c in role_name)
    ):
        raise ValueError("role_name must be a non-empty string without control characters")
    return role_name.strip(), validate_identifier(database, field_name="database")


def _format_mongo_role(db_name: str, role_name: str, privileges: list[dict[str, Any]]) -> str:
    role_doc = {"role": role_name, "privileges": privileges, "roles": []}
    return f"db.getSiblingDB({json.dumps(db_name)}).createRole({json.dumps(role_doc, indent=2)});"


def grant_mongo_producer_subjects_role_js(
    role_name: str, *, database: str, collection: str = "dapr_ledger_subjects"
) -> str:
    """Return a mongosh script for producer subject access (find/insert subjects, find meta)."""
    clean_role, db_name = _validate_mongo_role(role_name, database)
    col_name = validate_identifier(collection, field_name="collection", is_ledger_id=True)
    meta_name = validate_identifier(
        f"{col_name}_meta", field_name="meta_collection", is_ledger_id=True
    )
    return _format_mongo_role(
        db_name,
        clean_role,
        [
            {"resource": {"db": db_name, "collection": col_name}, "actions": ["find", "insert"]},
            {"resource": {"db": db_name, "collection": meta_name}, "actions": ["find"]},
        ],
    )


def grant_mongo_ops_role_js(
    role_name: str,
    *,
    database: str,
    ledger_ids: Sequence[str],
    heads_collection: str = "dapr_ledger_stream_heads",
    cursors_collection: str = "dapr_ledger_pub_cursors",
    subjects_collection: str = "dapr_ledger_subjects",
    enable_privacy_write: bool = False,
    enable_recovery_write: bool = False,
) -> str:
    """Return a least-privilege mongosh role script for dapr-ledger-ops."""
    clean_role, db_name = _validate_mongo_role(role_name, database)
    heads_name = validate_identifier(
        heads_collection, field_name="heads_collection", is_ledger_id=True
    )
    cursors_name = validate_identifier(
        cursors_collection, field_name="cursors_collection", is_ledger_id=True
    )
    if heads_name == cursors_name:
        raise ValueError("heads_collection and cursors_collection must differ")
    subj_name = validate_identifier(
        subjects_collection, field_name="subjects_collection", is_ledger_id=True
    )
    meta_name = validate_identifier(
        f"{subj_name}_meta", field_name="meta_collection", is_ledger_id=True
    )
    clean_ledgers = [
        validate_identifier(lid, field_name="ledger_id", is_ledger_id=True) for lid in ledger_ids
    ]
    if not clean_ledgers:
        raise ValueError("ledger_ids must contain at least one ledger_id")
    ledger_actions = ["find", "insert"] if enable_recovery_write else ["find"]
    state_actions = ["find", "insert", "update"] if enable_recovery_write else ["find"]
    if enable_privacy_write:
        subj_actions = ["find", "update", "remove"]
    elif enable_recovery_write:
        subj_actions = ["find", "update"]
    else:
        subj_actions = ["find"]
    meta_actions = (
        ["find", "insert", "update"]
        if (enable_privacy_write or enable_recovery_write)
        else ["find"]
    )
    privileges: list[dict[str, Any]] = [
        {"resource": {"db": db_name, "collection": col_name}, "actions": ledger_actions}
        for lid in clean_ledgers
        for col_name in (lid, f"{lid}__snapshots")
    ]
    privileges.extend(
        {"resource": {"db": db_name, "collection": name}, "actions": state_actions}
        for name in (heads_name, cursors_name)
    )
    privileges.append(
        {"resource": {"db": db_name, "collection": subj_name}, "actions": subj_actions}
    )
    privileges.append(
        {"resource": {"db": db_name, "collection": meta_name}, "actions": meta_actions}
    )
    return _format_mongo_role(db_name, clean_role, privileges)


def grant_postgres_producer_subjects_role_sql(
    role_name: str, *, schema: str = "public", table_prefix: str = "dapr_ledger"
) -> str:
    """Return SQL granting producer SELECT/INSERT on subjects and SELECT on subjects_meta."""
    role = _validate_pg_ident(role_name, label="role_name")
    sch = _validate_pg_ident(schema, label="schema")
    pfx = _validate_pg_ident(table_prefix, label="table_prefix")
    subj = _validate_pg_ident(f"{pfx}_subjects", label="table_name")
    meta = _validate_pg_ident(f"{pfx}_subjects_meta", label="meta_table_name")
    return (
        f'GRANT USAGE ON SCHEMA "{sch}" TO "{role}";\n'
        f'REVOKE ALL ON TABLE "{sch}"."{subj}", "{sch}"."{meta}" FROM "{role}";\n'
        f'GRANT SELECT, INSERT ON TABLE "{sch}"."{subj}" TO "{role}";\n'
        f'GRANT SELECT ON TABLE "{sch}"."{meta}" TO "{role}";'
    )


def grant_postgres_ops_role_sql(
    role_name: str,
    *,
    schema: str = "public",
    table_prefix: str = "dapr_ledger",
    enable_privacy_write: bool = False,
    enable_recovery_write: bool = False,
) -> str:
    """Return least-privilege SQL grants for dapr-ledger-ops."""
    role = _validate_pg_ident(role_name, label="role_name")
    sch = _validate_pg_ident(schema, label="schema")
    pfx = _validate_pg_ident(table_prefix, label="table_prefix")
    tbl = {
        k: f'"{sch}"."{_validate_pg_ident(f"{pfx}_{k}", label="table_name")}"'
        for k in (
            "entries",
            "snapshots",
            "stream_heads",
            "pub_cursors",
            "subjects",
            "subjects_meta",
        )
    }
    audit_priv = "SELECT, INSERT" if enable_recovery_write else "SELECT"
    state_priv = "SELECT, INSERT, UPDATE" if enable_recovery_write else "SELECT"
    if enable_privacy_write:
        subj_priv = "SELECT, UPDATE, DELETE"
    elif enable_recovery_write:
        subj_priv = "SELECT, UPDATE"
    else:
        subj_priv = "SELECT"
    meta_priv = (
        "SELECT, INSERT, UPDATE" if (enable_privacy_write or enable_recovery_write) else "SELECT"
    )
    all_tbls = ", ".join(tbl.values())
    return (
        f'GRANT USAGE ON SCHEMA "{sch}" TO "{role}";\n'
        f'REVOKE ALL ON TABLE {all_tbls} FROM "{role}";\n'
        f'GRANT {audit_priv} ON TABLE {tbl["entries"]}, {tbl["snapshots"]} TO "{role}";\n'
        f'GRANT {state_priv} ON TABLE {tbl["stream_heads"]}, {tbl["pub_cursors"]} TO "{role}";\n'
        f'GRANT {subj_priv} ON TABLE {tbl["subjects"]} TO "{role}";\n'
        f'GRANT {meta_priv} ON TABLE {tbl["subjects_meta"]} TO "{role}";'
    )
