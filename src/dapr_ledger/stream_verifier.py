from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Generic, Literal, TypeVar

from pydantic import ValidationError

from dapr_ledger._internal import (
    BoundedLRUMap,
    anchor_violations,
    collect_anchors,
    normalize_allowed_key_ids,
    parse_optional_timestamp,
    validate_pos_int,
)
from dapr_ledger.errors import LedgerRollbackError, LedgerTamperedError
from dapr_ledger.models import LedgerEntry, StoredLedgerEntry, StreamSummary, VerifiedLedgerEntry
from dapr_ledger.schema import LedgerSchema, extract_schema_version
from dapr_ledger.signing import KeyResolver, is_authorized_signer
from dapr_ledger.storage import (
    LedgerStorage,
    StoredEntry,
    extract_stored_head,
    inspect_stored_entry,
    iter_chain_reset_candidates,
    stored_entry_to_dict,
)
from dapr_ledger.verification import ChainEntryResult, verify_chain, verify_stream_snapshot
from dapr_ledger.version import __version__

logger = logging.getLogger(__name__)

TPayload = TypeVar("TPayload")
StreamHeadRef = tuple[int, str]
SchemaSource = LedgerSchema | Callable[[], LedgerSchema]
_APPEND_TAIL_LIMIT = 65


@dataclass(frozen=True, slots=True)
class AppendCommit:
    """Outcome of a verified append executed through StreamVerifier.commit_append."""

    entry: StoredLedgerEntry
    verified: bool
    chain_reset: bool


def _entry_version_label(entry: LedgerEntry[Any] | dict[str, Any]) -> Any:
    return entry.version if isinstance(entry, LedgerEntry) else entry.get("version")


def _extract_head_or_tampered(stream_key: str, raw: StoredEntry | None) -> StreamHeadRef | None:
    try:
        return extract_stored_head(raw)
    except (KeyError, TypeError, ValueError) as exc:
        raise LedgerTamperedError(stream_key, ["corrupted_head"]) from exc


def _find_chain_reset_tail(
    docs: list[StoredEntry], *, min_version: int = 2
) -> tuple[list[StoredEntry], int] | None:
    for idx, ver, _ in iter_chain_reset_candidates(docs, min_version=min_version):
        return docs[idx:], ver
    return None


class StreamVerifier(Generic[TPayload]):
    """Stateful Stream verification and high-water-mark engine for one Ledger."""

    def __init__(
        self,
        storage: LedgerStorage,
        *,
        app_id: str,
        ledger_id: str,
        key_resolver: KeyResolver,
        schema: SchemaSource | None = None,
        allowed_key_ids: Collection[str] | None = None,
        ledger_module_version: str = __version__,
        known_heads: Mapping[str, StreamHeadRef] | None = None,
        verified_heads: Mapping[str, StreamHeadRef] | None = None,
        max_read_attempts: int = 4,
        max_tracked_streams: int | None = None,
    ) -> None:
        """Initialize the verifier with optional LRU capping on tracked stream maps.

        When ``max_tracked_streams`` is set and a stream is evicted from the LRU maps,
        its in-process high-water-mark rollback anchor is forgotten until the stream is
        observed again (so an external rollback or truncation occurring while evicted is
        not caught locally by this verifier), and the next ``get_latest()`` re-verifies
        from the latest signed snapshot anchor (or ``v1`` if no snapshot exists).
        Contradictions in seeded ``known_heads`` / ``verified_heads`` are always checked
        across all seeded entries before any LRU truncation is applied.
        """
        validate_pos_int("max_read_attempts", max_read_attempts)
        validate_pos_int("max_tracked_streams", max_tracked_streams, allow_none=True)
        self._allowed_key_ids: frozenset[str] | None = normalize_allowed_key_ids(allowed_key_ids)

        self._storage = storage
        self._app_id = app_id
        self._ledger_id = ledger_id
        self._key_resolver = key_resolver
        self._schema_source = schema
        self._last_schema: LedgerSchema | None = None
        self._ledger_module_version = ledger_module_version
        self._max_read_attempts = max_read_attempts

        known_map: dict[str, StreamHeadRef] = dict(known_heads) if known_heads else {}
        verified_map: dict[str, StreamHeadRef] = dict(verified_heads) if verified_heads else {}
        for sk, vh in verified_map.items():
            kh = known_map.get(sk)
            if kh is None:
                known_map[sk] = vh
            elif vh[0] > kh[0] or (vh[0] == kh[0] and vh[1] != kh[1]):
                raise ValueError(
                    f"Contradictory seeded heads for stream {sk!r}: verified={vh}, known={kh}"
                )
        self._known_heads = BoundedLRUMap(known_map, max_entries=max_tracked_streams)
        v_seed = {sk: vh for sk, vh in verified_map.items() if sk in self._known_heads}
        self._verified_heads = BoundedLRUMap(v_seed, max_entries=max_tracked_streams)

    @property
    def max_tracked_streams(self) -> int | None:
        """Maximum streams retained in-memory for HWM rollback tracking, or None if unbounded."""
        return self._known_heads.max_entries

    @property
    def known_heads(self) -> Mapping[str, StreamHeadRef]:
        """Read-only view of the highest observed (version, entry_hash) per Stream."""
        return MappingProxyType(self._known_heads)

    @property
    def verified_heads(self) -> Mapping[str, StreamHeadRef]:
        """Read-only view of the highest fully-verified (version, entry_hash) per Stream."""
        return MappingProxyType(self._verified_heads)

    def _schema(self) -> LedgerSchema:
        resolved = (
            self._schema_source()
            if callable(self._schema_source)
            else LedgerSchema.compile(self._schema_source)
        )
        if self._last_schema is not None and resolved is not self._last_schema:
            self._verified_heads.clear()
        self._last_schema = resolved
        return resolved

    def _remember_head(self, stream_key: str, head: StreamHeadRef) -> None:
        known = self._known_heads.get(stream_key)
        if known is None or head[0] > known[0]:
            for evicted_key, _ in self._known_heads.put(stream_key, head):
                self._verified_heads.pop(evicted_key, None)
        else:
            self._known_heads.touch(stream_key)

    def _remember_verified_head(self, stream_key: str, head: StreamHeadRef) -> None:
        known = self._verified_heads.get(stream_key)
        if known is None or head[0] > known[0]:
            self._verified_heads.put(stream_key, head)
        else:
            self._verified_heads.touch(stream_key)

    async def _confirm_or_raise(
        self,
        stream_key: str,
        head: StreamHeadRef | None,
        *,
        entries: Sequence[StreamHeadRef] = (),
        fallback_known: Sequence[StreamHeadRef] = (),
    ) -> None:
        anchors = collect_anchors(fallback_known, self._known_heads.get(stream_key))
        if not anchors or not (
            violations := anchor_violations(anchors, head=head, entries=entries)
        ):
            return
        if violations[0].startswith("fork:"):
            raise LedgerRollbackError(stream_key, violations)
        fresh_docs = await self._storage.get_history(
            self._ledger_id, stream_key, min_version=min(v for v, _ in anchors)
        )
        if not fresh_docs:
            latest = await self._storage.get_latest(self._ledger_id, stream_key)
            latest_head = _extract_head_or_tampered(stream_key, latest)
            raise LedgerRollbackError(
                stream_key, anchor_violations(anchors, head=latest_head) or violations
            )
        fresh_heads = [
            h for d in fresh_docs if (h := _extract_head_or_tampered(stream_key, d)) is not None
        ]
        recheck = (
            anchor_violations(anchors, head=fresh_heads[-1], entries=fresh_heads)
            or [f"rollback:known_v{v}_missing" for v, h in anchors if (v, h) not in fresh_heads]
            if fresh_heads
            else violations
        )
        if recheck:
            raise LedgerRollbackError(stream_key, recheck)

    async def _finish_verified_read(
        self,
        stream_key: str,
        entries: list[LedgerEntry[TPayload]],
        known_before: Sequence[StreamHeadRef],
        *,
        attempt: int,
        remember_verified: bool = True,
    ) -> bool:
        anchors = collect_anchors(known_before, self._known_heads.get(stream_key))
        head = (entries[-1].version, entries[-1].entry_hash) if entries else None
        if anchors:
            violations = anchor_violations(
                anchors, head=head, entries=[(e.version, e.entry_hash) for e in entries]
            )
            if violations:
                if violations[0].startswith("fork:") or head is None:
                    raise LedgerRollbackError(stream_key, violations)
                await self._confirm_or_raise(stream_key, head, fallback_known=anchors)
                if attempt < self._max_read_attempts - 1:
                    return False
                if known_before and head[0] < max(v for v, _ in known_before):
                    raise LedgerRollbackError(stream_key, violations)
        if head is not None:
            self._remember_head(stream_key, head)
            if remember_verified:
                self._remember_verified_head(stream_key, head)
        return True

    async def _verify_docs(
        self,
        stream_key: str,
        docs: list[StoredEntry],
        *,
        expected_start_version: int = 1,
    ) -> list[ChainEntryResult]:
        return await verify_chain(
            docs,
            key_resolver=self._key_resolver,
            schema=self._schema(),
            expected_start_version=expected_start_version,
            expected_app_id=self._app_id,
            expected_ledger_id=self._ledger_id,
            expected_stream_key=stream_key,
            allowed_key_ids=self._allowed_key_ids,
            allow_chain_reset=True,
        )

    def _wrap_verified_docs(
        self, verified: list[ChainEntryResult]
    ) -> list[VerifiedLedgerEntry[TPayload]]:
        out: list[VerifiedLedgerEntry[TPayload]] = []
        for item in verified:
            doc = dict(item.doc)
            reasons = list(item.tamper_reasons)
            entry_status = item.status
            try:
                entry: LedgerEntry[TPayload] | dict[str, Any] = self.decode_entry(doc)
            except (ValidationError, KeyError, TypeError, ValueError):
                entry = doc
                entry_status = "tampered"
                reasons.append("invalid_entry_envelope")
            out.append(
                VerifiedLedgerEntry(entry=entry, status=entry_status, tamper_reasons=reasons)
            )
        return out

    @staticmethod
    def _collect_verified_entries(
        stream_key: str, verified: list[VerifiedLedgerEntry[TPayload]]
    ) -> list[LedgerEntry[TPayload]]:
        all_reasons = [
            f"v{_entry_version_label(item.entry)}:{r}"
            for item in verified
            for r in item.tamper_reasons
        ]
        entries: list[LedgerEntry[TPayload]] = [
            item.entry for item in verified if isinstance(item.entry, LedgerEntry)
        ]
        if all_reasons:
            raise LedgerTamperedError(stream_key, all_reasons)
        return entries

    def decode_entry(
        self,
        raw: StoredEntry,
        *,
        validated_payload: Any = None,
    ) -> LedgerEntry[TPayload]:
        """Decode a StoredEntry into a typed LedgerEntry using the active LedgerSchema."""
        doc = stored_entry_to_dict(raw)
        raw_sv = extract_schema_version(doc)
        if raw_sv is None:
            raise ValueError("Invalid schema_version")
        raw_payload = self._schema().parse_payload(
            raw_sv, validated_payload if validated_payload is not None else doc["payload"]
        )
        return LedgerEntry(
            app_id=doc.get("app_id", self._app_id),
            ledger_id=doc.get("ledger_id", self._ledger_id),
            ledger_module_version=doc.get("ledger_module_version", self._ledger_module_version),
            stream_key=doc["stream_key"],
            version=int(doc["version"]),
            schema_version=raw_sv,
            allow_chain_reset=bool(doc.get("allow_chain_reset") is True),
            payload=raw_payload,
            notes=doc["notes"],
            actor=doc["actor"],
            timestamp=doc["timestamp"],
            prev_hash=doc.get("prev_hash"),
            entry_hash=doc["entry_hash"],
            key_id=doc["key_id"],
            algorithm=doc["algorithm"],
            signature=doc["signature"],
        )

    def decode_entry_or_raw(self, raw: StoredEntry) -> LedgerEntry[TPayload] | dict[str, Any]:
        """Decode a StoredEntry into a LedgerEntry, falling back to a raw dict on error."""
        try:
            return self.decode_entry(raw)
        except (ValidationError, KeyError, TypeError, ValueError):
            return stored_entry_to_dict(raw)

    def _build_stream_summary(
        self,
        stream_key: str,
        raw: StoredEntry,
        *,
        status: Literal["unverified", "valid", "tampered"],
        tamper_reasons: list[str],
    ) -> StreamSummary[TPayload]:
        reasons = list(tamper_reasons)
        try:
            entry = self.decode_entry(raw)
            return StreamSummary(
                stream_key=stream_key,
                latest_version=entry.version,
                schema_version=entry.schema_version,
                payload=entry.payload,
                actor=entry.actor,
                timestamp=entry.timestamp,
                key_id=entry.key_id,
                algorithm=entry.algorithm,
                status=status,
                tamper_reasons=reasons,
            )
        except (ValidationError, KeyError, TypeError, ValueError):
            doc = stored_entry_to_dict(raw)
            raw_ver = doc.get("version")
            latest_version = (
                raw_ver if isinstance(raw_ver, int) and not isinstance(raw_ver, bool) else None
            )
            parsed_ts = parse_optional_timestamp(doc.get("timestamp"))
            return StreamSummary(
                stream_key=stream_key,
                latest_version=latest_version,
                schema_version=extract_schema_version(doc),
                payload=doc.get("payload"),
                actor=v if isinstance(v := doc.get("actor"), str) else None,
                timestamp=parsed_ts,
                key_id=v if isinstance(v := doc.get("key_id"), str) else None,
                algorithm=v if isinstance(v := doc.get("algorithm"), str) else None,
                status=status,
                tamper_reasons=reasons,
            )

    def summarize_unverified(self, stream_key: str, raw: StoredEntry) -> StreamSummary[TPayload]:
        """Build an unverified StreamSummary with tolerant fallback for malformed records."""
        return self._build_stream_summary(stream_key, raw, status="unverified", tamper_reasons=[])

    async def _resolve_reset_version(self, stream_key: str) -> int:
        known = self._known_heads.get(stream_key)
        highest = known[0] if known is not None else 1
        for doc in await self._storage.get_history(self._ledger_id, stream_key):
            dv = inspect_stored_entry(doc).version
            if dv is not None and dv > highest:
                highest = dv
        snap = await self._storage.get_latest_snapshot(self._ledger_id, stream_key)
        if snap is not None and snap.snapshot.version > highest:
            highest = snap.snapshot.version
        return highest + 1

    async def _verify_single_append_head(
        self, stream_key: str, latest: StoredEntry | None, *, can_reset: bool
    ) -> tuple[int, str | None, bool]:
        head = _extract_head_or_tampered(stream_key, latest)
        if latest is None or head is None:
            return 1, None, True
        ver, eh = head
        head_allows_reset = inspect_stored_entry(latest).allow_chain_reset
        checked = await verify_chain(
            [latest],
            key_resolver=self._key_resolver,
            expected_start_version=ver,
            expected_app_id=self._app_id,
            expected_ledger_id=self._ledger_id,
            expected_stream_key=stream_key,
            allowed_key_ids=self._allowed_key_ids,
            allow_chain_reset=(can_reset or head_allows_reset),
        )
        reasons = list(checked[0].tamper_reasons)
        if ver > 1 and not (
            (can_reset or head_allows_reset) and checked[0].doc.get("allow_chain_reset") is True
        ):
            ph = checked[0].doc.get("prev_hash")
            if not isinstance(ph, str) or not ph:
                reasons.append("prev_hash_mismatch")
        if reasons:
            raise LedgerTamperedError(stream_key, [f"v{ver}:{r}" for r in reasons])
        return ver + 1, eh, (self._verified_heads.get(stream_key) == (ver, eh))

    async def _verify_known_append_tail(
        self,
        stream_key: str,
        docs: list[StoredEntry],
        known: StreamHeadRef,
        *,
        can_reset: bool,
    ) -> tuple[int, str | None, bool]:
        known_ver, known_hash = known
        if not docs:
            raw = await self._storage.get_latest(self._ledger_id, stream_key)
            bad = anchor_violations((known,), head=_extract_head_or_tampered(stream_key, raw))
            raise LedgerRollbackError(stream_key, bad or [f"rollback:known_v{known_ver}_got_empty"])
        if len(docs) == 1:
            head = _extract_head_or_tampered(stream_key, docs[0])
            if head and head[0] == known_ver:
                if head[1] != known_hash:
                    raise LedgerRollbackError(stream_key, [f"fork:known_v{known_ver}_hash_changed"])
                return await self._verify_single_append_head(
                    stream_key, docs[0], can_reset=can_reset
                )
        reset_tail = _find_chain_reset_tail(docs, min_version=known_ver + 1)
        if reset_tail is not None:
            rdocs, rver = reset_tail
            tail_checked = await self._verify_docs(stream_key, rdocs, expected_start_version=rver)
            if not any(c.tamper_reasons for c in tail_checked):
                last_doc = tail_checked[-1].doc
                tip = (int(last_doc["version"]), str(last_doc["entry_hash"]))
                self._remember_head(stream_key, tip)
                self._remember_verified_head(stream_key, tip)
                return tip[0] + 1, tip[1], True
        checked = await self._verify_docs(stream_key, docs, expected_start_version=known_ver)
        if checked[0].doc.get("entry_hash") != known_hash:
            raise LedgerRollbackError(stream_key, [f"fork:known_v{known_ver}_hash_changed"])
        reasons = [f"v{c.doc.get('version')}:{r}" for c in checked for r in c.tamper_reasons]
        if reasons:
            raise LedgerTamperedError(stream_key, reasons)
        last_doc = checked[-1].doc
        tip = (int(last_doc["version"]), str(last_doc["entry_hash"]))
        self._remember_head(stream_key, tip)
        anchor_ok = self._verified_heads.get(stream_key) == known
        if anchor_ok:
            self._remember_verified_head(stream_key, tip)
        return tip[0] + 1, tip[1], anchor_ok

    async def _read_append_base(
        self, stream_key: str, *, can_reset: bool, require_empty: bool
    ) -> tuple[int, str | None, bool, Any]:
        known = self._known_heads.get(stream_key)
        if known is None or require_empty:
            latest, token = await self._storage.read_latest_for_append(self._ledger_id, stream_key)
            if require_empty and latest is not None:
                raise ValueError(f"Target stream {stream_key!r} already exists")
            if known is not None:
                raise LedgerRollbackError(stream_key, anchor_violations((known,), head=None))
            base = await self._verify_single_append_head(stream_key, latest, can_reset=can_reset)
            return (*base, token)
        read = await self._storage.read_tail_for_append(
            self._ledger_id, stream_key, min_version=known[0], limit=_APPEND_TAIL_LIMIT
        )
        tail, token = read.entries, read.token
        if read.has_more:
            token = None
            last_ver = inspect_stored_entry(tail[-1]).version if tail else None
            cont_from = last_ver + 1 if last_ver is not None and last_ver >= known[0] else known[0]
            rest = await self._storage.get_history(
                self._ledger_id, stream_key, min_version=cont_from
            )
            tail = [*tail, *rest] if cont_from > known[0] else rest
        base = await self._verify_known_append_tail(stream_key, tail, known, can_reset=can_reset)
        return (*base, token)

    async def commit_append(
        self,
        stream_key: str,
        write: Callable[[int, str | None, Any], Awaitable[StoredLedgerEntry]],
        *,
        can_reset: bool = False,
        require_empty: bool = False,
    ) -> AppendCommit:
        """Verify append continuity, invoke write(version, prev_hash, token), and advance HWMs."""
        chain_reset = False
        try:
            version, prev_hash, tail_verified, token = await self._read_append_base(
                stream_key, can_reset=can_reset, require_empty=require_empty
            )
        except LedgerTamperedError as exc:
            if not can_reset or require_empty:
                raise
            chain_reset, token, prev_hash, tail_verified = True, None, None, True
            version = await self._resolve_reset_version(stream_key)
            logger.error(
                "Tamper or rollback detected on %s/%s (%s); continuing with chain reset at v%d",
                self._ledger_id,
                stream_key,
                exc,
                version,
            )
        stored = await write(version, prev_hash, token)
        head = (stored.version, stored.entry_hash)
        self._remember_head(stream_key, head)
        signer_ok = is_authorized_signer(
            stored.key_id,
            stored.algorithm,
            self._key_resolver,
            allowed_key_ids=self._allowed_key_ids,
        )
        verified = (
            signer_ok
            and tail_verified
            and (
                stored.version == 1
                or chain_reset
                or self._verified_heads.get(stream_key) == (stored.version - 1, stored.prev_hash)
            )
        )
        if verified:
            self._remember_verified_head(stream_key, head)
        return AppendCommit(entry=stored, verified=verified, chain_reset=chain_reset)

    async def _verify_incremental_tail(
        self,
        stream_key: str,
        tail_docs: list[StoredEntry],
        *,
        anchor_version: int,
        anchor_hash: str,
    ) -> list[LedgerEntry[TPayload]]:
        known = self._known_heads.get(stream_key)
        min_reset = max(anchor_version, known[0] if known is not None else 0) + 1
        reset_tail = _find_chain_reset_tail(tail_docs, min_version=min_reset)
        if reset_tail is not None:
            verified_reset = self._wrap_verified_docs(
                await self._verify_docs(
                    stream_key, reset_tail[0], expected_start_version=reset_tail[1]
                )
            )
            return self._collect_verified_entries(stream_key, verified_reset)
        verified_tail = self._wrap_verified_docs(
            await self._verify_docs(stream_key, tail_docs, expected_start_version=anchor_version)
        )
        first = verified_tail[0].entry
        first_hash = first.entry_hash if isinstance(first, LedgerEntry) else first.get("entry_hash")
        if first_hash != anchor_hash:
            raise LedgerRollbackError(stream_key, [f"fork:known_v{anchor_version}_hash_changed"])
        return self._collect_verified_entries(stream_key, verified_tail)

    async def _resolve_snapshot_anchor(
        self, stream_key: str, known_before: Sequence[StreamHeadRef]
    ) -> tuple[StreamHeadRef | None, StreamHeadRef | None]:
        snap = await self._storage.get_latest_snapshot(self._ledger_id, stream_key)
        if snap is None:
            return None, None
        snap_check = await verify_stream_snapshot(
            snap,
            key_resolver=self._key_resolver,
            expected_app_id=self._app_id,
            expected_ledger_id=self._ledger_id,
            expected_stream_key=stream_key,
            allowed_key_ids=self._allowed_key_ids,
        )
        if not snap_check.is_valid:
            raise LedgerTamperedError(
                stream_key, [f"snapshot:{r}" for r in snap_check.tamper_reasons]
            )
        snap_anchor = (snap.snapshot.version, snap.snapshot.entry_hash)
        if not known_before:
            self._remember_head(stream_key, snap_anchor)
            return snap_anchor, snap_anchor
        for kver, khash in known_before:
            if snap_anchor[0] == kver and snap_anchor[1] != khash:
                raise LedgerRollbackError(stream_key, [f"fork:known_v{kver}_hash_changed"])
        return min((*known_before, snap_anchor), key=lambda a: a[0]), snap_anchor

    async def get_latest(self, stream_key: str) -> LedgerEntry[TPayload] | None:
        """Safe read: verifies from v1 once (or signed snapshot anchor), then incrementally."""
        entries = await self._scan_latest(stream_key, remember_verified=True)
        return entries[-1] if entries else None

    async def _scan_latest(
        self, stream_key: str, *, remember_verified: bool = True, anchor: Any = False
    ) -> list[LedgerEntry[TPayload]]:
        self._schema()
        known_before: tuple[StreamHeadRef, ...] = ()
        for attempt in range(self._max_read_attempts):
            known_before = collect_anchors(known_before, self._known_heads.get(stream_key))
            cur = self._verified_heads.get(stream_key) if anchor is False else anchor
            if cur is None:
                cur, snap_anchor = await self._resolve_snapshot_anchor(stream_key, known_before)
                known_before = collect_anchors(known_before, snap_anchor)
            else:
                cur = min((*known_before, cur), key=lambda a: a[0])
            entries: list[LedgerEntry[TPayload]] | None = None
            if cur is not None:
                anchor_ver, anchor_hash = cur
                tail_docs = await self._storage.get_history(
                    self._ledger_id, stream_key, min_version=anchor_ver
                )
                if tail_docs:
                    entries = await self._verify_incremental_tail(
                        stream_key, tail_docs, anchor_version=anchor_ver, anchor_hash=anchor_hash
                    )
                elif attempt < self._max_read_attempts - 1:
                    await self._confirm_or_raise(stream_key, None, fallback_known=known_before)
                    continue

            if entries is None:
                raw_docs = await self._storage.get_history(self._ledger_id, stream_key)
                if not raw_docs:
                    await self._confirm_or_raise(stream_key, None, fallback_known=known_before)
                    if attempt < self._max_read_attempts - 1 and known_before:
                        continue
                    return []
                reset_tail = _find_chain_reset_tail(raw_docs, min_version=2)
                target_docs, start_ver = reset_tail if reset_tail is not None else (raw_docs, 1)
                verified = self._wrap_verified_docs(
                    await self._verify_docs(
                        stream_key, target_docs, expected_start_version=start_ver
                    )
                )
                entries = self._collect_verified_entries(stream_key, verified)

            if await self._finish_verified_read(
                stream_key,
                entries,
                known_before,
                attempt=attempt,
                remember_verified=remember_verified,
            ):
                return entries
        return []  # pragma: no cover

    async def get_history(self, stream_key: str) -> list[LedgerEntry[TPayload]]:
        """Safe read: verifies the full stream chain and raises LedgerTamperedError if invalid."""
        self._schema()
        known_before: tuple[StreamHeadRef, ...] = ()
        for attempt in range(self._max_read_attempts):
            known_before = collect_anchors(known_before, self._known_heads.get(stream_key))
            docs = await self._storage.get_history(self._ledger_id, stream_key)
            if not docs:
                await self._confirm_or_raise(stream_key, None, fallback_known=known_before)
                if attempt < self._max_read_attempts - 1 and known_before:
                    continue
                return []
            verified = self._wrap_verified_docs(await self._verify_docs(stream_key, docs))
            entries = self._collect_verified_entries(stream_key, verified)
            if await self._finish_verified_read(stream_key, entries, known_before, attempt=attempt):
                return entries
        return []  # pragma: no cover

    async def _verify_iter_prefix(
        self, stream_key: str, known: StreamHeadRef, min_version: int
    ) -> str:
        tail_anchor = await self._storage.get_history(
            self._ledger_id, stream_key, min_version=known[0], max_version=min_version - 1
        )
        if not tail_anchor:
            raise LedgerRollbackError(stream_key, [f"rollback:known_v{known[0]}_got_empty"])
        if _extract_head_or_tampered(stream_key, tail_anchor[0]) != known:
            raise LedgerRollbackError(stream_key, [f"fork:known_v{known[0]}_hash_changed"])
        prefix_docs = [
            d
            for d in tail_anchor
            if (h := _extract_head_or_tampered(stream_key, d)) is not None and h[0] < min_version
        ]
        verified_pre = self._collect_verified_entries(
            stream_key,
            self._wrap_verified_docs(
                await self._verify_docs(stream_key, prefix_docs, expected_start_version=known[0])
            ),
        )
        return verified_pre[-1].entry_hash

    @staticmethod
    def _validate_iter_page(
        stream_key: str,
        entries: Sequence[LedgerEntry[TPayload]],
        *,
        expected_prev_hash: str | None,
        seen_any: bool,
        min_version: int,
        known: StreamHeadRef | None,
    ) -> None:
        first = entries[0]
        first_is_reset = first.allow_chain_reset and first.version > 1 and first.prev_hash is None
        if not first_is_reset:
            if expected_prev_hash is not None and first.prev_hash != expected_prev_hash:
                raise LedgerTamperedError(stream_key, [f"v{first.version}:prev_hash_mismatch"])
            if not seen_any and min_version > 1 and not first.prev_hash:
                raise LedgerTamperedError(stream_key, [f"v{first.version}:prev_hash_mismatch"])
        if known is not None:
            for entry in entries:
                if entry.version == known[0] and entry.entry_hash != known[1]:
                    raise LedgerRollbackError(stream_key, [f"fork:known_v{known[0]}_hash_changed"])

    async def iter_history(
        self, stream_key: str, *, min_version: int = 1, page_size: int = 500
    ) -> AsyncIterator[LedgerEntry[TPayload]]:
        """Bounded paginated iterator verifying hashes, signatures, and cross-page links."""
        validate_pos_int("min_version", min_version)
        validate_pos_int("page_size", page_size)
        self._schema()
        cursor_ver = min_version
        expected_prev_hash: str | None = None
        seen_any = False
        known = self._known_heads.touch(stream_key)
        if known is not None and min_version > known[0]:
            expected_prev_hash = await self._verify_iter_prefix(stream_key, known, min_version)

        while True:
            page_docs = await self._storage.get_history(
                self._ledger_id,
                stream_key,
                min_version=cursor_ver,
                max_version=cursor_ver + page_size - 1,
                limit=page_size,
            )
            if page_docs:
                verified = self._wrap_verified_docs(
                    await self._verify_docs(
                        stream_key, page_docs, expected_start_version=cursor_ver
                    )
                )
                entries = self._collect_verified_entries(stream_key, verified)
                self._validate_iter_page(
                    stream_key,
                    entries,
                    expected_prev_hash=expected_prev_hash,
                    seen_any=seen_any,
                    min_version=min_version,
                    known=known,
                )
                for entry in entries:
                    yield entry
                seen_any = True
                expected_prev_hash = entries[-1].entry_hash
                cursor_ver = entries[-1].version + 1
            if len(page_docs) < page_size:
                latest_raw = await self._storage.get_latest(self._ledger_id, stream_key)
                if latest_raw is not None:
                    tip = _extract_head_or_tampered(stream_key, latest_raw)
                    if tip is not None and tip[0] >= cursor_ver:
                        raise LedgerTamperedError(
                            stream_key,
                            [f"v{tip[0]}:version_gap:expected_{cursor_ver}_got_{tip[0]}"],
                        )
                break

        if not seen_any:
            await self._confirm_or_raise(
                stream_key, None, fallback_known=collect_anchors((), known)
            )
        else:
            last_head = (cursor_ver - 1, expected_prev_hash or "")
            await self._confirm_or_raise(
                stream_key, last_head, fallback_known=collect_anchors((), known)
            )
            if min_version == 1:
                self._remember_head(stream_key, last_head)
                self._remember_verified_head(stream_key, last_head)

    async def verify_stream(self, stream_key: str) -> list[VerifiedLedgerEntry[TPayload]]:
        """Non-throwing audit verifying one Stream against chain rules and known heads."""
        self._schema()
        known = self._known_heads.touch(stream_key)
        docs = await self._storage.get_history(self._ledger_id, stream_key)
        if not docs:
            anc = collect_anchors((), known, self._known_heads.touch(stream_key))
            if not anc:
                return []
            rsn = anchor_violations(anc, head=None)
            return [
                VerifiedLedgerEntry(
                    entry={"stream_key": stream_key}, status="tampered", tamper_reasons=rsn
                )
            ]
        out = self._wrap_verified_docs(await self._verify_docs(stream_key, docs))
        anchors = collect_anchors((), known, self._known_heads.touch(stream_key))
        if not out or not anchors:
            return out
        for kver, khash in anchors:
            reason = f"fork:known_v{kver}_hash_changed"
            for item in out:
                e = item.entry
                eh = e.entry_hash if isinstance(e, LedgerEntry) else e.get("entry_hash")
                if _entry_version_label(e) == kver and eh != khash:
                    if reason not in item.tamper_reasons:
                        item.tamper_reasons.append(reason)
                    item.status = "tampered"
        max_ver = max(v for v, _ in anchors)
        last_ver = _entry_version_label(out[-1].entry)
        if not isinstance(last_ver, int) or isinstance(last_ver, bool) or last_ver < max_ver:
            ver_label = last_ver if isinstance(last_ver, int) else "unknown"
            out[-1].tamper_reasons.append(f"rollback:known_v{max_ver}_got_v{ver_label}")
            out[-1].status = "tampered"
        return out

    async def _verify_all_entries(
        self, *, remember_heads: bool = True, include_docs: bool = True
    ) -> list[tuple[StreamSummary[TPayload], list[dict[str, Any]], StreamHeadRef | None]]:
        self._schema()
        initial_known = dict(self._known_heads)
        keys = await self._storage.list_stream_keys(self._ledger_id)
        rows: list[tuple[StreamSummary[TPayload], list[dict[str, Any]], StreamHeadRef | None]] = []
        for stream_key in sorted(set(keys) | set(initial_known)):
            docs = await self._storage.get_history(self._ledger_id, stream_key)
            anchors = collect_anchors(
                (), initial_known.get(stream_key), self._known_heads.get(stream_key)
            )
            if not docs:
                if anchors:
                    s = StreamSummary[TPayload](
                        stream_key=stream_key,
                        latest_version=None,
                        status="tampered",
                        tamper_reasons=anchor_violations(anchors, head=None),
                    )
                    rows.append((s, [], None))
                continue
            verified = await self._verify_docs(stream_key, docs)
            reasons = [f"v{i.doc.get('version')}:{r}" for i in verified for r in i.tamper_reasons]
            latest_doc = verified[-1].doc
            try:
                latest_head: StreamHeadRef | None = extract_stored_head(latest_doc)
            except (KeyError, TypeError, ValueError):
                latest_head = None

            anchors = collect_anchors(anchors, self._known_heads.get(stream_key))
            if anchors:
                entry_refs = [
                    (v, h)
                    for i in verified
                    if isinstance(v := i.doc.get("version"), int)
                    and not isinstance(v, bool)
                    and isinstance(h := i.doc.get("entry_hash"), str)
                ]
                reasons.extend(anchor_violations(anchors, head=latest_head, entries=entry_refs))

            summary = self._build_stream_summary(
                stream_key,
                latest_doc,
                status="valid" if not reasons else "tampered",
                tamper_reasons=reasons,
            )
            if remember_heads and summary.status == "valid" and latest_head is not None:
                self._remember_head(stream_key, latest_head)
                self._remember_verified_head(stream_key, latest_head)
            rows.append((summary, [i.doc for i in verified] if include_docs else [], latest_head))
        return rows

    async def verify_all(self) -> list[StreamSummary[TPayload]]:
        """Non-throwing Ledger-wide audit returning StreamSummary per observed Stream."""
        return [s for s, _, _ in await self._verify_all_entries(include_docs=False)]

    async def guard_heads(self, observed: Mapping[str, StreamHeadRef]) -> None:
        """Verify observed Stream heads against in-process HWMs, raising LedgerRollbackError."""
        initial_known = dict(self._known_heads)
        reasons: list[str] = []
        for stream_key in sorted(set(observed) | set(initial_known)):
            try:
                await self._confirm_or_raise(
                    stream_key,
                    observed.get(stream_key),
                    fallback_known=collect_anchors((), initial_known.get(stream_key)),
                )
            except LedgerRollbackError as exc:
                reasons.extend(f"{stream_key}:{r}" for r in exc.reasons)
        if reasons:
            raise LedgerRollbackError(self._ledger_id, reasons)
