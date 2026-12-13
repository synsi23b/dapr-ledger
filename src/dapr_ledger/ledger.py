from __future__ import annotations

import asyncio
import base64
import inspect
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ValidationError

from dapr_ledger.errors import LedgerRollbackError, LedgerTamperedError, UnsafeStorageError
from dapr_ledger.models import (
    HeadAttestationData,
    HeadAttestationEvent,
    LedgerEntry,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    StoredLedgerEntry,
    StreamHead,
    StreamSummary,
    VerifiedLedgerEntry,
    validate_identifier,
)
from dapr_ledger.publisher import EventPublisher
from dapr_ledger.signing import KeyResolver, Signer, SignerKeyResolver
from dapr_ledger.storage import LedgerStorage, StoredEntry
from dapr_ledger.verification import (
    ChainEntryResult,
    canonical_attestation_digest,
    canonical_entry_digest,
    normalize_timestamp,
    utc_now_iso,
    verify_chain,
)
from dapr_ledger.version import __version__

logger = logging.getLogger(__name__)

TPayload = TypeVar("TPayload")

StreamHeadRef = tuple[int, str]
"""(version, entry_hash) of a Ledger Stream head."""


@dataclass
class _StreamLock:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    users: int = 0


class Ledger(Generic[TPayload]):
    """Append-only, hash-chained, cryptographically signed audit ledger."""

    def __init__(
        self,
        *,
        app_id: str,
        ledger_id: str,
        storage: LedgerStorage,
        signer: Signer,
        publisher: EventPublisher,
        schema: type[BaseModel] | None = None,
        topic_name: str = "ledger-entries",
        ledger_module_version: str = __version__,
        key_resolver: KeyResolver | None = None,
    ) -> None:
        self.app_id = validate_identifier(app_id, field_name="app_id")
        self.ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        self._storage = storage
        self._signer = signer
        self._key_resolver = key_resolver or SignerKeyResolver(signer)
        self._publisher = publisher
        self._schema = schema
        self.topic_name = topic_name
        self.ledger_module_version = ledger_module_version
        # In-process high-water mark per stream. Storage must never show an older head,
        # or a different hash at a version this process already saw (rollback / fork).
        self._known_heads: dict[str, StreamHeadRef] = {}
        # Highest head whose full prefix v1..version was verified in this process.
        self._verified_heads: dict[str, StreamHeadRef] = {}
        try:
            self._storage_supports_min_version = (
                "min_version" in inspect.signature(storage.get_history).parameters
            )
        except (TypeError, ValueError):
            self._storage_supports_min_version = False
        self._stream_locks: dict[str, _StreamLock] = {}

    @asynccontextmanager
    async def _acquire_stream_lock(self, stream_key: str) -> AsyncIterator[None]:
        entry = self._stream_locks.get(stream_key)
        if entry is None:
            entry = _StreamLock()
            self._stream_locks[stream_key] = entry
        entry.users += 1
        try:
            async with entry.lock:
                yield
        finally:
            entry.users -= 1
            if entry.users == 0 and self._stream_locks.get(stream_key) is entry:
                self._stream_locks.pop(stream_key, None)

    @staticmethod
    def _head_of(raw: StoredEntry | None) -> StreamHeadRef | None:
        if raw is None:
            return None
        if isinstance(raw, StoredLedgerEntry):
            return raw.version, raw.entry_hash
        return int(raw["version"]), str(raw["entry_hash"])

    def _regression_reason(self, stream_key: str, head: StreamHeadRef | None) -> str | None:
        known = self._known_heads.get(stream_key)
        if known is None:
            return None
        known_version, known_hash = known
        if head is None:
            return f"rollback:known_v{known_version}_got_empty"
        version, entry_hash = head
        if version < known_version:
            return f"rollback:known_v{known_version}_got_v{version}"
        if version == known_version and entry_hash != known_hash:
            return f"fork:known_v{known_version}_hash_changed"
        return None

    async def _guard_head(self, stream_key: str, head: StreamHeadRef | None) -> None:
        """Raise LedgerRollbackError if storage regressed behind this process's high-water mark."""
        if self._regression_reason(stream_key, head) is None:
            return
        # Re-read once: a concurrent in-process append may have finished after `head` was read.
        fresh = self._head_of(await self._storage.get_latest(self.ledger_id, stream_key))
        reason = self._regression_reason(stream_key, fresh)
        if reason is not None:
            raise LedgerRollbackError(stream_key, [reason])

    async def _guard_verified_history(
        self, stream_key: str, entries: list[LedgerEntry[TPayload]]
    ) -> None:
        """Guard a verified full history, including that it still extends the known head."""
        known = self._known_heads.get(stream_key)
        if known is not None and entries and entries[-1].version > known[0]:
            at_known = next((e for e in entries if e.version == known[0]), None)
            if at_known is not None and at_known.entry_hash != known[1]:
                raise LedgerRollbackError(stream_key, [f"fork:known_v{known[0]}_hash_changed"])
        head = (entries[-1].version, entries[-1].entry_hash) if entries else None
        await self._guard_head(stream_key, head)
        if head is not None:
            self._remember_head(stream_key, head)

    def _remember_head(self, stream_key: str, head: StreamHeadRef) -> None:
        known = self._known_heads.get(stream_key)
        if known is None or head[0] > known[0]:
            self._known_heads[stream_key] = head

    def _remember_verified_head(self, stream_key: str, head: StreamHeadRef) -> None:
        known = self._verified_heads.get(stream_key)
        if known is None or head[0] > known[0]:
            self._verified_heads[stream_key] = head

    async def ensure_indexes(self) -> None:
        await self._storage.ensure_indexes(self.ledger_id)

    async def append(
        self,
        stream_key: str,
        payload: TPayload | dict[str, Any],
        *,
        actor: str,
        notes: str,
    ) -> LedgerEntry[TPayload]:
        """Append a signed entry using a transactional storage backend."""
        if not self._storage.is_transactional:
            raise UnsafeStorageError(
                f"Storage backend {type(self._storage).__name__} is non-transactional; "
                "use append_unsafe() to opt in explicitly."
            )
        return await self._append_internal(stream_key, payload, actor=actor, notes=notes)

    async def append_unsafe(
        self,
        stream_key: str,
        payload: TPayload | dict[str, Any],
        *,
        actor: str,
        notes: str,
    ) -> LedgerEntry[TPayload]:
        """Append a signed entry without requiring transactional storage guarantees."""
        return await self._append_internal(stream_key, payload, actor=actor, notes=notes)

    @staticmethod
    def _clean_stream_key(stream_key: str) -> str:
        if not isinstance(stream_key, str):
            raise ValueError("stream_key must be a string")
        clean = stream_key.strip()
        if not clean:
            raise ValueError("stream_key is required")
        return validate_identifier(clean, field_name="stream_key")

    async def _append_internal(
        self,
        stream_key: str,
        payload: Any,
        *,
        actor: str,
        notes: str,
    ) -> LedgerEntry[TPayload]:
        stream_clean = self._clean_stream_key(stream_key)
        if not isinstance(actor, str):
            raise ValueError("actor must be a string")
        actor_clean = actor.strip()
        if not actor_clean:
            raise ValueError("actor is required")
        if not isinstance(notes, str):
            raise ValueError("notes must be a string")
        notes_clean = notes.strip()
        if not notes_clean:
            raise ValueError("notes is required")
        if len(notes_clean) > 500:
            raise ValueError("notes must be <= 500 characters")

        validated_payload, payload_dict = self._validate_payload(payload)
        async with self._acquire_stream_lock(stream_clean):
            latest = await self._storage.get_latest(self.ledger_id, stream_clean)
            await self._guard_head(stream_clean, self._head_of(latest))
            if latest is None:
                version = 1
                prev_hash: str | None = None
            elif isinstance(latest, StoredLedgerEntry):
                version = latest.version + 1
                prev_hash = latest.entry_hash
            else:
                version = int(latest["version"]) + 1
                prev_hash = str(latest["entry_hash"])

            timestamp_iso = utc_now_iso()
            digest = canonical_entry_digest(
                {
                    "app_id": self.app_id,
                    "ledger_id": self.ledger_id,
                    "ledger_module_version": self.ledger_module_version,
                    "stream_key": stream_clean,
                    "version": version,
                    "actor": actor_clean,
                    "notes": notes_clean,
                    "timestamp": timestamp_iso,
                    "prev_hash": prev_hash,
                    "payload": payload_dict,
                }
            )
            entry_hash = digest.hex()
            sig_bytes = await self._signer.sign(digest)
            sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

            record = StoredLedgerEntry(
                app_id=self.app_id,
                ledger_id=self.ledger_id,
                ledger_module_version=self.ledger_module_version,
                stream_key=stream_clean,
                version=version,
                payload=payload_dict,
                notes=notes_clean,
                actor=actor_clean,
                timestamp=timestamp_iso,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
                key_id=self._signer.key_id,
                algorithm=self._signer.algorithm,
                signature=sig_b64,
                published=False,
            )
            stored = await self._storage.append_entry(self.ledger_id, record)
            self._remember_head(stream_clean, (stored.version, stored.entry_hash))
            if stored.version == 1 or self._verified_heads.get(stream_clean) == (
                stored.version - 1,
                stored.prev_hash,
            ):
                self._remember_verified_head(stream_clean, (stored.version, stored.entry_hash))
            event = self._build_event(stored)
            published = False
            try:
                await self._publisher.publish(self.topic_name, event)
                await self._storage.mark_published(self.ledger_id, stream_clean, stored.version)
                published = True
            except Exception as exc:
                logger.warning("Deferred publish for %s v%s: %s", stream_clean, stored.version, exc)

            return self._doc_to_entry(
                stored, validated_payload=validated_payload, published_override=published
            )

    def _validate_payload(self, payload: Any) -> tuple[Any, dict[str, Any]]:
        if self._schema is not None:
            validated = self._schema.model_validate(payload)
            return validated, validated.model_dump(mode="json")
        if isinstance(payload, BaseModel):
            dumped = payload.model_dump(mode="json")
            return dumped, dumped
        if not isinstance(payload, dict):
            raise TypeError(
                f"Untyped ledger payload must be a dict or BaseModel, got {type(payload).__name__}"
            )
        return dict(payload), dict(payload)

    def _doc_to_entry(
        self,
        raw: StoredEntry,
        *,
        validated_payload: Any = None,
        published_override: bool | None = None,
    ) -> LedgerEntry[TPayload]:
        doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw
        raw_payload = validated_payload if validated_payload is not None else doc["payload"]
        if self._schema is not None and not isinstance(raw_payload, self._schema):
            raw_payload = self._schema.model_validate(raw_payload)
        published = (
            published_override
            if published_override is not None
            else bool(doc.get("published", False))
        )
        return LedgerEntry(
            app_id=doc.get("app_id", self.app_id),
            ledger_id=doc.get("ledger_id", self.ledger_id),
            ledger_module_version=doc.get("ledger_module_version", self.ledger_module_version),
            stream_key=doc["stream_key"],
            version=int(doc["version"]),
            payload=raw_payload,
            notes=doc["notes"],
            actor=doc["actor"],
            timestamp=doc["timestamp"],
            prev_hash=doc.get("prev_hash"),
            entry_hash=doc["entry_hash"],
            key_id=doc["key_id"],
            algorithm=doc["algorithm"],
            signature=doc["signature"],
            published=published,
        )

    def _build_event(self, raw: StoredEntry) -> LedgerEntryAppendedEvent:
        doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw
        ts_iso = normalize_timestamp(doc["timestamp"])
        entry_data = LedgerEntryData(
            app_id=doc.get("app_id", self.app_id),
            ledger_id=doc.get("ledger_id", self.ledger_id),
            ledger_module_version=doc.get("ledger_module_version", self.ledger_module_version),
            stream_key=doc["stream_key"],
            version=int(doc["version"]),
            actor=doc["actor"],
            notes=doc["notes"],
            timestamp=ts_iso,
            prev_hash=doc.get("prev_hash"),
            payload=doc["payload"],
        )
        return LedgerEntryAppendedEvent(
            event_version=1,
            event_id=doc["entry_hash"],
            entry=entry_data,
            entry_hash=doc["entry_hash"],
            key_id=doc["key_id"],
            algorithm=doc["algorithm"],
            signature=doc["signature"],
        )

    async def retry_unpublished(self) -> int:
        docs = await self._storage.list_unpublished(self.ledger_id)
        retried = 0
        for raw in docs:
            doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw
            try:
                event = self._build_event(raw)
                await self._publisher.publish(self.topic_name, event)
                await self._storage.mark_published(
                    self.ledger_id, doc["stream_key"], int(doc["version"])
                )
                retried += 1
            except Exception as exc:
                logger.warning(
                    "Retry publish failed for %s v%s: %s",
                    doc.get("stream_key"),
                    doc.get("version"),
                    exc,
                )
        return retried

    async def publish_head_attestation(self, *, max_streams_per_event: int = 500) -> int:
        """Publish signed Head Attestation event(s) listing every stream head in storage.

        Fire-and-forget: call it periodically (for example every few minutes). The Checkpoint
        Receiver compares the attested heads with its checkpoints and records a
        `rollback_detected` / `fork_detected` incident if storage went backwards, even for
        streams that are never written again.

        Returns the number of events published. After publishing, raises LedgerRollbackError
        if storage also regressed behind this process's in-memory high-water mark.
        """
        if max_streams_per_event < 1:
            raise ValueError("max_streams_per_event must be >= 1")
        # Taken before reading storage: entries signed earlier than this must be visible.
        attested_at = utc_now_iso()
        heads: list[StreamHead] = []
        for stream_key in await self._storage.list_stream_keys(self.ledger_id):
            raw = await self._storage.get_latest(self.ledger_id, stream_key)
            try:
                head = self._head_of(raw)
            except (KeyError, TypeError, ValueError):
                logger.warning("Skipping unreadable head for %s in attestation", stream_key)
                continue
            if head is not None:
                heads.append(StreamHead(stream_key=stream_key, version=head[0], entry_hash=head[1]))

        chunks = [
            heads[start : start + max_streams_per_event]
            for start in range(0, len(heads), max_streams_per_event)
        ] or [[]]
        total_chunks = len(chunks)
        published = 0
        for chunk_index, chunk in enumerate(chunks):
            event = await self._build_attestation(
                attested_at,
                chunk,
                chunk_index=chunk_index,
                total_chunks=total_chunks,
            )
            await self._publisher.publish(self.topic_name, event)
            published += 1

        # Local check last, so the receiver also gets the regressed heads.
        attested = {h.stream_key: (h.version, h.entry_hash) for h in heads}
        reasons: list[str] = []
        for stream_key in sorted(set(attested) | set(self._known_heads)):
            try:
                await self._guard_head(stream_key, attested.get(stream_key))
            except LedgerRollbackError as exc:
                reasons.extend(f"{stream_key}:{r}" for r in exc.reasons)
        if reasons:
            raise LedgerRollbackError(self.ledger_id, reasons)
        return published

    async def _build_attestation(
        self,
        attested_at: str,
        heads: list[StreamHead],
        *,
        chunk_index: int = 0,
        total_chunks: int = 1,
    ) -> HeadAttestationEvent:
        data = HeadAttestationData(
            app_id=self.app_id,
            ledger_id=self.ledger_id,
            ledger_module_version=self.ledger_module_version,
            attested_at=attested_at,
            heads=heads,
            chunk_index=chunk_index,
            total_chunks=total_chunks,
        )
        digest = canonical_attestation_digest(data)
        sig_bytes = await self._signer.sign(digest)
        return HeadAttestationEvent(
            event_id=digest.hex(),
            attestation=data,
            attestation_hash=digest.hex(),
            key_id=self._signer.key_id,
            algorithm=self._signer.algorithm,
            signature=base64.b64encode(sig_bytes).decode("ascii"),
        )

    @staticmethod
    def _entry_version_label(entry: LedgerEntry[TPayload] | dict[str, Any]) -> Any:
        return entry.version if isinstance(entry, LedgerEntry) else entry.get("version")

    def _collect_verified_entries(
        self, stream_key: str, verified: list[VerifiedLedgerEntry[TPayload]]
    ) -> list[LedgerEntry[TPayload]]:
        all_reasons = [
            f"v{self._entry_version_label(item.entry)}:{r}"
            for item in verified
            for r in item.tamper_reasons
        ]
        entries: list[LedgerEntry[TPayload]] = []
        for item in verified:
            if isinstance(item.entry, LedgerEntry):
                entries.append(item.entry)
            else:
                all_reasons.append(
                    f"v{self._entry_version_label(item.entry)}:invalid_entry_envelope"
                )
        if all_reasons:
            raise LedgerTamperedError(stream_key, all_reasons)
        return entries

    async def get_latest(self, stream_key: str) -> LedgerEntry[TPayload] | None:
        """Safe read: verifies the chain from v1 once, then incrementally from verified head.

        Guarantees integrity (every entry is signed and chained) and O(1)/O(delta) steady-state
        reads once the stream's prefix is verified in this process.
        """
        stream_clean = self._clean_stream_key(stream_key)
        anchor = self._verified_heads.get(stream_clean)
        if anchor is not None:
            anchor_version, anchor_hash = anchor
            if self._storage_supports_min_version:
                tail_docs = await self._storage.get_history(
                    self.ledger_id, stream_clean, min_version=anchor_version
                )
                if not tail_docs:
                    await self._guard_head(stream_clean, None)
                else:
                    return await self._verify_incremental_tail(
                        stream_clean,
                        tail_docs,
                        anchor_version=anchor_version,
                        anchor_hash=anchor_hash,
                    )
            else:
                all_docs = await self._storage.get_history(self.ledger_id, stream_clean)
                if not all_docs:
                    await self._guard_head(stream_clean, None)
                    return None
                tail_docs = self._slice_from_anchor(all_docs, anchor_version)
                if tail_docs is not None:
                    return await self._verify_incremental_tail(
                        stream_clean,
                        tail_docs,
                        anchor_version=anchor_version,
                        anchor_hash=anchor_hash,
                    )
                verified_full = self._wrap_verified_docs(
                    await self._verify_docs(stream_clean, all_docs)
                )
                entries = self._collect_verified_entries(stream_clean, verified_full)
                await self._guard_verified_history(stream_clean, entries)
                self._remember_verified_head(
                    stream_clean, (entries[-1].version, entries[-1].entry_hash)
                )
                return entries[-1]

        verified = await self.verify_stream(stream_clean)
        if not verified:
            await self._guard_head(stream_clean, None)
            return None
        entries = self._collect_verified_entries(stream_clean, verified)
        await self._guard_verified_history(stream_clean, entries)
        self._remember_verified_head(stream_clean, (entries[-1].version, entries[-1].entry_hash))
        return entries[-1]

    @staticmethod
    def _slice_from_anchor(
        docs: list[StoredEntry], anchor_version: int
    ) -> list[StoredEntry] | None:
        anchor_idx: int | None = None
        for idx, raw in enumerate(docs):
            ver = raw.version if isinstance(raw, StoredLedgerEntry) else raw.get("version")
            if not isinstance(ver, int) or isinstance(ver, bool):
                return None
            if ver == anchor_version and anchor_idx is None:
                anchor_idx = idx
        return docs[anchor_idx:] if anchor_idx is not None else None

    async def _verify_incremental_tail(
        self,
        stream_key: str,
        tail_docs: list[StoredEntry],
        *,
        anchor_version: int,
        anchor_hash: str,
    ) -> LedgerEntry[TPayload]:
        verified_tail = self._wrap_verified_docs(
            await self._verify_docs(stream_key, tail_docs, expected_start_version=anchor_version)
        )
        entries = self._collect_verified_entries(stream_key, verified_tail)
        if entries[0].entry_hash != anchor_hash:
            raise LedgerRollbackError(stream_key, [f"fork:known_v{anchor_version}_hash_changed"])
        await self._guard_verified_history(stream_key, entries)
        self._remember_verified_head(stream_key, (entries[-1].version, entries[-1].entry_hash))
        return entries[-1]

    async def get_latest_unverified(
        self, stream_key: str
    ) -> LedgerEntry[TPayload] | dict[str, Any] | None:
        """Unsafe fast read: returns latest stored entry without verifying chain integrity."""
        stream_clean = self._clean_stream_key(stream_key)
        raw = await self._storage.get_latest(self.ledger_id, stream_clean)
        if raw is None:
            return None
        try:
            return self._doc_to_entry(raw)
        except (ValidationError, KeyError, TypeError, ValueError):
            return raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw

    async def get_history(self, stream_key: str) -> list[LedgerEntry[TPayload]]:
        """Safe read: verifies the full stream chain and raises LedgerTamperedError if invalid.

        Same freshness caveat as get_latest().
        """
        stream_clean = self._clean_stream_key(stream_key)
        verified = await self.verify_stream(stream_clean)
        if not verified:
            await self._guard_head(stream_clean, None)
            return []
        entries = self._collect_verified_entries(stream_clean, verified)
        await self._guard_verified_history(stream_clean, entries)
        self._remember_verified_head(stream_clean, (entries[-1].version, entries[-1].entry_hash))
        return entries

    async def get_history_unverified(
        self, stream_key: str
    ) -> list[LedgerEntry[TPayload] | dict[str, Any]]:
        """Unsafe fast read: returns stored stream history without verifying chain integrity."""
        stream_clean = self._clean_stream_key(stream_key)
        docs = await self._storage.get_history(self.ledger_id, stream_clean)
        out: list[LedgerEntry[TPayload] | dict[str, Any]] = []
        for raw in docs:
            try:
                out.append(self._doc_to_entry(raw))
            except (ValidationError, KeyError, TypeError, ValueError):
                out.append(
                    raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw
                )
        return out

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
            schema=self._schema,
            expected_start_version=expected_start_version,
            expected_app_id=self.app_id,
            expected_ledger_id=self.ledger_id,
            expected_stream_key=stream_key,
        )

    def _wrap_verified_docs(
        self, verified: list[ChainEntryResult]
    ) -> list[VerifiedLedgerEntry[TPayload]]:
        out: list[VerifiedLedgerEntry[TPayload]] = []
        for item in verified:
            doc = dict(item.doc)
            try:
                entry: LedgerEntry[TPayload] | dict[str, Any] = self._doc_to_entry(doc)
            except (ValidationError, KeyError, TypeError, ValueError):
                entry = doc
            out.append(
                VerifiedLedgerEntry(
                    entry=entry,
                    status=item.status,
                    tamper_reasons=item.tamper_reasons,
                )
            )
        return out

    async def verify_stream(self, stream_key: str) -> list[VerifiedLedgerEntry[TPayload]]:
        stream_clean = self._clean_stream_key(stream_key)
        docs = await self._storage.get_history(self.ledger_id, stream_clean)
        if not docs:
            return []
        verified = await self._verify_docs(stream_clean, docs)
        return self._wrap_verified_docs(verified)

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
            entry = self._doc_to_entry(raw)
            return StreamSummary(
                stream_key=stream_key,
                latest_version=entry.version,
                payload=entry.payload,
                actor=entry.actor,
                timestamp=entry.timestamp,
                key_id=entry.key_id,
                algorithm=entry.algorithm,
                status=status,
                tamper_reasons=reasons,
            )
        except (ValidationError, KeyError, TypeError, ValueError):
            doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else dict(raw)
            raw_ver = doc.get("version")
            latest_version = (
                raw_ver if isinstance(raw_ver, int) and not isinstance(raw_ver, bool) else None
            )
            raw_ts = doc.get("timestamp")
            parsed_ts: datetime | str | None
            if isinstance(raw_ts, datetime):
                parsed_ts = raw_ts
            elif isinstance(raw_ts, str):
                try:
                    parsed_ts = datetime.fromisoformat(
                        normalize_timestamp(raw_ts).replace("Z", "+00:00")
                    )
                except ValueError:
                    parsed_ts = raw_ts
            else:
                parsed_ts = None
            raw_actor = doc.get("actor")
            raw_key_id = doc.get("key_id")
            raw_alg = doc.get("algorithm")
            if status == "valid":
                status = "tampered"
                reasons.append(f"v{latest_version}:invalid_entry_envelope")
            return StreamSummary(
                stream_key=stream_key,
                latest_version=latest_version,
                payload=doc.get("payload"),
                actor=raw_actor if isinstance(raw_actor, str) else None,
                timestamp=parsed_ts,
                key_id=raw_key_id if isinstance(raw_key_id, str) else None,
                algorithm=raw_alg if isinstance(raw_alg, str) else None,
                status=status,
                tamper_reasons=reasons,
            )

    async def list_streams(self) -> list[StreamSummary[TPayload]]:
        keys = await self._storage.list_stream_keys(self.ledger_id)
        summaries: list[StreamSummary[TPayload]] = []
        for stream_key in keys:
            raw = await self._storage.get_latest(self.ledger_id, stream_key)
            if raw is None:
                continue
            summaries.append(
                self._build_stream_summary(stream_key, raw, status="unverified", tamper_reasons=[])
            )
        return summaries

    async def verify_all(self) -> list[StreamSummary[TPayload]]:
        keys = await self._storage.list_stream_keys(self.ledger_id)
        summaries: list[StreamSummary[TPayload]] = []
        for stream_key in sorted(set(keys) | set(self._known_heads)):
            docs = await self._storage.get_history(self.ledger_id, stream_key)
            if not docs:
                reason = self._regression_reason(stream_key, None)
                if reason is not None:
                    summaries.append(
                        StreamSummary(
                            stream_key=stream_key,
                            latest_version=None,
                            status="tampered",
                            tamper_reasons=[reason],
                        )
                    )
                continue
            verified = await self._verify_docs(stream_key, docs)
            all_reasons = [
                f"v{item.doc.get('version')}:{r}" for item in verified for r in item.tamper_reasons
            ]
            latest_doc = verified[-1].doc
            try:
                latest_head: StreamHeadRef | None = self._head_of(latest_doc)
            except (KeyError, TypeError, ValueError):
                latest_head = None

            known = self._known_heads.get(stream_key)
            if known is not None and latest_head is not None and latest_head[0] > known[0]:
                at_known = next(
                    (item.doc for item in verified if item.doc.get("version") == known[0]), None
                )
                if at_known is not None and at_known.get("entry_hash") != known[1]:
                    all_reasons.append(f"fork:known_v{known[0]}_hash_changed")
            regression = self._regression_reason(stream_key, latest_head)
            if regression is not None:
                all_reasons.append(regression)

            summary = self._build_stream_summary(
                stream_key,
                latest_doc,
                status="valid" if not all_reasons else "tampered",
                tamper_reasons=all_reasons,
            )
            if summary.status == "valid" and latest_head is not None:
                self._remember_head(stream_key, latest_head)
                self._remember_verified_head(stream_key, latest_head)
            summaries.append(summary)
        return summaries
