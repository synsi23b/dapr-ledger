from __future__ import annotations

import base64
import logging
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ValidationError

from dapr_ledger.errors import LedgerTamperedError, UnsafeStorageError
from dapr_ledger.models import (
    LedgerEntry,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    StoredLedgerEntry,
    StreamSummary,
    VerifiedLedgerEntry,
)
from dapr_ledger.publisher import EventPublisher
from dapr_ledger.signing import KeyResolver, Signer, SignerKeyResolver
from dapr_ledger.storage import LedgerStorage, StoredEntry
from dapr_ledger.verification import (
    canonical_entry_digest,
    normalize_timestamp,
    utc_now_iso,
    verify_chain,
)
from dapr_ledger.version import __version__

logger = logging.getLogger(__name__)

TPayload = TypeVar("TPayload")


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
        self.app_id = app_id
        self.ledger_id = ledger_id
        self._storage = storage
        self._signer = signer
        self._key_resolver = key_resolver or SignerKeyResolver(signer)
        self._publisher = publisher
        self._schema = schema
        self.topic_name = topic_name
        self.ledger_module_version = ledger_module_version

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

    async def _append_internal(
        self,
        stream_key: str,
        payload: Any,
        *,
        actor: str,
        notes: str,
    ) -> LedgerEntry[TPayload]:
        stream_clean = stream_key.strip()
        if not stream_clean:
            raise ValueError("stream_key is required")
        actor_clean = actor.strip()
        if not actor_clean:
            raise ValueError("actor is required")
        notes_clean = notes.strip()
        if not notes_clean:
            raise ValueError("notes is required")

        validated_payload, payload_dict = self._validate_payload(payload)
        latest = await self._storage.get_latest(self.ledger_id, stream_clean)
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
            event = self._build_event(raw)
            try:
                await self._publisher.publish(self.topic_name, event)
                await self._storage.mark_published(
                    self.ledger_id, doc["stream_key"], int(doc["version"])
                )
                retried += 1
            except Exception as exc:
                logger.warning(
                    "Retry publish failed for %s v%s: %s",
                    doc["stream_key"],
                    doc["version"],
                    exc,
                )
        return retried

    async def get_latest(self, stream_key: str) -> LedgerEntry[TPayload] | None:
        """Safe read: replays and verifies the full stream chain before returning latest."""
        verified = await self.verify_stream(stream_key)
        if not verified:
            return None
        all_reasons = [
            f"v{getattr(item.entry, 'version', None) or item.entry.get('version')}:{r}"
            for item in verified
            for r in item.tamper_reasons
        ]
        if all_reasons:
            raise LedgerTamperedError(stream_key, all_reasons)
        latest = verified[-1].entry
        assert isinstance(latest, LedgerEntry)
        return latest

    async def get_latest_unverified(
        self, stream_key: str
    ) -> LedgerEntry[TPayload] | dict[str, Any] | None:
        """Unsafe fast read: returns latest stored entry without verifying chain integrity."""
        raw = await self._storage.get_latest(self.ledger_id, stream_key)
        if raw is None:
            return None
        try:
            return self._doc_to_entry(raw)
        except ValidationError:
            return raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw

    async def get_history(self, stream_key: str) -> list[LedgerEntry[TPayload]]:
        """Safe read: verifies the full stream chain and raises LedgerTamperedError if invalid."""
        verified = await self.verify_stream(stream_key)
        if not verified:
            return []
        all_reasons = [
            f"v{getattr(item.entry, 'version', None) or item.entry.get('version')}:{r}"
            for item in verified
            for r in item.tamper_reasons
        ]
        if all_reasons:
            raise LedgerTamperedError(stream_key, all_reasons)
        return [item.entry for item in verified if isinstance(item.entry, LedgerEntry)]

    async def get_history_unverified(
        self, stream_key: str
    ) -> list[LedgerEntry[TPayload] | dict[str, Any]]:
        """Unsafe fast read: returns stored stream history without verifying chain integrity."""
        docs = await self._storage.get_history(self.ledger_id, stream_key)
        out: list[LedgerEntry[TPayload] | dict[str, Any]] = []
        for raw in docs:
            try:
                out.append(self._doc_to_entry(raw))
            except ValidationError:
                out.append(
                    raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw
                )
        return out

    async def verify_stream(self, stream_key: str) -> list[VerifiedLedgerEntry[TPayload]]:
        docs = await self._storage.get_history(self.ledger_id, stream_key)
        if not docs:
            return []
        verified = await verify_chain(
            docs,
            key_resolver=self._key_resolver,
            schema=self._schema,
            default_app_id=self.app_id,
            default_ledger_id=self.ledger_id,
            default_ledger_module_version=self.ledger_module_version,
        )
        out: list[VerifiedLedgerEntry[TPayload]] = []
        for item in verified:
            doc = dict(item.doc)
            try:
                entry: LedgerEntry[TPayload] | dict[str, Any] = self._doc_to_entry(doc)
            except ValidationError:
                entry = doc
            out.append(
                VerifiedLedgerEntry(
                    entry=entry,
                    status=item.status,
                    tamper_reasons=item.tamper_reasons,
                )
            )
        return out

    async def list_streams(self) -> list[StreamSummary[TPayload]]:
        keys = await self._storage.list_stream_keys(self.ledger_id)
        summaries: list[StreamSummary[TPayload]] = []
        for stream_key in keys:
            raw = await self._storage.get_latest(self.ledger_id, stream_key)
            if raw is None:
                continue
            doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw
            summaries.append(
                StreamSummary(
                    stream_key=stream_key,
                    latest_version=int(doc["version"]),
                    payload=doc["payload"],
                    actor=doc["actor"],
                    timestamp=doc["timestamp"],
                    key_id=doc["key_id"],
                    algorithm=doc["algorithm"],
                    status="unverified",
                    tamper_reasons=[],
                )
            )
        return summaries

    async def verify_all(self) -> list[StreamSummary[TPayload]]:
        keys = await self._storage.list_stream_keys(self.ledger_id)
        summaries: list[StreamSummary[TPayload]] = []
        for stream_key in keys:
            docs = await self._storage.get_history(self.ledger_id, stream_key)
            if not docs:
                continue
            verified = await verify_chain(
                docs,
                key_resolver=self._key_resolver,
                schema=self._schema,
                default_app_id=self.app_id,
                default_ledger_id=self.ledger_id,
                default_ledger_module_version=self.ledger_module_version,
            )
            all_reasons = [
                f"v{item.doc.get('version')}:{r}" for item in verified for r in item.tamper_reasons
            ]
            latest_doc = verified[-1].doc
            summaries.append(
                StreamSummary(
                    stream_key=stream_key,
                    latest_version=int(latest_doc["version"]),
                    payload=latest_doc["payload"],
                    actor=latest_doc["actor"],
                    timestamp=latest_doc["timestamp"],
                    key_id=latest_doc["key_id"],
                    algorithm=latest_doc["algorithm"],
                    status="valid" if not all_reasons else "tampered",
                    tamper_reasons=all_reasons,
                )
            )
        return summaries
