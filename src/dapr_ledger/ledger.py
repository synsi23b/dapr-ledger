from __future__ import annotations

import base64
import hashlib
import logging
from datetime import datetime, timezone
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ValidationError

from dapr_ledger.errors import LedgerTamperedError, UnsafeStorageError
from dapr_ledger.jcs import canonicalize
from dapr_ledger.models import (
    LedgerEntry,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    StreamSummary,
    VerifiedLedgerEntry,
)
from dapr_ledger.publisher import EventPublisher
from dapr_ledger.signing import Signer
from dapr_ledger.storage import LedgerStorage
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
    ) -> None:
        self.app_id = app_id
        self.ledger_id = ledger_id
        self._storage = storage
        self._signer = signer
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

        async def _build_doc(version: int, prev_hash: str | None) -> dict[str, Any]:
            now = datetime.now(timezone.utc).replace(microsecond=0)
            timestamp_iso = self._normalize_timestamp(now)
            digest = self._compute_digest(
                app_id=self.app_id,
                ledger_id=self.ledger_id,
                ledger_module_version=self.ledger_module_version,
                stream_key=stream_clean,
                version=version,
                payload=payload_dict,
                notes=notes_clean,
                actor=actor_clean,
                timestamp_iso=timestamp_iso,
                prev_hash=prev_hash,
            )
            entry_hash = digest.hex()
            sig_bytes = await self._signer.sign(digest)
            sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
            return {
                "app_id": self.app_id,
                "ledger_id": self.ledger_id,
                "ledger_module_version": self.ledger_module_version,
                "stream_key": stream_clean,
                "version": version,
                "payload": payload_dict,
                "notes": notes_clean,
                "actor": actor_clean,
                "timestamp": timestamp_iso,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "key_id": self._signer.key_id,
                "algorithm": self._signer.algorithm,
                "signature": sig_b64,
                "published": False,
            }

        doc = await self._storage.append_entry(self.ledger_id, stream_clean, _build_doc)
        event = self._build_event(doc)
        published = False
        try:
            await self._publisher.publish(self.topic_name, event)
            await self._storage.mark_published(self.ledger_id, stream_clean, int(doc["version"]))
            published = True
        except Exception as exc:
            logger.warning("Deferred publish for %s v%s: %s", stream_clean, doc["version"], exc)

        doc["published"] = published
        return self._doc_to_entry(doc, validated_payload=validated_payload)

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

    def _doc_to_entry(self, doc: dict[str, Any], *, validated_payload: Any = None) -> LedgerEntry[TPayload]:
        raw_payload = validated_payload if validated_payload is not None else doc["payload"]
        if self._schema is not None and not isinstance(raw_payload, self._schema):
            raw_payload = self._schema.model_validate(raw_payload)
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
            published=bool(doc.get("published", False)),
        )

    def _build_event(self, doc: dict[str, Any]) -> LedgerEntryAppendedEvent:
        ts_iso = self._normalize_timestamp(doc["timestamp"])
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

    @staticmethod
    def _normalize_timestamp(ts: datetime | str) -> str:
        if isinstance(ts, str):
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        else:
            dt = ts
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

    @staticmethod
    def _compute_digest(
        *,
        app_id: str,
        ledger_id: str,
        ledger_module_version: str,
        stream_key: str,
        version: int,
        payload: dict[str, Any],
        notes: str,
        actor: str,
        timestamp_iso: str,
        prev_hash: str | None,
    ) -> bytes:
        entry_obj = {
            "app_id": app_id,
            "ledger_id": ledger_id,
            "ledger_module_version": ledger_module_version,
            "stream_key": stream_key,
            "version": version,
            "actor": actor,
            "notes": notes,
            "timestamp": timestamp_iso,
            "prev_hash": prev_hash,
            "payload": payload,
        }
        return hashlib.sha256(canonicalize(entry_obj)).digest()

    async def retry_unpublished(self) -> int:
        docs = await self._storage.list_unpublished(self.ledger_id)
        retried = 0
        for doc in docs:
            event = self._build_event(doc)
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

    async def _verify_chain(self, docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        expected_version = 1
        expected_prev_hash: str | None = None

        for doc in docs:
            reasons: list[str] = []
            version = doc.get("version")
            if version != expected_version:
                reasons.append(f"version_gap:expected_{expected_version}_got_{version}")

            if doc.get("prev_hash") != expected_prev_hash:
                reasons.append("prev_hash_mismatch")

            raw_payload = doc.get("payload")
            canonical_payload: dict[str, Any] = (
                raw_payload if isinstance(raw_payload, dict) else {}
            )
            if self._schema is not None:
                try:
                    validated = self._schema.model_validate(raw_payload)
                    canonical_payload = validated.model_dump(mode="json")
                except ValidationError:
                    reasons.append("schema_violation")
            elif not isinstance(raw_payload, dict):
                reasons.append("schema_violation")

            raw_notes = doc.get("notes")
            if not isinstance(raw_notes, str) or not raw_notes.strip():
                reasons.append("notes_missing_or_invalid")

            raw_actor = doc.get("actor")
            if not isinstance(raw_actor, str) or not raw_actor.strip():
                reasons.append("actor_missing_or_invalid")

            ts_iso = self._normalize_timestamp(doc["timestamp"])
            digest = self._compute_digest(
                app_id=doc.get("app_id", self.app_id),
                ledger_id=doc.get("ledger_id", self.ledger_id),
                ledger_module_version=doc.get("ledger_module_version", self.ledger_module_version),
                stream_key=doc["stream_key"],
                version=doc["version"],
                payload=canonical_payload,
                notes=raw_notes if isinstance(raw_notes, str) else "",
                actor=raw_actor if isinstance(raw_actor, str) else "",
                timestamp_iso=ts_iso,
                prev_hash=doc.get("prev_hash"),
            )
            computed_hash = digest.hex()

            if doc.get("entry_hash") != computed_hash:
                reasons.append("entry_hash_mismatch")

            if doc.get("key_id") != self._signer.key_id:
                reasons.append("key_id_mismatch")
            else:
                try:
                    sig_bytes = base64.b64decode(doc["signature"], validate=True)
                    sig_ok = await self._signer.verify(digest, sig_bytes)
                except Exception:
                    sig_ok = False
                if not sig_ok:
                    reasons.append("signature_invalid")

            status = "valid" if not reasons else "tampered"
            results.append({"doc": doc, "status": status, "tamper_reasons": reasons})

            expected_version = (version + 1) if isinstance(version, int) else expected_version + 1
            expected_prev_hash = doc.get("entry_hash")

        return results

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
        doc = await self._storage.get_latest(self.ledger_id, stream_key)
        if doc is None:
            return None
        try:
            return self._doc_to_entry(doc)
        except ValidationError:
            return doc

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
        for doc in docs:
            try:
                out.append(self._doc_to_entry(doc))
            except ValidationError:
                out.append(doc)
        return out

    async def verify_stream(self, stream_key: str) -> list[VerifiedLedgerEntry[TPayload]]:
        docs = await self._storage.get_history(self.ledger_id, stream_key)
        if not docs:
            return []
        verified = await self._verify_chain(docs)
        out: list[VerifiedLedgerEntry[TPayload]] = []
        for item in verified:
            doc = dict(item["doc"])
            try:
                entry: LedgerEntry[TPayload] | dict[str, Any] = self._doc_to_entry(doc)
            except ValidationError:
                entry = doc
            out.append(
                VerifiedLedgerEntry(
                    entry=entry,
                    status=item["status"],
                    tamper_reasons=item["tamper_reasons"],
                )
            )
        return out

    async def list_streams(self) -> list[StreamSummary[TPayload]]:
        keys = await self._storage.list_stream_keys(self.ledger_id)
        summaries: list[StreamSummary[TPayload]] = []
        for stream_key in keys:
            doc = await self._storage.get_latest(self.ledger_id, stream_key)
            if doc is None:
                continue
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
            verified = await self._verify_chain(docs)
            all_reasons = [
                f"v{item['doc'].get('version')}:{r}"
                for item in verified
                for r in item["tamper_reasons"]
            ]
            latest_doc = verified[-1]["doc"]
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
