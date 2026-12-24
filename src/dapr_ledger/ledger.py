from __future__ import annotations

import base64
import inspect
import logging
import uuid
from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel

from dapr_ledger._internal import KeyedAsyncLock, utc_now_iso
from dapr_ledger.errors import (
    LedgerError,
    LedgerPolicyError,
    LedgerTamperedError,
)
from dapr_ledger.jcs import canonicalize
from dapr_ledger.models import (
    HeadAttestationData,
    HeadAttestationEvent,
    LedgerEntry,
    StoredLedgerEntry,
    StreamHead,
    StreamSnapshot,
    StreamSnapshotData,
    StreamSummary,
    VerifiedLedgerEntry,
    validate_identifier,
)
from dapr_ledger.outbox import (
    DEFAULT_BATCH_SIZE,
    DEFAULT_PUBLISH_CONCURRENCY,
    DEFAULT_STREAM_BATCH_SIZE,
    Outbox,
)
from dapr_ledger.policy import ProducerChainResetSeal
from dapr_ledger.publisher import EventPublisher
from dapr_ledger.schema import LedgerSchema, SchemaSpec
from dapr_ledger.signing import KeyResolver, NoopKeyResolver, NoopSigner, Signer, SignerKeyResolver
from dapr_ledger.storage import LedgerStorage, extract_stored_head
from dapr_ledger.stream_verifier import StreamHeadRef as StreamHeadRef
from dapr_ledger.stream_verifier import StreamVerifier
from dapr_ledger.verification import (
    canonical_attestation_digest,
    canonical_entry_digest,
    canonical_snapshot_digest,
)
from dapr_ledger.version import __version__

logger = logging.getLogger(__name__)

TPayload = TypeVar("TPayload")

_IO_DRIVER_PREFIXES = (
    "aiohttp",
    "asyncpg",
    "azure.",
    "botocore",
    "bson",
    "grpc",
    "httpcore",
    "httpx",
    "motor",
    "psycopg",
    "pymongo",
    "redis",
    "sqlalchemy",
    "sqlite3",
    "urllib3",
)


def _is_driver_io_error(exc: Exception) -> bool:
    mod = type(exc).__module__
    return any(mod == p.rstrip(".") or mod.startswith(p) for p in _IO_DRIVER_PREFIXES)


class Ledger(Generic[TPayload]):
    """Append-only, hash-chained, cryptographically signed audit ledger."""

    def __init__(
        self,
        *,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        storage: LedgerStorage,
        signer: Signer | None,
        publisher: EventPublisher,
        schema: SchemaSpec | None = None,
        schema_version: int | None = None,
        topic_name: str = "ledger-entries",
        ledger_module_version: str = __version__,
        key_resolver: KeyResolver | None = None,
        allowed_key_ids: Iterable[str] | None = None,
        snapshot_interval: int | None = None,
        on_tamper: Literal["halt", "continue"] = "halt",
        outbox: Outbox | None = None,
    ) -> None:
        schemas = LedgerSchema.compile(schema, schema_version=schema_version)
        self.app_id = validate_identifier(app_id, field_name="app_id")
        self.ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        self.stream_key = self._validate_stream_key_field(stream_key, schemas.active)
        s: Signer = NoopSigner() if signer is None else signer
        self._storage = storage
        self._signer = s
        default_kr = NoopKeyResolver() if isinstance(s, NoopSigner) else SignerKeyResolver(s)
        self._key_resolver = key_resolver or default_kr
        if allowed_key_ids is not None:
            allowed_set = frozenset(allowed_key_ids)
            if not allowed_set:
                raise ValueError("allowed_key_ids cannot be empty when specified")
            self._allowed_key_ids: frozenset[str] | None = allowed_set
        else:
            self._allowed_key_ids = None
        if snapshot_interval is not None and snapshot_interval < 1:
            raise ValueError("snapshot_interval must be >= 1 or None")
        if on_tamper not in ("halt", "continue"):
            raise ValueError("on_tamper must be 'halt' or 'continue'")
        self._snapshot_interval = snapshot_interval
        self._on_tamper: Literal["halt", "continue"] = on_tamper
        self._publisher = publisher
        self._outbox = (
            outbox
            if outbox is not None
            else Outbox(
                storage,
                publisher,
                app_id=self.app_id,
                ledger_module_version=ledger_module_version,
            )
        )
        self._schemas = schemas
        self.topic_name = topic_name
        self.ledger_module_version = ledger_module_version
        self._stream_locks: KeyedAsyncLock[str] = KeyedAsyncLock()
        self._policy_seal = ProducerChainResetSeal(
            storage,
            app_id=self.app_id,
            ledger_id=self.ledger_id,
            signer=s,
            key_resolver=self._key_resolver,
            on_tamper=on_tamper,
            allowed_key_ids=self._allowed_key_ids,
            ledger_module_version=ledger_module_version,
        )
        self._verifier: StreamVerifier[TPayload] = StreamVerifier(
            storage,
            app_id=self.app_id,
            ledger_id=self.ledger_id,
            key_resolver=self._key_resolver,
            schema=lambda: self._schemas,
            allowed_key_ids=self._allowed_key_ids,
            ledger_module_version=ledger_module_version,
        )

    @property
    def allowed_key_ids(self) -> frozenset[str] | None:
        """Signing key IDs accepted by this Ledger, or None when any resolved key is valid."""
        return self._allowed_key_ids

    @property
    def schema(self) -> type[BaseModel] | None:
        """Active payload schema registered with this Ledger, if any."""
        return self._schemas.active

    @property
    def schema_version(self) -> int:
        """Schema version stamped onto newly appended entries."""
        return self._schemas.version

    def schema_for_version(self, schema_version: int) -> type[BaseModel] | None:
        """Return the registered payload schema for schema_version in O(1)."""
        return self._schemas.resolve(schema_version)

    @property
    def on_tamper(self) -> Literal["halt", "continue"]:
        """Policy applied when append detects tampering or rollback ('halt' or 'continue')."""
        return self._on_tamper

    def reconcile_registration(
        self,
        *,
        topic: str | None = None,
        schema: SchemaSpec | None = None,
        schema_version: int | None = None,
        stream_key: str | None = None,
        on_tamper: Literal["halt", "continue"] | None = None,
    ) -> None:
        """Verify repeated get_ledger parameters match and bind a schema if previously unset."""
        if on_tamper is not None and on_tamper != self._on_tamper:
            raise ValueError(f"Ledger {self.ledger_id!r} on_tamper conflict: {self._on_tamper!r}")
        if topic is not None and topic != self.topic_name:
            raise ValueError(f"Ledger {self.ledger_id!r} topic conflict: {self.topic_name!r}")
        merged = self._schemas.reconcile(
            schema, schema_version=schema_version, label=f"Ledger {self.ledger_id!r}"
        )
        if (
            stream_key is not None
            and self._validate_stream_key_field(stream_key, merged.active) != self.stream_key
        ):
            raise ValueError(f"Ledger {self.ledger_id!r} stream_key conflict: {self.stream_key!r}")
        if merged is not self._schemas:
            self._validate_stream_key_field(self.stream_key, merged.active)
            self._schemas = merged

    async def ensure_indexes(self) -> None:
        await self._storage.ensure_indexes(self.ledger_id)
        await self._policy_seal.enforce()

    async def append(
        self,
        payload: TPayload | dict[str, Any],
        *,
        actor: str,
        notes: str,
        stream_key: str | None = None,
        require_empty: bool = False,
    ) -> LedgerEntry[TPayload]:
        """Append a signed entry to transactional storage."""
        actor_clean, notes_clean, validated_payload, payload_dict, stream_clean = (
            self._prepare_append_inputs(
                payload,
                actor=actor,
                notes=notes,
                stream_key=stream_key,
                require_empty=require_empty,
            )
        )
        return await self._append_prepared(
            actor_clean=actor_clean,
            notes_clean=notes_clean,
            validated_payload=validated_payload,
            payload_dict=payload_dict,
            stream_clean=stream_clean,
            require_empty=require_empty,
        )

    async def best_effort_append(
        self,
        payload: TPayload | dict[str, Any],
        *,
        actor: str,
        notes: str,
        stream_key: str | None = None,
        require_empty: bool = False,
        on_error: Callable[[Exception], Any] | None = None,
    ) -> LedgerEntry[TPayload] | None:
        """Attempt a verified append; log LedgerError or I/O failures and return None.

        Caller input errors (ValueError, TypeError, ValidationError) still raise.
        """
        if on_error is not None and not callable(on_error):
            raise TypeError("on_error must be callable or None")
        actor_clean, notes_clean, validated_payload, payload_dict, stream_clean = (
            self._prepare_append_inputs(
                payload,
                actor=actor,
                notes=notes,
                stream_key=stream_key,
                require_empty=require_empty,
            )
        )
        try:
            return await self._append_prepared(
                actor_clean=actor_clean,
                notes_clean=notes_clean,
                validated_payload=validated_payload,
                payload_dict=payload_dict,
                stream_clean=stream_clean,
                require_empty=require_empty,
            )
        except Exception as exc:
            if isinstance(exc, LedgerPolicyError):
                raise
            if (
                not isinstance(exc, (LedgerError, OSError))
                and isinstance(
                    exc,
                    (
                        ValueError,
                        TypeError,
                        LookupError,
                        AttributeError,
                        ArithmeticError,
                        AssertionError,
                    ),
                )
                and not _is_driver_io_error(exc)
            ):
                raise
            if isinstance(exc, LedgerTamperedError):
                logger.error(
                    "Best-effort append integrity failure for %s/%s: %s",
                    self.ledger_id,
                    stream_clean,
                    exc,
                )
            else:
                logger.warning(
                    "Best-effort append failed for %s/%s: %s",
                    self.ledger_id,
                    stream_clean,
                    exc,
                )
            if on_error is not None:
                try:
                    res = on_error(exc)
                    if inspect.isawaitable(res):
                        await res
                except Exception:
                    logger.exception("best_effort_append on_error callback raised")
            return None

    @staticmethod
    def _validate_stream_key_field(stream_key: str, schema: type[BaseModel] | None) -> str:
        if not isinstance(stream_key, str) or not (clean := stream_key.strip()):
            raise ValueError("stream_key field name is required")
        if schema is not None and clean not in schema.model_fields:
            raise ValueError(f"stream_key {clean!r} is not a field on schema {schema.__name__}")
        return clean

    @staticmethod
    def _clean_text(value: str, name: str, max_len: int | None = None) -> str:
        if not isinstance(value, str):
            raise ValueError(f"{name} must be a string")
        clean = value.strip()
        if not clean:
            raise ValueError(f"{name} is required")
        if max_len is not None and len(clean) > max_len:
            raise ValueError(f"{name} must be <= {max_len} characters")
        return clean

    @staticmethod
    def _clean_stream_key(stream_key: str) -> str:
        clean = Ledger._clean_text(stream_key, "stream_key")
        return validate_identifier(clean, field_name="stream_key", disallow_system=True)

    def _prepare_append_inputs(
        self,
        payload: Any,
        *,
        actor: str,
        notes: str,
        stream_key: str | None = None,
        require_empty: bool = False,
    ) -> tuple[str, str, Any, dict[str, Any], str]:
        if not isinstance(require_empty, bool):
            raise TypeError("require_empty must be a bool")
        actor_clean = self._clean_text(actor, "actor", 512)
        notes_clean = self._clean_text(notes, "notes", 500)

        validated_payload, payload_dict = self.validate_payload(payload)
        if stream_key is None and self.stream_key not in payload_dict:
            raise ValueError(f"payload is missing stream_key field {self.stream_key!r}")
        raw_key = payload_dict[self.stream_key] if stream_key is None else stream_key
        stream_clean = self._clean_stream_key(raw_key)
        canonicalize(payload_dict)
        return actor_clean, notes_clean, validated_payload, payload_dict, stream_clean

    async def _append_prepared(
        self,
        *,
        actor_clean: str,
        notes_clean: str,
        validated_payload: Any,
        payload_dict: dict[str, Any],
        stream_clean: str,
        require_empty: bool = False,
    ) -> LedgerEntry[TPayload]:
        async with self._stream_locks.acquire(stream_clean):
            can_reset = await self._policy_seal.enforce()

            async def _sign_and_store(version: int, prev_hash: str | None) -> StoredLedgerEntry:
                timestamp_iso = utc_now_iso()
                digest = canonical_entry_digest(
                    {
                        "app_id": self.app_id,
                        "ledger_id": self.ledger_id,
                        "ledger_module_version": self.ledger_module_version,
                        "stream_key": stream_clean,
                        "version": version,
                        "schema_version": self._schemas.version,
                        "allow_chain_reset": can_reset,
                        "actor": actor_clean,
                        "notes": notes_clean,
                        "timestamp": timestamp_iso,
                        "prev_hash": prev_hash,
                        "payload": payload_dict,
                    }
                )
                sig_bytes = await self._signer.sign(digest)
                record = StoredLedgerEntry(
                    app_id=self.app_id,
                    ledger_id=self.ledger_id,
                    ledger_module_version=self.ledger_module_version,
                    stream_key=stream_clean,
                    version=version,
                    schema_version=self._schemas.version,
                    allow_chain_reset=can_reset,
                    payload=payload_dict,
                    notes=notes_clean,
                    actor=actor_clean,
                    timestamp=timestamp_iso,
                    prev_hash=prev_hash,
                    entry_hash=digest.hex(),
                    key_id=self._signer.key_id,
                    algorithm=self._signer.algorithm,
                    signature=base64.b64encode(sig_bytes).decode("ascii"),
                )
                return await self._storage.append_entry(self.ledger_id, record)

            commit = await self._verifier.commit_append(
                stream_clean,
                _sign_and_store,
                can_reset=can_reset,
                require_empty=require_empty,
            )
            stored = commit.entry
            if commit.verified and (
                commit.chain_reset
                or (
                    self._snapshot_interval is not None
                    and stored.version % self._snapshot_interval == 0
                )
            ):
                try:
                    snap = await self._sign_snapshot(
                        stream_clean, stored.version, stored.entry_hash
                    )
                    await self._storage.put_snapshot(self.ledger_id, snap)
                except Exception as exc:
                    logger.warning(
                        "Snapshot write failed for %s v%s: %s",
                        stream_clean,
                        stored.version,
                        exc,
                    )
            self._outbox.notify(self.ledger_id, stream_clean)
            return self._verifier.decode_entry(stored, validated_payload=validated_payload)

    def validate_payload(self, payload: Any) -> tuple[Any, dict[str, Any]]:
        return self._schemas.validate_write(payload)

    async def _sign_snapshot(
        self, stream_key: str, version: int, entry_hash: str
    ) -> StreamSnapshot:
        data = StreamSnapshotData(
            app_id=self.app_id,
            ledger_id=self.ledger_id,
            ledger_module_version=self.ledger_module_version,
            stream_key=stream_key,
            version=version,
            entry_hash=entry_hash,
            created_at=utc_now_iso(),
        )
        digest = canonical_snapshot_digest(data)
        sig_bytes = await self._signer.sign(digest)
        return StreamSnapshot(
            snapshot=data,
            snapshot_hash=digest.hex(),
            key_id=self._signer.key_id,
            algorithm=self._signer.algorithm,
            signature=base64.b64encode(sig_bytes).decode("ascii"),
        )

    async def create_snapshot(self, stream_key: str) -> StreamSnapshot | None:
        """Verify stream up to tip and persist a signed tail snapshot for fast cold starts."""
        await self._policy_seal.enforce()
        latest = await self.get_latest(stream_key)
        if latest is None:
            return None
        snap = await self._sign_snapshot(latest.stream_key, latest.version, latest.entry_hash)
        await self._storage.put_snapshot(self.ledger_id, snap)
        return snap

    async def flush(
        self,
        *,
        stream_keys: Sequence[str] | None = None,
        batch_size: int = DEFAULT_BATCH_SIZE,
        stream_batch_size: int = DEFAULT_STREAM_BATCH_SIZE,
        publish_concurrency: int = DEFAULT_PUBLISH_CONCURRENCY,
        lease_ttl: float | None = None,
        pending_only: bool = False,
        use_lease: bool = False,
    ) -> bool:
        """Drain unpublished Entries in strict per-Stream FIFO waves; return True if clean."""
        await self._policy_seal.enforce()
        return await self._outbox.drain(
            self.ledger_id,
            topic=self.topic_name,
            stream_keys=stream_keys,
            batch_size=batch_size,
            stream_batch_size=stream_batch_size,
            publish_concurrency=publish_concurrency,
            lease_ttl=lease_ttl,
            pending_only=pending_only,
            use_lease=use_lease,
        )

    async def publish_head_attestation(self, *, max_streams_per_event: int = 500) -> int:
        """Publish signed Head Attestation event(s) listing every stream head in storage."""
        if max_streams_per_event < 1:
            raise ValueError("max_streams_per_event must be >= 1")
        await self._policy_seal.enforce()
        attested_at = utc_now_iso()
        batch_id = uuid.uuid4().hex
        heads: list[StreamHead] = []
        for stream_key in await self._storage.list_stream_keys(self.ledger_id):
            raw = await self._storage.get_latest(self.ledger_id, stream_key)
            try:
                head = extract_stored_head(raw)
                if head is not None:
                    heads.append(
                        StreamHead(stream_key=stream_key, version=head[0], entry_hash=head[1])
                    )
            except (KeyError, TypeError, ValueError):
                logger.warning("Skipping unreadable head for %s in attestation", stream_key)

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
                batch_id=batch_id,
                chunk_index=chunk_index,
                total_chunks=total_chunks,
            )
            await self._publisher.publish(self.topic_name, event)
            published += 1

        # Local check last, so the receiver also gets the regressed heads.
        await self._verifier.guard_heads({h.stream_key: (h.version, h.entry_hash) for h in heads})
        return published

    async def _build_attestation(
        self,
        attested_at: str,
        heads: list[StreamHead],
        *,
        batch_id: str | None = None,
        chunk_index: int = 0,
        total_chunks: int = 1,
    ) -> HeadAttestationEvent:
        data = HeadAttestationData(
            app_id=self.app_id,
            ledger_id=self.ledger_id,
            ledger_module_version=self.ledger_module_version,
            attested_at=attested_at,
            heads=heads,
            batch_id=batch_id,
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

    async def get_latest(self, stream_key: str) -> LedgerEntry[TPayload] | None:
        """Safe read: verifies from v1 once (or signed snapshot anchor), then incrementally."""
        await self._policy_seal.enforce()
        return await self._verifier.get_latest(self._clean_stream_key(stream_key))

    async def get_latest_unverified(
        self, stream_key: str
    ) -> LedgerEntry[TPayload] | dict[str, Any] | None:
        """Unsafe fast read: returns latest stored entry without verifying chain integrity."""
        raw = await self._storage.get_latest(self.ledger_id, self._clean_stream_key(stream_key))
        return None if raw is None else self._verifier.decode_entry_or_raw(raw)

    async def get_history(self, stream_key: str) -> list[LedgerEntry[TPayload]]:
        """Safe read: verifies the full stream chain and raises LedgerTamperedError if invalid."""
        await self._policy_seal.enforce()
        return await self._verifier.get_history(self._clean_stream_key(stream_key))

    async def get_history_unverified(
        self, stream_key: str
    ) -> list[LedgerEntry[TPayload] | dict[str, Any]]:
        """Unsafe fast read: returns stored stream history without verifying chain integrity."""
        docs = await self._storage.get_history(self.ledger_id, self._clean_stream_key(stream_key))
        return [self._verifier.decode_entry_or_raw(raw) for raw in docs]

    async def iter_history(
        self,
        stream_key: str,
        *,
        min_version: int = 1,
        page_size: int = 500,
    ) -> AsyncIterator[LedgerEntry[TPayload]]:
        """Bounded paginated iterator verifying entry hashes, signatures, and cross-page links."""
        if min_version < 1:
            raise ValueError("min_version must be >= 1")
        if page_size < 1:
            raise ValueError("page_size must be >= 1")
        await self._policy_seal.enforce()
        async for entry in self._verifier.iter_history(
            self._clean_stream_key(stream_key), min_version=min_version, page_size=page_size
        ):
            yield entry

    async def iter_history_unverified(
        self,
        stream_key: str,
        *,
        min_version: int = 1,
        page_size: int = 500,
    ) -> AsyncIterator[LedgerEntry[TPayload] | dict[str, Any]]:
        """Bounded paginated iterator returning stored history without chain verification."""
        if min_version < 1:
            raise ValueError("min_version must be >= 1")
        if page_size < 1:
            raise ValueError("page_size must be >= 1")
        await self._policy_seal.enforce()
        stream_clean = self._clean_stream_key(stream_key)
        cursor_ver = min_version
        while True:
            page_docs = await self._storage.get_history(
                self.ledger_id,
                stream_clean,
                min_version=cursor_ver,
                max_version=cursor_ver + page_size - 1,
                limit=page_size,
            )
            if not page_docs:
                break
            last_ver: int | None = None
            for raw in page_docs:
                item = self._verifier.decode_entry_or_raw(raw)
                if isinstance(item, LedgerEntry):
                    last_ver = item.version
                else:
                    raw_ver = item.get("version")
                    if isinstance(raw_ver, int) and not isinstance(raw_ver, bool):
                        last_ver = raw_ver
                yield item
            if len(page_docs) < page_size or last_ver is None:
                break
            cursor_ver = last_ver + 1

    async def verify_stream(self, stream_key: str) -> list[VerifiedLedgerEntry[TPayload]]:
        await self._policy_seal.enforce()
        return await self._verifier.verify_stream(self._clean_stream_key(stream_key))

    async def list_streams(self) -> list[StreamSummary[TPayload]]:
        keys = await self._storage.list_stream_keys(self.ledger_id)
        summaries: list[StreamSummary[TPayload]] = []
        for stream_key in keys:
            raw = await self._storage.get_latest(self.ledger_id, stream_key)
            if raw is None:
                continue
            summaries.append(self._verifier.summarize_unverified(stream_key, raw))
        return summaries

    async def verify_all(self) -> list[StreamSummary[TPayload]]:
        await self._policy_seal.enforce()
        return await self._verifier.verify_all()
