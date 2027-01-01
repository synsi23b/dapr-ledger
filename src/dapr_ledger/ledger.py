from __future__ import annotations

import base64
import inspect
import logging
import uuid
from collections.abc import AsyncIterator, Callable, Iterable, Mapping, Sequence
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ValidationError

from dapr_ledger._internal import (
    CALLER_ERRORS,
    BoundedLRUMap,
    KeyedAsyncLock,
    epoch_cutover_genesis_matches,
    is_driver_io_error,
    normalize_allowed_key_ids,
    parse_optional_timestamp,
    resolve_epoch_activation,
    utc_now_iso,
    validate_on_tamper,
    validate_pos_int,
)
from dapr_ledger._internal import validation_errors_in_redacted_paths as _errs_in_redacted
from dapr_ledger.errors import (
    LedgerError,
    LedgerPolicyError,
    LedgerTamperedError,
    SubjectShreddedError,
)
from dapr_ledger.jcs import canonicalize
from dapr_ledger.models import (
    MAX_NOTES_LENGTH,
    HeadAttestationData,
    HeadAttestationEvent,
    LedgerEntry,
    StoredLedgerEntry,
    StreamHead,
    StreamSnapshot,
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
from dapr_ledger.privacy import (
    PrivacyManager,
    PrivacyPolicy,
    UnprotectedEntry,
    normalize_external_id,
)
from dapr_ledger.publisher import EventPublisher
from dapr_ledger.schema import (
    LedgerSchema,
    SchemaSpec,
    UnregisteredSchemaVersionError,
    extract_schema_version,
)
from dapr_ledger.signing import (
    KeyResolver,
    NoopKeyResolver,
    NoopSigner,
    Signer,
    SignerKeyResolver,
    sign_digest,
)
from dapr_ledger.storage import LedgerStorage, extract_stored_head, stored_entry_to_dict
from dapr_ledger.stream_verifier import StreamHeadRef as StreamHeadRef
from dapr_ledger.stream_verifier import StreamVerifier
from dapr_ledger.verification import (
    canonical_attestation_digest,
    canonical_entry_digest,
    sign_stream_snapshot,
)
from dapr_ledger.version import __version__

logger = logging.getLogger(__name__)
TPayload = TypeVar("TPayload")
_PrivacyCfg = tuple[PrivacyManager, PrivacyPolicy]
_Prepared = tuple[str, str, Any, dict[str, Any], str]
_RAW_FALLBACK_ERRORS = (SubjectShreddedError, LedgerTamperedError, KeyError, TypeError, ValueError)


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
        on_append: Callable[[str, str], None] | None = None,
        max_tracked_streams: int | None = None,
        privacy: PrivacyManager | None = None,
        privacy_policy: PrivacyPolicy | None = None,
    ) -> None:
        if privacy_policy is None:
            self._privacy_cfg: _PrivacyCfg | None = None
        elif privacy is None:
            raise ValueError("privacy_policy requires a PrivacyManager")
        else:
            self._privacy_cfg = (privacy, privacy_policy)
        schemas = LedgerSchema.compile(schema, schema_version=schema_version)
        self.app_id = validate_identifier(app_id, field_name="app_id")
        self.ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        self.stream_key = self._validate_stream_key_field(stream_key, schemas.active)
        s: Signer = NoopSigner() if signer is None else signer
        self._storage, self._signer, self._publisher = storage, s, publisher
        self._on_append = on_append
        default_kr = NoopKeyResolver() if isinstance(s, NoopSigner) else SignerKeyResolver(s)
        self._key_resolver = key_resolver or default_kr
        self._allowed_key_ids = normalize_allowed_key_ids(allowed_key_ids)
        self._snapshot_interval = validate_pos_int(
            "snapshot_interval", snapshot_interval, allow_none=True
        )
        self._on_tamper: Literal["halt", "continue"] = validate_on_tamper(on_tamper)
        self._outbox = outbox or Outbox(
            storage, publisher, app_id=self.app_id, ledger_module_version=ledger_module_version
        )
        self._schemas, self.topic_name = schemas, topic_name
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
        transforms = privacy_policy is not None and privacy_policy.transforms_payload
        self._verifier: StreamVerifier[TPayload] = StreamVerifier(
            storage,
            app_id=self.app_id,
            ledger_id=self.ledger_id,
            key_resolver=self._key_resolver,
            schema=None if transforms else (lambda: self._schemas),
            allowed_key_ids=self._allowed_key_ids,
            ledger_module_version=ledger_module_version,
            max_tracked_streams=max_tracked_streams,
        )
        self._schema_heads: BoundedLRUMap[str, tuple[int, str]] = BoundedLRUMap(
            max_entries=max_tracked_streams
        )

    @property
    def privacy(self) -> PrivacyManager | None:
        return None if self._privacy_cfg is None else self._privacy_cfg[0]

    @property
    def privacy_policy(self) -> PrivacyPolicy | None:
        return None if self._privacy_cfg is None else self._privacy_cfg[1]

    @property
    def max_tracked_streams(self) -> int | None:
        """Maximum streams retained in-memory for HWM rollback tracking, or None if unbounded."""
        return self._verifier.max_tracked_streams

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
        privacy_policy: PrivacyPolicy | None = None,
    ) -> None:
        """Verify repeated get_ledger parameters match and bind a schema if previously unset."""
        if privacy_policy is not None and privacy_policy != self.privacy_policy:
            raise ValueError(f"Ledger {self.ledger_id!r} privacy policy conflict")
        if on_tamper is not None and on_tamper != self._on_tamper:
            raise ValueError(f"Ledger {self.ledger_id!r} on_tamper conflict: {self._on_tamper!r}")
        if topic is not None and topic != self.topic_name:
            raise ValueError(f"Ledger {self.ledger_id!r} topic conflict: {self.topic_name!r}")
        merged = self._schemas.reconcile(
            schema, schema_version=schema_version, label=f"Ledger {self.ledger_id!r}"
        )
        if stream_key is not None:
            if self._validate_stream_key_field(stream_key, merged.active) != self.stream_key:
                raise ValueError(
                    f"Ledger {self.ledger_id!r} stream_key conflict: {self.stream_key!r}"
                )
        if merged is not self._schemas:
            self._validate_stream_key_field(self.stream_key, merged.active)
            self._schemas = merged
            if self._privacy_cfg is not None and self._privacy_cfg[1].transforms_payload:
                self._verifier._verified_heads.clear()
                self._schema_heads.clear()

    async def ensure_indexes(self) -> None:
        await self._storage.ensure_indexes(self.ledger_id)
        if self._privacy_cfg is not None:
            await self._privacy_cfg[0].ensure_indexes()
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
        prep = self._prepare(payload, actor, notes, stream_key, require_empty)
        return await self._append_prepared(prep, require_empty, stream_key is not None)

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
        prep = self._prepare(payload, actor, notes, stream_key, require_empty)
        try:
            return await self._append_prepared(prep, require_empty, stream_key is not None)
        except Exception as exc:
            if isinstance(exc, LedgerPolicyError):
                raise
            is_caller = isinstance(exc, CALLER_ERRORS) and not is_driver_io_error(exc)
            if not isinstance(exc, (LedgerError, OSError)) and is_caller:
                raise
            is_tamper = isinstance(exc, LedgerTamperedError)
            log = logger.error if is_tamper else logger.warning
            label = "integrity failure" if is_tamper else "failed"
            log("Best-effort append %s for %s/%s: %s", label, self.ledger_id, prep[4], exc)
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
        if not (clean := value.strip()):
            raise ValueError(f"{name} is required")
        if max_len is not None and len(clean) > max_len:
            raise ValueError(f"{name} must be <= {max_len} characters")
        return clean

    @staticmethod
    def _clean_stream_key(stream_key: str) -> str:
        clean = Ledger._clean_text(stream_key, "stream_key")
        return validate_identifier(clean, field_name="stream_key", disallow_system=True)

    @property
    def _pseudonymize_streams(self) -> bool:
        return self._privacy_cfg is not None and self._privacy_cfg[1].pseudonymize_stream_key

    async def _resolve_sk(self, sk: str, by_subject_id: bool) -> str | None:
        if self._privacy_cfg is None or not self._pseudonymize_streams or by_subject_id:
            return self._clean_stream_key(sk)
        rec = await self._privacy_cfg[0].lookup_subject(normalize_external_id(sk))
        return None if rec is None else rec.active_stream_key(self.ledger_id)

    def _prepare(
        self, payload: Any, actor: str, notes: str, stream_key: str | None, require_empty: bool
    ) -> _Prepared:
        if not isinstance(require_empty, bool):
            raise TypeError("require_empty must be a bool")
        actor_c = self._clean_text(actor, "actor", 512)
        notes_c = self._clean_text(notes, "notes", MAX_NOTES_LENGTH)
        val_p, p_dict = self.validate_payload(payload)
        if stream_key is None and self.stream_key not in p_dict:
            raise ValueError(f"payload is missing stream_key field {self.stream_key!r}")
        raw_key = p_dict[self.stream_key] if stream_key is None else stream_key
        if self._pseudonymize_streams:
            sk_c = normalize_external_id(raw_key)
        else:
            sk_c = self._clean_stream_key(raw_key)
            canonicalize(p_dict)
        return actor_c, notes_c, val_p, p_dict, sk_c

    async def _append_prepared(
        self, prep: _Prepared, require_empty: bool, explicit_sk: bool, raw_st: str | None = None
    ) -> LedgerEntry[TPayload]:
        actor_c, notes_c, val_p, p_dict, sk_c = prep
        if (cfg := self._privacy_cfg) is not None:
            p = await cfg[0].protect_entry_inputs(
                cfg[1],
                app_id=self.app_id,
                ledger_id=self.ledger_id,
                stream_key_field=self.stream_key,
                actor=actor_c,
                notes=notes_c,
                payload_dict=p_dict,
                raw_stream_key=sk_c,
                explicit_stream_key=explicit_sk,
                raw_stored_stream_key=raw_st,
            )
            s_actor, s_notes, s_payload = p.stored_actor, p.stored_notes, p.stored_payload
            s_sk, ret_sk = p.stored_stream_key, p.return_stream_key
            validate_identifier(s_sk, field_name="stream_key", disallow_system=True)
            canonicalize(s_payload)
        else:
            s_actor, s_notes, s_payload, s_sk, ret_sk = actor_c, notes_c, p_dict, sk_c, sk_c
        async with self._stream_locks.acquire(s_sk):
            can_reset = await self._policy_seal.enforce()

            async def _sign_and_store(
                version: int, prev_hash: str | None, append_token: Any = None
            ) -> StoredLedgerEntry:
                fields: dict[str, Any] = {
                    "app_id": self.app_id,
                    "ledger_id": self.ledger_id,
                    "ledger_module_version": self.ledger_module_version,
                    "stream_key": s_sk,
                    "version": version,
                    "schema_version": self._schemas.version,
                    "allow_chain_reset": can_reset,
                    "actor": s_actor,
                    "notes": s_notes,
                    "timestamp": utc_now_iso(),
                    "prev_hash": prev_hash,
                    "payload": s_payload,
                }
                digest = canonical_entry_digest(fields)
                sig, kid, alg = await sign_digest(self._signer, digest)
                sig_b64 = base64.b64encode(sig).decode("ascii")
                rec = StoredLedgerEntry(
                    **fields, entry_hash=digest.hex(), key_id=kid, algorithm=alg, signature=sig_b64
                )
                return await self._storage.commit_append_entry(self.ledger_id, rec, append_token)

            commit = await self._verifier.commit_append(
                s_sk, _sign_and_store, can_reset=can_reset, require_empty=require_empty
            )
            stored, interval = commit.entry, self._snapshot_interval
            on_tick = interval is not None and stored.version % interval == 0
            if commit.verified and (commit.chain_reset or on_tick):
                try:
                    snap = await self._sign_snapshot(s_sk, stored.version, stored.entry_hash)
                    await self._storage.put_snapshot(self.ledger_id, snap)
                except Exception as exc:
                    logger.warning(
                        "Snapshot write failed for %s v%s: %s", s_sk, stored.version, exc
                    )
            if self._on_append is not None:
                self._on_append(self.ledger_id, s_sk)
            if cfg is not None:
                data = stored.model_dump()
                data.update(stream_key=ret_sk, payload=val_p, notes=notes_c, actor=actor_c)
                return LedgerEntry.model_validate(data)
            return self._verifier.decode_entry(stored, validated_payload=val_p)

    async def commit_epoch_cutover(
        self,
        payload: dict[str, Any],
        *,
        raw_stream_key: str,
        base_subject_id: str | None,
        actor: str,
        notes: str,
    ) -> LedgerEntry[TPayload]:
        """Append v1 cutover genesis, flush it, and advance subject epoch if pseudonymized."""
        prep = self._prepare(payload, actor, notes, raw_stream_key, True)
        cfg, ec = self._privacy_cfg, payload.get("epoch_cutover")
        should_activate = (
            await resolve_epoch_activation(
                cfg[0], self.ledger_id, base_subject_id, raw_stream_key, ec
            )
            if base_subject_id is not None and cfg is not None
            else False
        )
        raw_st = raw_stream_key if base_subject_id is not None else None
        existing = await self.get_latest_unverified(
            raw_stream_key, decrypt=False, by_subject_id=True
        )
        if existing is not None:
            hist = (
                await self.get_history(raw_stream_key, decrypt=False, by_subject_id=True)
                if isinstance(existing, LedgerEntry) and existing.version == 1
                else []
            )
            if not epoch_cutover_genesis_matches(hist, ec):
                raise ValueError(f"Target epoch stream {raw_stream_key!r} already exists")
            genesis = (
                (await self._unprotect_typed(cfg, hist, raw_stream_key))[0]
                if cfg is not None
                else hist[0]
            )
        else:
            genesis = await self._append_prepared(prep, True, True, raw_st)
        if not await self.flush(stream_keys=[raw_stream_key], by_subject_id=True):
            raise LedgerError(
                f"Epoch cutover genesis for {raw_stream_key!r} failed to flush to outbox topic"
            )
        if should_activate and base_subject_id is not None and cfg is not None:
            await cfg[0].set_stream_epoch(
                base_subject_id,
                self.ledger_id,
                raw_stream_key,
                expected_stream_key=ec.get("previous_stream_key")
                if isinstance(ec, Mapping)
                else None,
            )
        return genesis

    def validate_payload(self, payload: Any) -> tuple[Any, dict[str, Any]]:
        return self._schemas.validate_write(payload)

    async def _sign_snapshot(self, sk: str, version: int, entry_hash: str) -> StreamSnapshot:
        return await sign_stream_snapshot(
            self._signer,
            app_id=self.app_id,
            ledger_id=self.ledger_id,
            stream_key=sk,
            version=version,
            entry_hash=entry_hash,
            ledger_module_version=self.ledger_module_version,
        )

    async def create_snapshot(
        self, stream_key: str, *, by_subject_id: bool = False
    ) -> StreamSnapshot | None:
        """Verify stream up to tip and persist a signed tail snapshot for fast cold starts."""
        await self._policy_seal.enforce()
        if (sk := await self._resolve_sk(stream_key, by_subject_id)) is None:
            return None
        if (latest := await self._verifier.get_latest(sk)) is None:
            return None
        snap = await self._sign_snapshot(sk, latest.version, latest.entry_hash)
        await self._storage.put_snapshot(self.ledger_id, snap)
        return snap

    async def flush(
        self,
        *,
        stream_keys: Sequence[str] | None = None,
        by_subject_id: bool = False,
        batch_size: int = DEFAULT_BATCH_SIZE,
        stream_batch_size: int = DEFAULT_STREAM_BATCH_SIZE,
        publish_concurrency: int = DEFAULT_PUBLISH_CONCURRENCY,
        lease_ttl: float | None = None,
        use_lease: bool = False,
    ) -> bool:
        """Drain unpublished Entries in strict per-Stream FIFO waves; return True if clean."""
        await self._policy_seal.enforce()
        resolved: list[str] | None = None
        if stream_keys is not None:
            rks = [await self._resolve_sk(sk, by_subject_id) for sk in stream_keys]
            if not (resolved := [rk for rk in rks if rk is not None]):
                return True
        return await self._outbox.drain(
            self.ledger_id,
            topic=self.topic_name,
            stream_keys=resolved,
            batch_size=batch_size,
            stream_batch_size=stream_batch_size,
            publish_concurrency=publish_concurrency,
            lease_ttl=lease_ttl,
            use_lease=use_lease,
        )

    async def publish_head_attestation(self, *, max_streams_per_event: int = 500) -> int:
        """Publish signed Head Attestation event(s) listing every stream head in storage."""
        validate_pos_int("max_streams_per_event", max_streams_per_event)
        await self._policy_seal.enforce()
        attested_at, batch_id, heads = utc_now_iso(), uuid.uuid4().hex, list[StreamHead]()
        for stream_key, raw in (await self._storage.list_stream_heads(self.ledger_id)).items():
            try:
                ver, entry_hash = extract_stored_head(raw)
                heads.append(StreamHead(stream_key=stream_key, version=ver, entry_hash=entry_hash))
            except (KeyError, TypeError, ValueError):
                logger.warning("Skipping unreadable head for %s in attestation", stream_key)
        n = max_streams_per_event
        chunks = [heads[i : i + n] for i in range(0, len(heads), n)] or [[]]
        for idx, chunk in enumerate(chunks):
            ev = await self._build_attestation(
                attested_at, chunk, batch_id=batch_id, chunk_index=idx, total_chunks=len(chunks)
            )
            await self._publisher.publish(self.topic_name, ev)
        # Local check last, so the receiver also gets the regressed heads.
        await self._verifier.guard_heads({h.stream_key: (h.version, h.entry_hash) for h in heads})
        return len(chunks)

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
        sig, kid, alg = await sign_digest(self._signer, digest)
        return HeadAttestationEvent(
            event_id=digest.hex(),
            attestation=data,
            attestation_hash=digest.hex(),
            key_id=kid,
            algorithm=alg,
            signature=base64.b64encode(sig).decode("ascii"),
        )

    async def get_latest(
        self, stream_key: str, *, decrypt: bool = True, by_subject_id: bool = False
    ) -> LedgerEntry[TPayload] | None:
        """Safe read: verifies from v1 once (or signed snapshot anchor), then incrementally."""
        await self._policy_seal.enforce()
        if (sk := await self._resolve_sk(stream_key, by_subject_id)) is None:
            return None
        cfg = self._privacy_cfg if decrypt else None
        if cfg is None or not cfg[1].transforms_payload:
            entry = await self._verifier.get_latest(sk)
            if entry is None or cfg is None:
                return entry
            return (await self._unprotect_typed(cfg, [entry], sk))[0]
        entries = await self._verifier._scan_latest(
            sk, remember_verified=False, anchor=self._schema_heads.get(sk)
        )
        if not entries:
            return None
        validated = await self._unprotect_typed(cfg, entries, sk)
        head = (entries[-1].version, entries[-1].entry_hash)
        self._schema_heads.put(sk, head)
        self._verifier._remember_verified_head(sk, head)
        return validated[-1]

    async def get_latest_unverified(
        self, stream_key: str, *, decrypt: bool = True, by_subject_id: bool = False
    ) -> LedgerEntry[TPayload] | dict[str, Any] | None:
        """Unsafe fast read: returns latest stored entry without verifying chain integrity."""
        if (sk := await self._resolve_sk(stream_key, by_subject_id)) is None:
            return None
        if (raw := await self._storage.get_latest(self.ledger_id, sk)) is None:
            return None
        if not decrypt or (cfg := self._privacy_cfg) is None:
            return self._verifier.decode_entry_or_raw(raw)
        return (await self._unprotect_raw(cfg, [raw], sk))[0]

    async def get_history(
        self, stream_key: str, *, decrypt: bool = True, by_subject_id: bool = False
    ) -> list[LedgerEntry[TPayload]]:
        """Safe read: verifies the full stream chain and raises LedgerTamperedError if invalid."""
        await self._policy_seal.enforce()
        if (sk := await self._resolve_sk(stream_key, by_subject_id)) is None:
            return []
        entries = await self._verifier.get_history(sk)
        if not entries or not decrypt or (cfg := self._privacy_cfg) is None:
            return entries
        return await self._unprotect_typed(cfg, entries, sk)

    async def get_history_unverified(
        self, stream_key: str, *, decrypt: bool = True, by_subject_id: bool = False
    ) -> list[LedgerEntry[TPayload] | dict[str, Any]]:
        """Unsafe fast read: returns stored stream history without verifying chain integrity."""
        if (sk := await self._resolve_sk(stream_key, by_subject_id)) is None:
            return []
        raw_docs = await self._storage.get_history(self.ledger_id, sk)
        if not raw_docs or not decrypt or (cfg := self._privacy_cfg) is None:
            return [self._verifier.decode_entry_or_raw(raw) for raw in raw_docs]
        return await self._unprotect_raw(cfg, raw_docs, sk)

    async def iter_history(
        self,
        stream_key: str,
        *,
        min_version: int = 1,
        page_size: int = 500,
        decrypt: bool = True,
        by_subject_id: bool = False,
    ) -> AsyncIterator[LedgerEntry[TPayload]]:
        """Bounded paginated iterator verifying entry hashes, signatures, and cross-page links."""
        validate_pos_int("min_version", min_version)
        validate_pos_int("page_size", page_size)
        await self._policy_seal.enforce()
        if (sk := await self._resolve_sk(stream_key, by_subject_id)) is None:
            return
        cfg, page = (self._privacy_cfg if decrypt else None), list[LedgerEntry[TPayload]]()
        async for entry in self._verifier.iter_history(
            sk, min_version=min_version, page_size=page_size
        ):
            if cfg is None:
                yield entry
                continue
            page.append(entry)
            if len(page) >= page_size:
                for out in await self._unprotect_typed(cfg, page, sk):
                    yield out
                page.clear()
        if page and cfg is not None:
            for out in await self._unprotect_typed(cfg, page, sk):
                yield out

    async def iter_history_unverified(
        self,
        stream_key: str,
        *,
        min_version: int = 1,
        page_size: int = 500,
        decrypt: bool = True,
        by_subject_id: bool = False,
    ) -> AsyncIterator[LedgerEntry[TPayload] | dict[str, Any]]:
        """Bounded paginated iterator returning stored history without chain verification."""
        validate_pos_int("min_version", min_version)
        validate_pos_int("page_size", page_size)
        await self._policy_seal.enforce()
        if (sk := await self._resolve_sk(stream_key, by_subject_id)) is None:
            return
        cfg, cursor_ver = (self._privacy_cfg if decrypt else None), min_version
        while True:
            page_docs = await self._storage.get_history(
                self.ledger_id,
                sk,
                min_version=cursor_ver,
                max_version=cursor_ver + page_size - 1,
                limit=page_size,
            )
            if not page_docs:
                break
            items = (
                [self._verifier.decode_entry_or_raw(r) for r in page_docs]
                if cfg is None
                else await self._unprotect_raw(cfg, page_docs, sk)
            )
            last_ver: int | None = None
            for item in items:
                rv = item.version if isinstance(item, LedgerEntry) else item.get("version")
                if isinstance(rv, int) and not isinstance(rv, bool):
                    last_ver = rv
                yield item
            if len(page_docs) < page_size or last_ver is None or last_ver < cursor_ver:
                break
            cursor_ver = last_ver + 1

    async def verify_stream(
        self, stream_key: str, *, decrypt: bool = True, by_subject_id: bool = False
    ) -> list[VerifiedLedgerEntry[TPayload]]:
        await self._policy_seal.enforce()
        if (sk := await self._resolve_sk(stream_key, by_subject_id)) is None:
            return []
        verified = await self._verifier.verify_stream(sk)
        if not decrypt or (cfg := self._privacy_cfg) is None or not verified:
            return verified
        raw_docs = [self._doc_from_entry(i.entry) for i in verified]
        unprot = await self._unprotect_docs(cfg, raw_docs, tol=True)
        return [
            self._finish_verified(i, d, u, sk)
            for i, d, u in zip(verified, raw_docs, unprot, strict=True)
        ]

    async def list_streams(self, *, decrypt: bool = True) -> list[StreamSummary[TPayload]]:
        heads = await self._storage.list_stream_heads(self.ledger_id)
        if not decrypt or (cfg := self._privacy_cfg) is None or not heads:
            return [self._verifier.summarize_unverified(sk, raw) for sk, raw in heads.items()]
        items = list(heads.items())
        docs = [stored_entry_to_dict(raw) for _, raw in items]
        unprot = await self._unprotect_docs(cfg, docs, tol=True)
        return [
            self._to_summary(sk, d, u, "unverified", [u.privacy_error] if u.privacy_error else [])
            for (sk, _), d, u in zip(items, docs, unprot, strict=True)
        ]

    async def verify_all(self, *, decrypt: bool = True) -> list[StreamSummary[TPayload]]:
        await self._policy_seal.enforce()
        if not decrypt or (cfg := self._privacy_cfg) is None:
            return await self._verifier.verify_all()
        rows = await self._verifier._verify_all_entries(remember_heads=False)
        if not rows:
            return []
        flat = [d for _, docs, _ in rows for d in docs]
        unprot = await self._unprotect_docs(cfg, flat, tol=True) if flat else []
        out, pos = list[StreamSummary[TPayload]](), 0
        for s, docs, head_ref in rows:
            chunk, pos = unprot[pos : pos + len(docs)], pos + len(docs)
            if not docs:
                out.append(s)
                continue
            errs: list[str] = []
            for d, u in zip(docs, chunk, strict=True):
                if u.privacy_error:
                    errs.append(f"v{d.get('version')}:{u.privacy_error}")
                    continue
                try:
                    self._decode(
                        u.doc, u.shredded_subject_ids, s.stream_key, u.redacted_payload_paths
                    )
                except SubjectShreddedError:
                    pass
                except LedgerTamperedError:
                    errs.append(f"v{d.get('version')}:schema_violation")
                except (KeyError, TypeError, ValueError):
                    errs.append(f"v{d.get('version')}:invalid_entry_envelope")
            reasons = [*s.tamper_reasons, *errs]
            st: Literal["unverified", "valid", "tampered"] = "tampered" if reasons else s.status
            if st == "valid" and head_ref is not None:
                self._verifier._remember_head(s.stream_key, head_ref)
                self._verifier._remember_verified_head(s.stream_key, head_ref)
            out.append(self._to_summary(s.stream_key, docs[-1], chunk[-1], st, reasons))
        return out

    @staticmethod
    def _doc_from_entry(entry: LedgerEntry[TPayload] | dict[str, Any]) -> dict[str, Any]:
        return entry.model_dump(mode="json") if isinstance(entry, LedgerEntry) else dict(entry)

    async def _unprotect_docs(
        self, cfg: _PrivacyCfg, docs: Sequence[dict[str, Any]], *, tol: bool = False
    ) -> list[UnprotectedEntry]:
        return await cfg[0].unprotect_entries(
            cfg[1],
            app_id=self.app_id,
            ledger_id=self.ledger_id,
            stream_key_field=self.stream_key,
            docs=docs,
            tolerant=tol,
        )

    async def _unprotect_typed(
        self, cfg: _PrivacyCfg, entries: Sequence[Any], sk: str
    ) -> list[LedgerEntry[TPayload]]:
        unprot = await self._unprotect_docs(cfg, [self._doc_from_entry(e) for e in entries])
        return [
            self._decode(u.doc, u.shredded_subject_ids, sk, u.redacted_payload_paths)
            for u in unprot
        ]

    async def _unprotect_raw(self, cfg: _PrivacyCfg, raws: Sequence[Any], sk: str) -> list[Any]:
        docs = [stored_entry_to_dict(r) for r in raws]
        unprot = await self._unprotect_docs(cfg, docs, tol=True)
        return [self._decode_or_raw(d, u, sk) for d, u in zip(docs, unprot, strict=True)]

    def _decode(
        self, doc: dict[str, Any], sh: tuple[str, ...], sk: str, red: tuple[str, ...] = ()
    ) -> LedgerEntry[TPayload]:
        if (raw_sv := extract_schema_version(doc)) is None:
            raise ValueError("Invalid schema_version")
        try:
            payload = self._schemas.parse_payload(raw_sv, doc["payload"])
        except (ValidationError, UnregisteredSchemaVersionError) as exc:
            m = self._schemas.resolve(raw_sv)
            if isinstance(exc, ValidationError) and _errs_in_redacted(exc, red, model_cls=m):
                raise SubjectShreddedError(sk, doc.get("version"), sh, doc) from exc
            raise LedgerTamperedError(sk, [f"v{doc.get('version')}:schema_violation"]) from exc
        return LedgerEntry.model_validate({**doc, "payload": payload})

    def _decode_or_raw(self, raw: dict[str, Any], u: UnprotectedEntry, sk: str) -> Any:
        if u.privacy_error is not None:
            return raw
        try:
            return self._decode(u.doc, u.shredded_subject_ids, sk, u.redacted_payload_paths)
        except _RAW_FALLBACK_ERRORS:
            return raw

    def _finish_verified(
        self, item: VerifiedLedgerEntry[TPayload], raw: dict[str, Any], u: UnprotectedEntry, sk: str
    ) -> VerifiedLedgerEntry[TPayload]:
        reasons, status = list(item.tamper_reasons), item.status
        if u.privacy_error is not None:
            reasons = list(dict.fromkeys([*reasons, u.privacy_error]))
            return VerifiedLedgerEntry(entry=raw, status="tampered", tamper_reasons=reasons)
        try:
            entry = self._decode(u.doc, u.shredded_subject_ids, sk, u.redacted_payload_paths)
            return VerifiedLedgerEntry(entry=entry, status=status, tamper_reasons=reasons)
        except SubjectShreddedError:
            return VerifiedLedgerEntry(entry=u.doc, status=status, tamper_reasons=reasons)
        except LedgerTamperedError:
            tag = "schema_violation"
        except (KeyError, TypeError, ValueError):
            tag = "invalid_entry_envelope"
        if tag not in reasons:
            reasons.append(tag)
        return VerifiedLedgerEntry(entry=u.doc, status="tampered", tamper_reasons=reasons)

    def _to_summary(
        self,
        sk: str,
        raw: dict[str, Any],
        u: UnprotectedEntry,
        status: Literal["unverified", "valid", "tampered"],
        reasons: list[str],
    ) -> StreamSummary[TPayload]:
        d = raw if u.privacy_error is not None else u.doc
        dsk = raw_sk if isinstance(raw_sk := u.doc.get("stream_key", sk), str) else sk
        st: Literal["unverified", "valid", "tampered"] = "tampered" if u.privacy_error else status
        dec = self._decode_or_raw(raw, u, sk)
        if isinstance(dec, LedgerEntry):
            data = dec.model_dump()
            data["latest_version"], data["status"] = dec.version, st
            data["tamper_reasons"] = reasons
        else:
            rv = d.get("version")
            data = {
                "stream_key": dsk,
                "schema_version": extract_schema_version(d),
                "latest_version": rv if isinstance(rv, int) and not isinstance(rv, bool) else None,
                "payload": d.get("payload"),
                "timestamp": parse_optional_timestamp(d.get("timestamp")),
                "actor": v if isinstance(v := d.get("actor"), str) else None,
                "key_id": v if isinstance(v := d.get("key_id"), str) else None,
                "algorithm": v if isinstance(v := d.get("algorithm"), str) else None,
                "status": st,
                "tamper_reasons": reasons,
            }
        return StreamSummary.model_validate(data)
