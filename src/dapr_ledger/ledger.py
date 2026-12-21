from __future__ import annotations

import asyncio
import base64
import inspect
import logging
import math
import socket
import uuid
from collections import defaultdict
from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from datetime import datetime
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ValidationError

from dapr_ledger._internal import KeyedAsyncLock, normalize_timestamp, utc_now_iso
from dapr_ledger.errors import (
    LedgerError,
    LedgerPolicyError,
    LedgerRollbackError,
    LedgerTamperedError,
)
from dapr_ledger.jcs import canonicalize
from dapr_ledger.models import (
    MAX_SCHEMA_VERSION,
    POLICY_OPT_IN_HASH,
    POLICY_SEALED_HASH,
    POLICY_STREAM_KEY,
    HeadAttestationData,
    HeadAttestationEvent,
    LedgerEntry,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    SchemaSpec,
    SchemaTable,
    StoredLedgerEntry,
    StreamHead,
    StreamSnapshot,
    StreamSnapshotData,
    StreamSummary,
    VerifiedLedgerEntry,
    _validate_schema_version_int,
    compile_schema_table,
    resolve_schema_for_version,
    validate_identifier,
)
from dapr_ledger.publisher import EventPublisher
from dapr_ledger.signing import KeyResolver, Signer, SignerKeyResolver
from dapr_ledger.storage import LedgerStorage, StoredEntry
from dapr_ledger.verification import (
    ChainEntryResult,
    canonical_attestation_digest,
    canonical_entry_digest,
    canonical_snapshot_digest,
    verify_chain,
    verify_producer_policy_snapshot,
    verify_stream_snapshot,
)
from dapr_ledger.version import __version__

logger = logging.getLogger(__name__)

TPayload = TypeVar("TPayload")

StreamHeadRef = tuple[int, str]
"""(version, entry_hash) of a Ledger Stream head."""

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
        signer: Signer,
        publisher: EventPublisher,
        schema: SchemaSpec | None = None,
        schema_version: int | None = None,
        topic_name: str = "ledger-entries",
        ledger_module_version: str = __version__,
        key_resolver: KeyResolver | None = None,
        allowed_key_ids: Iterable[str] | None = None,
        snapshot_interval: int | None = None,
        on_tamper: Literal["halt", "continue"] = "halt",
        publish_mode: Literal["inline", "outbox"] = "inline",
        outbox_lease_ttl: float | None = 15.0,
        worker_id: str | None = None,
        _on_async_activity: Callable[[], Any] | None = None,
        _on_outbox_pending: Callable[[], Any] | None = None,
    ) -> None:
        schema_table, schema_pairs, active_sv = compile_schema_table(
            schema, schema_version=schema_version
        )
        active_schema = schema_table[-1] if schema_table is not None else None
        self.app_id = validate_identifier(app_id, field_name="app_id")
        self.ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        self.stream_key = self._validate_stream_key_field(stream_key, active_schema)
        self._storage = storage
        self._signer = signer
        self._key_resolver = key_resolver or SignerKeyResolver(signer)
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
        if publish_mode not in ("inline", "outbox"):
            raise ValueError("publish_mode must be 'inline' or 'outbox'")
        if outbox_lease_ttl is not None and (
            not math.isfinite(outbox_lease_ttl) or outbox_lease_ttl <= 0
        ):
            raise ValueError("outbox_lease_ttl must be finite and > 0 (or None)")
        self._snapshot_interval = snapshot_interval
        self._on_tamper: Literal["halt", "continue"] = on_tamper
        self._publish_mode: Literal["inline", "outbox"] = publish_mode
        self._outbox_lease_ttl = outbox_lease_ttl
        self._worker_id = worker_id or f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"
        self._on_outbox_pending = _on_outbox_pending
        self._pending_outbox_streams: set[str] = set()
        self._last_retry_had_failures = False
        self._publisher = publisher
        self._schema_table = schema_table
        self._schema_pairs = schema_pairs
        self._schema_version = active_sv
        self._schema = active_schema
        self.topic_name = topic_name
        self.ledger_module_version = ledger_module_version
        # In-process high-water mark per stream. Storage must never show an older head,
        # or a different hash at a version this process already saw (rollback / fork).
        self._known_heads: dict[str, StreamHeadRef] = {}
        # Highest head whose full prefix v1..version was verified in this process.
        self._verified_heads: dict[str, StreamHeadRef] = {}
        self._stream_locks: KeyedAsyncLock[str] = KeyedAsyncLock()
        self._policy_lock = asyncio.Lock()
        self._policy_checked = False
        self._can_reset_chain = False
        self._on_async_activity = _on_async_activity

    @property
    def allowed_key_ids(self) -> frozenset[str] | None:
        """Signing key IDs accepted by this Ledger, or None when any resolved key is valid."""
        return self._allowed_key_ids

    @property
    def schema(self) -> type[BaseModel] | None:
        """Active payload schema registered with this Ledger, if any."""
        return self._schema

    @property
    def schema_table(self) -> SchemaTable | None:
        """Flattened O(1) lookup tuple mapping schema_version to model class, if any."""
        return self._schema_table

    @property
    def schema_version(self) -> int:
        """Schema version stamped onto newly appended entries."""
        return self._schema_version

    def schema_for_version(self, schema_version: int) -> type[BaseModel] | None:
        """Return the registered payload schema for schema_version in O(1)."""
        sv = _validate_schema_version_int(schema_version)
        return (
            None
            if self._schema_table is None
            else resolve_schema_for_version(self._schema_table, sv)
        )

    @property
    def on_tamper(self) -> Literal["halt", "continue"]:
        """Policy applied when append detects tampering or rollback ('halt' or 'continue')."""
        return self._on_tamper

    @property
    def publish_mode(self) -> Literal["inline", "outbox"]:
        """Whether append publishes inline or defers to background outbox draining."""
        return self._publish_mode

    def pop_pending_outbox_streams(self) -> list[str]:
        """Return and clear streams appended in outbox mode since the last pop."""
        pending = sorted(self._pending_outbox_streams)
        self._pending_outbox_streams.clear()
        return pending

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
        new_table, new_pairs, new_sv = compile_schema_table(schema, schema_version=schema_version)
        if new_table is not None:
            if self._schema_table is not None:
                if new_table != self._schema_table or (
                    schema_version is not None and new_sv != self._schema_version
                ):
                    raise ValueError(f"Ledger {self.ledger_id!r} schema conflict")
            elif self._schema_version != 0 and new_sv != self._schema_version:
                raise ValueError(f"Ledger {self.ledger_id!r} schema_version conflict")
        elif schema_version is not None and new_sv != self._schema_version:
            raise ValueError(f"Ledger {self.ledger_id!r} schema_version conflict")
        new_active = new_table[-1] if new_table is not None else None
        if (
            stream_key is not None
            and self._validate_stream_key_field(stream_key, new_active or self._schema)
            != self.stream_key
        ):
            raise ValueError(f"Ledger {self.ledger_id!r} stream_key conflict: {self.stream_key!r}")
        if self._schema_table is None and new_table is not None:
            self._validate_stream_key_field(self.stream_key, new_active)
            self._schema_table = new_table
            self._schema_pairs = new_pairs
            self._schema = new_active
            self._schema_version = new_sv

    def _notify_async_activity(self) -> None:
        if self._on_async_activity is not None:
            self._on_async_activity()

    @staticmethod
    def _head_of(raw: StoredEntry | None) -> StreamHeadRef | None:
        if raw is None:
            return None
        if isinstance(raw, StoredLedgerEntry):
            ver, eh = raw.version, raw.entry_hash
        else:
            ver, eh = raw["version"], raw["entry_hash"]
        if not isinstance(ver, int) or isinstance(ver, bool) or ver < 1:
            raise ValueError("corrupted head version")
        if not isinstance(eh, str) or not eh:
            raise ValueError("corrupted head entry_hash")
        return ver, eh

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

    async def _fetch_from_known(self, stream_key: str, known_ver: int) -> list[StoredEntry]:
        return await self._storage.get_history(self.ledger_id, stream_key, min_version=known_ver)

    async def _guard_head(self, stream_key: str, head: StreamHeadRef | None) -> None:
        """Raise LedgerRollbackError if storage regressed behind this process's high-water mark."""
        reason = self._regression_reason(stream_key, head)
        if reason is None:
            return
        if reason.startswith("fork:"):
            raise LedgerRollbackError(stream_key, [reason])
        known_ver, known_hash = self._known_heads[stream_key]
        fresh_docs = await self._fetch_from_known(stream_key, known_ver)
        if not fresh_docs:
            try:
                latest_head = self._head_of(
                    await self._storage.get_latest(self.ledger_id, stream_key)
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise LedgerTamperedError(stream_key, ["corrupted_head"]) from exc
            raise LedgerRollbackError(
                stream_key, [self._regression_reason(stream_key, latest_head) or reason]
            )
        try:
            fresh_head, first_head = self._head_of(fresh_docs[-1]), self._head_of(fresh_docs[0])
        except (KeyError, TypeError, ValueError) as exc:
            raise LedgerTamperedError(stream_key, ["corrupted_head"]) from exc
        fresh_reason = self._regression_reason(stream_key, fresh_head)
        if fresh_reason is not None:
            raise LedgerRollbackError(stream_key, [fresh_reason])
        if first_head != (known_ver, known_hash):
            raise LedgerRollbackError(stream_key, [f"fork:known_v{known_ver}_hash_changed"])

    async def _finish_verified_read(
        self,
        stream_key: str,
        entries: list[LedgerEntry[TPayload]],
        known_before: StreamHeadRef | None,
        *,
        attempt: int,
        max_attempts: int = 4,
    ) -> bool:
        """Check verified entries against _known_heads; return False if caller should retry."""
        known = self._known_heads.get(stream_key)
        head = (entries[-1].version, entries[-1].entry_hash) if entries else None
        if known is not None:
            if head is None:
                raise LedgerRollbackError(stream_key, [f"rollback:known_v{known[0]}_got_empty"])
            at_known = next((e for e in entries if e.version == known[0]), None)
            if at_known is not None and at_known.entry_hash != known[1]:
                raise LedgerRollbackError(stream_key, [f"fork:known_v{known[0]}_hash_changed"])
            if head[0] < known[0]:
                await self._guard_head(stream_key, head)
                if attempt < max_attempts - 1:
                    return False
                if known_before is not None and head[0] < known_before[0]:
                    raise LedgerRollbackError(
                        stream_key, [f"rollback:known_v{known[0]}_got_v{head[0]}"]
                    )
        if head is not None:
            self._remember_head(stream_key, head)
            self._remember_verified_head(stream_key, head)
        return True

    def _remember_head(self, stream_key: str, head: StreamHeadRef) -> None:
        known = self._known_heads.get(stream_key)
        if known is None or head[0] > known[0]:
            self._known_heads[stream_key] = head

    def _remember_verified_head(self, stream_key: str, head: StreamHeadRef) -> None:
        known = self._verified_heads.get(stream_key)
        if known is None or head[0] > known[0]:
            self._verified_heads[stream_key] = head

    def _signer_authorized(self) -> bool:
        return (
            self._allowed_key_ids is None or self._signer.key_id in self._allowed_key_ids
        ) and self._signer.algorithm == "ES256"

    async def _verify_existing_streams_allow_reset(self) -> None:
        for sk in await self._storage.list_stream_keys(self.ledger_id):
            raw = await self._storage.get_latest(self.ledger_id, sk)
            ver = raw.version if isinstance(raw, StoredLedgerEntry) else (raw or {}).get("version")
            if raw is None or not isinstance(ver, int) or isinstance(ver, bool) or ver < 1:
                raise LedgerPolicyError(
                    "on_tamper='continue' is only allowed on new ledgers; "
                    f"{self.ledger_id!r} has existing streams"
                )
            checked = await verify_chain(
                [raw],
                key_resolver=self._key_resolver,
                expected_start_version=ver,
                expected_app_id=self.app_id,
                expected_ledger_id=self.ledger_id,
                expected_stream_key=sk,
                allowed_key_ids=self._allowed_key_ids,
                allow_chain_reset=True,
            )
            if checked[0].tamper_reasons or checked[0].doc.get("allow_chain_reset") is not True:
                raise LedgerPolicyError(
                    "on_tamper='continue' is only allowed on new ledgers; "
                    f"{self.ledger_id!r} already has strict streams"
                )

    async def _ensure_ledger_policy(self) -> None:
        async with self._policy_lock:
            if self._policy_checked:
                return
            state = await verify_producer_policy_snapshot(
                self._storage,
                app_id=self.app_id,
                ledger_id=self.ledger_id,
                key_resolver=self._key_resolver,
                allowed_key_ids=self._allowed_key_ids,
            )
            if self._on_tamper == "continue":
                if state == "sealed":
                    raise LedgerPolicyError(
                        "on_tamper='continue' cannot be enabled on sealed ledger "
                        f"{self.ledger_id!r}"
                    )
                if not self._signer_authorized():
                    raise LedgerPolicyError(
                        "on_tamper='continue' requires an authorized ES256 signer for ledger "
                        f"{self.ledger_id!r}"
                    )
                if state == "unset":
                    await self._verify_existing_streams_allow_reset()
                    snap = await self._sign_snapshot(POLICY_STREAM_KEY, 1, POLICY_OPT_IN_HASH)
                    await self._storage.put_snapshot(self.ledger_id, snap)
                    recheck = await verify_producer_policy_snapshot(
                        self._storage,
                        app_id=self.app_id,
                        ledger_id=self.ledger_id,
                        key_resolver=self._key_resolver,
                        allowed_key_ids=self._allowed_key_ids,
                    )
                    if recheck != "opt_in":
                        raise LedgerPolicyError(
                            "Concurrent policy seal prevented on_tamper='continue' for "
                            f"{self.ledger_id!r}"
                        )
                self._can_reset_chain = True
                self._policy_checked = True
                return

            self._can_reset_chain = False
            if state == "opt_in":
                if not self._signer_authorized():
                    raise LedgerPolicyError(
                        f"Cannot seal opt-in ledger {self.ledger_id!r} "
                        "without an authorized ES256 signer"
                    )
                snap = await self._sign_snapshot(POLICY_STREAM_KEY, 2, POLICY_SEALED_HASH)
                await self._storage.put_snapshot(self.ledger_id, snap)
            self._policy_checked = True

    async def ensure_indexes(self) -> None:
        self._notify_async_activity()
        await self._storage.ensure_indexes(self.ledger_id)
        await self._ensure_ledger_policy()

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
        self._notify_async_activity()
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
        self._notify_async_activity()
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

    async def _resolve_reset_version(self, stream_clean: str) -> int:
        known = self._known_heads.get(stream_clean)
        highest = known[0] if known is not None else 1
        for doc in await self._storage.get_history(self.ledger_id, stream_clean):
            dv = doc.version if isinstance(doc, StoredLedgerEntry) else doc.get("version")
            if isinstance(dv, int) and not isinstance(dv, bool) and dv > highest:
                highest = dv
        snap = await self._storage.get_latest_snapshot(self.ledger_id, stream_clean)
        if snap is not None and snap.snapshot.version > highest:
            highest = snap.snapshot.version
        return highest + 1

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
            await self._ensure_ledger_policy()
            latest = await self._storage.get_latest(self.ledger_id, stream_clean)
            if require_empty and latest is not None:
                raise ValueError(f"Target stream {stream_clean!r} already exists")
            reset_after_tamper = False
            try:
                version, prev_hash, tail_verified = await self._verify_append_base(
                    stream_clean, latest
                )
            except LedgerTamperedError as exc:
                if not self._can_reset_chain:
                    raise
                reset_after_tamper = True
                version = await self._resolve_reset_version(stream_clean)
                prev_hash = None
                tail_verified = True
                logger.error(
                    "Tamper or rollback detected on %s/%s (%s); continuing with chain reset at v%d",
                    self.ledger_id,
                    stream_clean,
                    exc,
                    version,
                )

            timestamp_iso = utc_now_iso()
            allow_reset_entry = self._can_reset_chain
            digest = canonical_entry_digest(
                {
                    "app_id": self.app_id,
                    "ledger_id": self.ledger_id,
                    "ledger_module_version": self.ledger_module_version,
                    "stream_key": stream_clean,
                    "version": version,
                    "schema_version": self._schema_version,
                    "allow_chain_reset": allow_reset_entry,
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
                schema_version=self._schema_version,
                allow_chain_reset=allow_reset_entry,
                payload=payload_dict,
                notes=notes_clean,
                actor=actor_clean,
                timestamp=timestamp_iso,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
                key_id=self._signer.key_id,
                algorithm=self._signer.algorithm,
                signature=sig_b64,
            )
            stored = await self._storage.append_entry(self.ledger_id, record)
            self._remember_head(stream_clean, (stored.version, stored.entry_hash))
            signer_ok = (
                self._allowed_key_ids is None or self._signer.key_id in self._allowed_key_ids
            ) and self._signer.algorithm == "ES256"
            if (
                signer_ok
                and tail_verified
                and (
                    stored.version == 1
                    or reset_after_tamper
                    or self._verified_heads.get(stream_clean)
                    == (stored.version - 1, stored.prev_hash)
                )
            ):
                self._remember_verified_head(stream_clean, (stored.version, stored.entry_hash))
                if reset_after_tamper or (
                    self._snapshot_interval is not None
                    and stored.version % self._snapshot_interval == 0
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
            if self._publish_mode == "outbox":
                self._pending_outbox_streams.add(stream_clean)
                if self._on_outbox_pending is not None:
                    self._on_outbox_pending()
            else:
                event = self._build_event(stored)
                try:
                    await self._publisher.publish(self.topic_name, event)
                    await self._storage.mark_published(self.ledger_id, stream_clean, stored.version)
                except Exception as exc:
                    logger.warning(
                        "Deferred publish for %s v%s: %s", stream_clean, stored.version, exc
                    )

            return self._doc_to_entry(stored, validated_payload=validated_payload)

    async def _verify_append_base(
        self, stream_key: str, latest: StoredEntry | None
    ) -> tuple[int, str | None, bool]:
        try:
            head = self._head_of(latest)
        except (KeyError, TypeError, ValueError) as exc:
            raise LedgerTamperedError(stream_key, ["corrupted_head"]) from exc

        known = self._known_heads.get(stream_key)
        if known is not None:
            known_ver, known_hash = known
            if head is not None and head[0] == known_ver and head[1] != known_hash:
                raise LedgerRollbackError(stream_key, [f"fork:known_v{known_ver}_hash_changed"])
            if head is None or head[0] != known_ver:
                docs = await self._fetch_from_known(stream_key, known_ver)
                if not docs:
                    reason = self._regression_reason(stream_key, head)
                    raise LedgerRollbackError(
                        stream_key, [reason or f"rollback:known_v{known_ver}_got_empty"]
                    )
                reset_tail = self._find_chain_reset_tail(docs, min_version=known_ver + 1)
                if reset_tail is not None:
                    tail_checked = await self._verify_docs(
                        stream_key, reset_tail[0], expected_start_version=reset_tail[1]
                    )
                    if not any(c.tamper_reasons for c in tail_checked):
                        last_doc = tail_checked[-1].doc
                        tip = (int(last_doc["version"]), str(last_doc["entry_hash"]))
                        self._remember_head(stream_key, tip)
                        self._remember_verified_head(stream_key, tip)
                        return tip[0] + 1, tip[1], True
                checked = await self._verify_docs(
                    stream_key, docs, expected_start_version=known_ver
                )
                if checked[0].doc.get("entry_hash") != known_hash:
                    raise LedgerRollbackError(stream_key, [f"fork:known_v{known_ver}_hash_changed"])
                reasons = [
                    f"v{c.doc.get('version')}:{r}" for c in checked for r in c.tamper_reasons
                ]
                if reasons:
                    raise LedgerTamperedError(stream_key, reasons)
                try:
                    tip = self._head_of(checked[-1].doc)
                except (KeyError, TypeError, ValueError) as exc:
                    raise LedgerTamperedError(stream_key, ["corrupted_head"]) from exc
                if tip is None:
                    raise LedgerTamperedError(stream_key, ["corrupted_head"])
                if tip[0] < known_ver:
                    raise LedgerRollbackError(
                        stream_key, [f"rollback:known_v{known_ver}_got_v{tip[0]}"]
                    )
                self._remember_head(stream_key, tip)
                anchor_ok = self._verified_heads.get(stream_key) == (known_ver, known_hash)
                if anchor_ok:
                    self._remember_verified_head(stream_key, tip)
                return tip[0] + 1, tip[1], anchor_ok

        if latest is None or head is None:
            return 1, None, True
        ver, eh = head
        head_allows_reset = (
            latest.allow_chain_reset
            if isinstance(latest, StoredLedgerEntry)
            else bool(latest.get("allow_chain_reset") is True)
        )
        checked = await verify_chain(
            [latest],
            key_resolver=self._key_resolver,
            expected_start_version=ver,
            expected_app_id=self.app_id,
            expected_ledger_id=self.ledger_id,
            expected_stream_key=stream_key,
            allowed_key_ids=self._allowed_key_ids,
            allow_chain_reset=(self._can_reset_chain or head_allows_reset),
        )
        reasons = list(checked[0].tamper_reasons)
        if ver > 1 and not (
            (self._can_reset_chain or head_allows_reset)
            and checked[0].doc.get("allow_chain_reset") is True
        ):
            ph = checked[0].doc.get("prev_hash")
            if not isinstance(ph, str) or not ph:
                reasons.append("prev_hash_mismatch")
        if reasons:
            raise LedgerTamperedError(stream_key, [f"v{ver}:{r}" for r in reasons])
        return ver + 1, eh, (self._verified_heads.get(stream_key) == (ver, eh))

    def validate_payload(self, payload: Any) -> tuple[Any, dict[str, Any]]:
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
    ) -> LedgerEntry[TPayload]:
        doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw
        raw_sv = _validate_schema_version_int(
            doc["schema_version"] if "schema_version" in doc else 0
        )
        raw_payload = validated_payload if validated_payload is not None else doc["payload"]
        if self._schema_table is not None:
            model_cls = resolve_schema_for_version(self._schema_table, raw_sv)
            if model_cls is None:
                raise ValueError(f"No schema registered for schema_version {raw_sv}")
            if not isinstance(raw_payload, model_cls):
                raw_payload = model_cls.model_validate(raw_payload)
        return LedgerEntry(
            app_id=doc.get("app_id", self.app_id),
            ledger_id=doc.get("ledger_id", self.ledger_id),
            ledger_module_version=doc.get("ledger_module_version", self.ledger_module_version),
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

    def _doc_to_entry_or_raw(self, raw: StoredEntry) -> LedgerEntry[TPayload] | dict[str, Any]:
        try:
            return self._doc_to_entry(raw)
        except (ValidationError, KeyError, TypeError, ValueError):
            return raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw

    def _build_event(self, raw: StoredEntry) -> LedgerEntryAppendedEvent:
        doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw
        ts_iso = normalize_timestamp(doc["timestamp"])
        entry_data = LedgerEntryData(
            app_id=doc.get("app_id", self.app_id),
            ledger_id=doc.get("ledger_id", self.ledger_id),
            ledger_module_version=doc.get("ledger_module_version", self.ledger_module_version),
            stream_key=doc["stream_key"],
            version=int(doc["version"]),
            schema_version=doc["schema_version"] if "schema_version" in doc else 0,
            allow_chain_reset=bool(doc.get("allow_chain_reset") is True),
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
        self._notify_async_activity()
        await self._ensure_ledger_policy()
        latest = await self.get_latest(stream_key)
        if latest is None:
            return None
        snap = await self._sign_snapshot(latest.stream_key, latest.version, latest.entry_hash)
        await self._storage.put_snapshot(self.ledger_id, snap)
        return snap

    async def retry_unpublished(
        self,
        *,
        batch_size: int = 200,
        stream_keys: Sequence[str] | None = None,
        stream_batch_size: int = 50,
        publish_concurrency: int = 16,
        lease_ttl: float | None = None,
        use_lease: bool = True,
    ) -> int:
        self._notify_async_activity()
        await self._ensure_ledger_policy()
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        if stream_batch_size < 1:
            raise ValueError("stream_batch_size must be >= 1")
        if publish_concurrency < 1:
            raise ValueError("publish_concurrency must be >= 1")
        if lease_ttl is not None and (not math.isfinite(lease_ttl) or lease_ttl <= 0):
            raise ValueError("lease_ttl must be finite and > 0 (or None)")
        effective_ttl = (
            (self._outbox_lease_ttl if lease_ttl is None else lease_ttl) if use_lease else None
        )
        supports_filter = bool(getattr(self._storage, "supports_stream_filter", False))
        mark_batch_fn = getattr(self._storage, "mark_published_batch", None)
        lease_fn = (
            getattr(self._storage, "try_acquire_stream_lease", None)
            if effective_ttl is not None
            else None
        )
        allowed_streams = (
            set(stream_keys) if stream_keys is not None and not supports_filter else None
        )
        self._last_retry_had_failures = False
        retried = 0
        failed_streams: set[str] = set()
        unleased_streams: set[str] = set()
        unusable: set[tuple[str, Any]] = set()
        sem = asyncio.Semaphore(publish_concurrency)

        async def _flush_marks(sk: str, vers: list[int]) -> int:
            try:
                if callable(mark_batch_fn):
                    await mark_batch_fn(self.ledger_id, sk, vers)
                else:
                    for v in vers:
                        await self._storage.mark_published(self.ledger_id, sk, v)
                return len(vers)
            except Exception as exc:
                self._last_retry_had_failures = True
                failed_streams.add(sk)
                logger.warning("Failed marking published for %s %s: %s", sk, vers, exc)
                return 0

        async def _publish_one(sk: str, ver: int, raw_entry: Any) -> tuple[str, int, bool]:
            async with sem:
                try:
                    event = self._build_event(raw_entry)
                    await self._publisher.publish(self.topic_name, event)
                    return sk, ver, True
                except Exception as exc:
                    logger.warning("Retry publish failed for %s v%s: %s", sk, ver, exc)
                    return sk, ver, False

        while True:
            prev_unusable = len(unusable)
            excluded = failed_streams | unleased_streams
            prev_excluded = len(excluded)
            if supports_filter:
                q_streams = (
                    [s for s in sorted(set(stream_keys)) if s not in excluded]
                    if stream_keys is not None
                    else None
                )
                if stream_keys is not None and not q_streams:
                    break
                query_limit = batch_size
                docs = await self._storage.list_unpublished(
                    self.ledger_id,
                    limit=query_limit,
                    stream_keys=q_streams,
                    exclude_streams=excluded or None,
                )
            else:
                query_limit = batch_size + len(unusable)
                docs = await self._storage.list_unpublished(self.ledger_id, limit=query_limit)
            if not docs:
                break

            by_stream: dict[str, list[tuple[int, Any]]] = defaultdict(list)
            for raw in docs:
                doc = raw.model_dump(mode="json") if isinstance(raw, StoredLedgerEntry) else raw
                sk = str(doc.get("stream_key", ""))
                raw_ver = doc.get("version")
                ver_key: Any = (
                    raw_ver
                    if isinstance(raw_ver, int) and not isinstance(raw_ver, bool)
                    else f"corrupt:{raw_ver!r}"
                )
                key = (sk, ver_key)
                if allowed_streams is not None and sk not in allowed_streams:
                    unusable.add(key)
                    continue
                if sk in excluded or key in unusable:
                    unusable.add(key)
                    continue
                if not isinstance(ver_key, int) or ver_key < 1:
                    self._last_retry_had_failures = True
                    failed_streams.add(sk)
                    unusable.add(key)
                    logger.warning("Retry publish failed for %s v%s: invalid version", sk, raw_ver)
                    continue
                by_stream[sk].append((ver_key, raw))

            active_queues: dict[str, list[tuple[int, Any]]] = {}
            if callable(lease_fn):

                async def _acquire(
                    sk: str, items: list[tuple[int, Any]]
                ) -> tuple[str, list[tuple[int, Any]], bool]:
                    ok = await lease_fn(
                        self.ledger_id, sk, self._worker_id, ttl_seconds=effective_ttl
                    )
                    return sk, items, bool(ok)

                for sk, items, ok in await asyncio.gather(
                    *(_acquire(sk, items) for sk, items in by_stream.items())
                ):
                    if ok:
                        active_queues[sk] = sorted(items, key=lambda x: x[0])
                    else:
                        unleased_streams.add(sk)
                        unusable.update((sk, v) for v, _ in items)
            else:
                for sk, items in by_stream.items():
                    active_queues[sk] = sorted(items, key=lambda x: x[0])

            pending_marks: dict[str, list[int]] = defaultdict(list)
            batch_published = 0
            while active_queues:
                wave = [(sk, q.pop(0)) for sk, q in active_queues.items()]
                wave_results = await asyncio.gather(
                    *(_publish_one(sk, ver, raw_entry) for sk, (ver, raw_entry) in wave)
                )
                flush_tasks: list[Any] = []
                for sk, ver, ok in wave_results:
                    if not ok:
                        self._last_retry_had_failures = True
                        failed_streams.add(sk)
                        unusable.add((sk, ver))
                        rem_q = active_queues.pop(sk)
                        unusable.update((sk, v) for v, _ in rem_q)
                        if pending_marks[sk]:
                            flush_tasks.append(_flush_marks(sk, pending_marks.pop(sk)))
                        continue
                    pending_marks[sk].append(ver)
                    if len(pending_marks[sk]) >= stream_batch_size:
                        flush_tasks.append(_flush_marks(sk, pending_marks.pop(sk)))
                    if not active_queues[sk]:
                        active_queues.pop(sk)
                if flush_tasks:
                    batch_published += sum(await asyncio.gather(*flush_tasks))

            remaining_flushes = [(sk, vers) for sk, vers in pending_marks.items() if vers]
            if remaining_flushes:
                batch_published += sum(
                    await asyncio.gather(
                        *(_flush_marks(sk, vers) for sk, vers in remaining_flushes)
                    )
                )
            retried += batch_published

            if len(docs) < query_limit:
                break
            if batch_published == 0 and (
                (len(failed_streams) + len(unleased_streams) == prev_excluded)
                if supports_filter
                else (len(unusable) == prev_unusable)
            ):
                break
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
        self._notify_async_activity()
        await self._ensure_ledger_policy()
        # Taken before reading storage: entries signed earlier than this must be visible.
        attested_at = utc_now_iso()
        batch_id = uuid.uuid4().hex
        heads: list[StreamHead] = []
        for stream_key in await self._storage.list_stream_keys(self.ledger_id):
            raw = await self._storage.get_latest(self.ledger_id, stream_key)
            try:
                head = self._head_of(raw)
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
            elif "invalid_entry_envelope" not in item.tamper_reasons:
                all_reasons.append(
                    f"v{self._entry_version_label(item.entry)}:invalid_entry_envelope"
                )
        if all_reasons:
            raise LedgerTamperedError(stream_key, all_reasons)
        return entries

    def _find_chain_reset_tail(
        self, docs: list[StoredEntry], *, min_version: int = 2
    ) -> tuple[list[StoredEntry], int] | None:
        for idx in range(len(docs) - 1, -1, -1):
            raw = docs[idx]
            ver = raw.version if isinstance(raw, StoredLedgerEntry) else raw.get("version")
            prev = raw.prev_hash if isinstance(raw, StoredLedgerEntry) else raw.get("prev_hash")
            acr = (
                raw.allow_chain_reset
                if isinstance(raw, StoredLedgerEntry)
                else raw.get("allow_chain_reset")
            )
            if (
                isinstance(ver, int)
                and not isinstance(ver, bool)
                and ver >= min_version
                and prev is None
                and acr is True
            ):
                return docs[idx:], ver
        return None

    async def get_latest(self, stream_key: str) -> LedgerEntry[TPayload] | None:
        """Safe read: verifies from v1 once (or signed snapshot anchor), then incrementally."""
        self._notify_async_activity()
        await self._ensure_ledger_policy()
        stream_clean = self._clean_stream_key(stream_key)
        for attempt in range(4):
            known_before = self._known_heads.get(stream_clean)
            anchor = self._verified_heads.get(stream_clean)
            snap_target: StreamHeadRef | None = None
            if anchor is None:
                snap = await self._storage.get_latest_snapshot(self.ledger_id, stream_clean)
                if snap is not None:
                    snap_check = await verify_stream_snapshot(
                        snap,
                        key_resolver=self._key_resolver,
                        expected_app_id=self.app_id,
                        expected_ledger_id=self.ledger_id,
                        expected_stream_key=stream_clean,
                        allowed_key_ids=self._allowed_key_ids,
                    )
                    if not snap_check.is_valid:
                        raise LedgerTamperedError(
                            stream_clean, [f"snapshot:{r}" for r in snap_check.tamper_reasons]
                        )
                    snap_anchor = (snap.snapshot.version, snap.snapshot.entry_hash)
                    snap_target = snap_anchor
                    if known_before is None:
                        self._remember_head(stream_clean, snap_anchor)
                        anchor = snap_anchor
                    elif snap_anchor[0] == known_before[0] and snap_anchor[1] != known_before[1]:
                        raise LedgerRollbackError(
                            stream_clean, [f"fork:known_v{known_before[0]}_hash_changed"]
                        )
                    elif snap_anchor[0] > known_before[0]:
                        anchor = known_before
                    else:
                        anchor = snap_anchor
            entries: list[LedgerEntry[TPayload]] | None = None
            if anchor is not None:
                anchor_ver, anchor_hash = anchor
                tail_docs = await self._storage.get_history(
                    self.ledger_id, stream_clean, min_version=anchor_ver
                )
                if tail_docs:
                    entries = await self._verify_incremental_tail(
                        stream_clean,
                        tail_docs,
                        anchor_version=anchor_ver,
                        anchor_hash=anchor_hash,
                    )
                elif attempt < 3:
                    await self._guard_head(stream_clean, None)
                    continue

            if entries is None:
                raw_docs = await self._storage.get_history(self.ledger_id, stream_clean)
                if not raw_docs:
                    if attempt < 3 and stream_clean in self._known_heads:
                        await self._guard_head(stream_clean, None)
                        continue
                    await self._guard_head(stream_clean, None)
                    return None
                reset_tail = self._find_chain_reset_tail(raw_docs, min_version=2)
                target_docs, start_ver = reset_tail if reset_tail is not None else (raw_docs, 1)
                verified = self._wrap_verified_docs(
                    await self._verify_docs(
                        stream_clean, target_docs, expected_start_version=start_ver
                    )
                )
                entries = self._collect_verified_entries(stream_clean, verified)

            if snap_target is not None:
                if not entries or entries[-1].version < snap_target[0]:
                    got_v = entries[-1].version if entries else "empty"
                    raise LedgerRollbackError(
                        stream_clean, [f"rollback:known_v{snap_target[0]}_got_v{got_v}"]
                    )
                at_snap = next((e for e in entries if e.version == snap_target[0]), None)
                if at_snap is not None and at_snap.entry_hash != snap_target[1]:
                    raise LedgerRollbackError(
                        stream_clean, [f"fork:known_v{snap_target[0]}_hash_changed"]
                    )

            if await self._finish_verified_read(
                stream_clean, entries, known_before, attempt=attempt
            ):
                return entries[-1]
        return None  # pragma: no cover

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
        reset_tail = self._find_chain_reset_tail(tail_docs, min_version=min_reset)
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
        if verified_tail:
            first = verified_tail[0].entry
            first_hash = (
                first.entry_hash if isinstance(first, LedgerEntry) else first.get("entry_hash")
            )
            if first_hash != anchor_hash:
                raise LedgerRollbackError(
                    stream_key, [f"fork:known_v{anchor_version}_hash_changed"]
                )
        return self._collect_verified_entries(stream_key, verified_tail)

    async def get_latest_unverified(
        self, stream_key: str
    ) -> LedgerEntry[TPayload] | dict[str, Any] | None:
        """Unsafe fast read: returns latest stored entry without verifying chain integrity."""
        self._notify_async_activity()
        stream_clean = self._clean_stream_key(stream_key)
        raw = await self._storage.get_latest(self.ledger_id, stream_clean)
        return None if raw is None else self._doc_to_entry_or_raw(raw)

    async def get_history(self, stream_key: str) -> list[LedgerEntry[TPayload]]:
        """Safe read: verifies the full stream chain and raises LedgerTamperedError if invalid."""
        self._notify_async_activity()
        await self._ensure_ledger_policy()
        stream_clean = self._clean_stream_key(stream_key)
        for attempt in range(4):
            known_before = self._known_heads.get(stream_clean)
            verified = await self._read_verified_stream(stream_clean)
            if not verified:
                if attempt < 3 and stream_clean in self._known_heads:
                    await self._guard_head(stream_clean, None)
                    continue
                await self._guard_head(stream_clean, None)
                return []
            entries = self._collect_verified_entries(stream_clean, verified)
            if await self._finish_verified_read(
                stream_clean, entries, known_before, attempt=attempt
            ):
                return entries
        return []  # pragma: no cover

    async def get_history_unverified(
        self, stream_key: str
    ) -> list[LedgerEntry[TPayload] | dict[str, Any]]:
        """Unsafe fast read: returns stored stream history without verifying chain integrity."""
        self._notify_async_activity()
        stream_clean = self._clean_stream_key(stream_key)
        docs = await self._storage.get_history(self.ledger_id, stream_clean)
        return [self._doc_to_entry_or_raw(raw) for raw in docs]

    async def _get_history_page(
        self, stream_clean: str, *, start_ver: int, page_size: int
    ) -> list[StoredEntry]:
        return await self._storage.get_history(
            self.ledger_id,
            stream_clean,
            min_version=start_ver,
            max_version=start_ver + page_size - 1,
            limit=page_size,
        )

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
        self._notify_async_activity()
        await self._ensure_ledger_policy()
        stream_clean = self._clean_stream_key(stream_key)
        cursor_ver = min_version
        expected_prev_hash: str | None = None
        seen_any = False
        known = self._known_heads.get(stream_clean)
        if known is not None and min_version > known[0]:
            tail_anchor = await self._fetch_from_known(stream_clean, known[0])
            if not tail_anchor:
                raise LedgerRollbackError(stream_clean, [f"rollback:known_v{known[0]}_got_empty"])
            try:
                if self._head_of(tail_anchor[0]) != known:
                    raise LedgerRollbackError(
                        stream_clean, [f"fork:known_v{known[0]}_hash_changed"]
                    )
                prefix_docs = [
                    d
                    for d in tail_anchor
                    if (h := self._head_of(d)) is not None and h[0] < min_version
                ]
            except (KeyError, TypeError, ValueError) as exc:
                raise LedgerTamperedError(stream_clean, ["corrupted_head"]) from exc
            if prefix_docs:
                verified_pre = self._collect_verified_entries(
                    stream_clean,
                    self._wrap_verified_docs(
                        await self._verify_docs(
                            stream_clean, prefix_docs, expected_start_version=known[0]
                        )
                    ),
                )
                expected_prev_hash = verified_pre[-1].entry_hash

        while True:
            page_docs = await self._get_history_page(
                stream_clean, start_ver=cursor_ver, page_size=page_size
            )
            if page_docs:
                verified = self._wrap_verified_docs(
                    await self._verify_docs(
                        stream_clean, page_docs, expected_start_version=cursor_ver
                    )
                )
                entries = self._collect_verified_entries(stream_clean, verified)
                first = entries[0]
                first_is_reset = (
                    first.allow_chain_reset and first.version > 1 and first.prev_hash is None
                )
                if not first_is_reset:
                    if expected_prev_hash is not None and first.prev_hash != expected_prev_hash:
                        raise LedgerTamperedError(
                            stream_clean, [f"v{first.version}:prev_hash_mismatch"]
                        )
                    if not seen_any and min_version > 1 and not first.prev_hash:
                        raise LedgerTamperedError(
                            stream_clean, [f"v{first.version}:prev_hash_mismatch"]
                        )
                if known is not None:
                    for entry in entries:
                        if entry.version == known[0] and entry.entry_hash != known[1]:
                            raise LedgerRollbackError(
                                stream_clean, [f"fork:known_v{known[0]}_hash_changed"]
                            )
                for entry in entries:
                    yield entry
                seen_any = True
                expected_prev_hash = entries[-1].entry_hash
                cursor_ver = entries[-1].version + 1
            if len(page_docs) < page_size:
                latest_raw = await self._storage.get_latest(self.ledger_id, stream_clean)
                if latest_raw is not None:
                    try:
                        tip = self._head_of(latest_raw)
                    except (KeyError, TypeError, ValueError) as exc:
                        raise LedgerTamperedError(stream_clean, ["corrupted_head"]) from exc
                    if tip is not None and tip[0] >= cursor_ver:
                        raise LedgerTamperedError(
                            stream_clean,
                            [f"v{tip[0]}:version_gap:expected_{cursor_ver}_got_{tip[0]}"],
                        )
                break

        if not seen_any:
            await self._guard_head(stream_clean, None)
        else:
            last_head = (cursor_ver - 1, expected_prev_hash or "")
            await self._guard_head(stream_clean, last_head)
            if min_version == 1:
                self._remember_head(stream_clean, last_head)
                self._remember_verified_head(stream_clean, last_head)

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
        self._notify_async_activity()
        await self._ensure_ledger_policy()
        stream_clean = self._clean_stream_key(stream_key)
        cursor_ver = min_version
        while True:
            page_docs = await self._get_history_page(
                stream_clean, start_ver=cursor_ver, page_size=page_size
            )
            if not page_docs:
                break
            last_ver: int | None = None
            for raw in page_docs:
                item = self._doc_to_entry_or_raw(raw)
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
            schema=self._schema_pairs,
            expected_start_version=expected_start_version,
            expected_app_id=self.app_id,
            expected_ledger_id=self.ledger_id,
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
                entry: LedgerEntry[TPayload] | dict[str, Any] = self._doc_to_entry(doc)
            except (ValidationError, KeyError, TypeError, ValueError):
                entry = doc
                entry_status = "tampered"
                if "invalid_entry_envelope" not in reasons:
                    reasons.append("invalid_entry_envelope")
            out.append(
                VerifiedLedgerEntry(entry=entry, status=entry_status, tamper_reasons=reasons)
            )
        return out

    async def _read_verified_stream(self, stream_clean: str) -> list[VerifiedLedgerEntry[TPayload]]:
        docs = await self._storage.get_history(self.ledger_id, stream_clean)
        if not docs:
            return []
        return self._wrap_verified_docs(await self._verify_docs(stream_clean, docs))

    async def verify_stream(self, stream_key: str) -> list[VerifiedLedgerEntry[TPayload]]:
        self._notify_async_activity()
        await self._ensure_ledger_policy()
        stream_clean = self._clean_stream_key(stream_key)
        out = await self._read_verified_stream(stream_clean)
        known = self._known_heads.get(stream_clean)
        if not out or known is None:
            return out
        known_ver, known_hash = known
        for item in out:
            eh = (
                item.entry.entry_hash
                if isinstance(item.entry, LedgerEntry)
                else item.entry.get("entry_hash")
            )
            if self._entry_version_label(item.entry) == known_ver and eh != known_hash:
                item.tamper_reasons.append(f"fork:known_v{known_ver}_hash_changed")
                item.status = "tampered"
        last_ver = self._entry_version_label(out[-1].entry)
        if not isinstance(last_ver, int) or isinstance(last_ver, bool) or last_ver < known_ver:
            ver_label = last_ver if isinstance(last_ver, int) else "unknown"
            out[-1].tamper_reasons.append(f"rollback:known_v{known_ver}_got_v{ver_label}")
            out[-1].status = "tampered"
        return out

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
            if status == "valid":
                status = "tampered"
                reasons.append(f"v{latest_version}:invalid_entry_envelope")
            raw_sv = doc["schema_version"] if "schema_version" in doc else 0
            schema_version = (
                raw_sv
                if isinstance(raw_sv, int)
                and not isinstance(raw_sv, bool)
                and 0 <= raw_sv <= MAX_SCHEMA_VERSION
                else None
            )
            return StreamSummary(
                stream_key=stream_key,
                latest_version=latest_version,
                schema_version=schema_version,
                payload=doc.get("payload"),
                actor=v if isinstance(v := doc.get("actor"), str) else None,
                timestamp=parsed_ts,
                key_id=v if isinstance(v := doc.get("key_id"), str) else None,
                algorithm=v if isinstance(v := doc.get("algorithm"), str) else None,
                status=status,
                tamper_reasons=reasons,
            )

    async def list_streams(self) -> list[StreamSummary[TPayload]]:
        self._notify_async_activity()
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
        self._notify_async_activity()
        await self._ensure_ledger_policy()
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
