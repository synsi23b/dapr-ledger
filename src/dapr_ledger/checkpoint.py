from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import os
import sys
import threading
import time
import uuid
from collections.abc import AsyncIterator, Callable, Iterable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from pydantic import ValidationError

from dapr_ledger.errors import (
    BlobAlreadyExistsError,
    KeyResolutionTransientError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.jcs import canonicalize
from dapr_ledger.models import (
    AllowlistConfig,
    CheckpointRecord,
    HeadAttestationEvent,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    MetricsSummary,
    SecurityIncident,
    StreamCursor,
    StreamCursorPage,
    StreamHead,
    validate_identifier,
)
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import CheckpointStorage
from dapr_ledger.verification import (
    normalize_timestamp,
    utc_now_iso,
    verify_entry,
    verify_head_attestation,
)
from dapr_ledger.version import __version__

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ProcessResult:
    action: Literal["SUCCESS", "RETRY", "DROP"]
    detail: str
    incident: SecurityIncident | None = None


def _stat_fingerprint(path: Path) -> tuple[int, int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _parse_reload_interval(raw: str | None) -> float | None:
    if raw is None:
        return None
    clean = raw.strip().lower()
    if not clean:
        return None
    if clean in ("none", "off", "disabled"):
        return None
    val = float(clean)
    if not math.isfinite(val) or val < 0:
        raise ValueError(f"Reload interval must be >= 0 or 'none', got {raw!r}")
    return val


class AllowlistPolicy:
    """Enforces app_id -> (ledgers + key_ids) authorization and optional start version pins."""

    def __init__(
        self,
        config: AllowlistConfig,
        *,
        source_path: Path | str | None = None,
        reload_interval_seconds: float | None = None,
        strict: bool = True,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if reload_interval_seconds is not None and (
            not math.isfinite(reload_interval_seconds) or reload_interval_seconds < 0
        ):
            raise ValueError("reload_interval_seconds must be finite and >= 0 or None")
        self._config = config
        self._source_path = Path(source_path) if source_path is not None else None
        self._reload_interval_seconds = reload_interval_seconds
        self._strict = strict
        self._clock = clock
        self._lock = threading.RLock()
        self._last_checked: float | None = clock() if self._source_path is not None else None
        self._last_stat: tuple[int, int, int] | None = (
            _stat_fingerprint(self._source_path) if self._source_path is not None else None
        )

    @property
    def config(self) -> AllowlistConfig:
        with self._lock:
            return self._config

    @config.setter
    def config(self, value: AllowlistConfig) -> None:
        with self._lock:
            self._config = value

    def reload(self, *, force: bool = False) -> bool:
        """Reload allowlist JSON from disk if changed, failing closed to last known-good."""
        if self._source_path is None:
            return False
        with self._lock:
            now = self._clock()
            if (
                not force
                and self._reload_interval_seconds is not None
                and self._last_checked is not None
                and (now - self._last_checked) < self._reload_interval_seconds
            ):
                return False
            self._last_checked = now
            fp = _stat_fingerprint(self._source_path)
            if fp is None:
                logger.warning(
                    "Allowlist file unavailable at %s; keeping last known-good policy",
                    self._source_path,
                )
                return False
            if not force and fp == self._last_stat:
                return False
            try:
                data = json.loads(self._source_path.read_text(encoding="utf-8"))
                cfg = AllowlistConfig.model_validate(data)
                if self._strict and cfg.allow_all_local and not cfg.apps:
                    raise ValueError("allow_all_local without apps rejected in strict mode")
            except (OSError, ValueError, ValidationError) as exc:
                logger.warning(
                    "Failed reloading allowlist from %s; keeping last known-good policy: %s",
                    self._source_path,
                    exc,
                )
                return False
            self._config = cfg
            self._last_stat = fp
            return True

    def _maybe_reload(self) -> None:
        if self._source_path is not None and self._reload_interval_seconds is not None:
            self.reload(force=False)

    def is_authorized(self, app_id: str, ledger_id: str, key_id: str) -> tuple[bool, str | None]:
        self._maybe_reload()
        cfg = self.config
        if cfg.allow_all_local and not cfg.apps:
            return True, None
        entry = cfg.apps.get(app_id)
        if entry is None:
            return False, f"unauthorized_app_id:{app_id}"
        if ledger_id not in entry.ledgers:
            return False, f"unauthorized_ledger_id:{app_id}/{ledger_id}"
        if key_id not in entry.key_ids:
            return False, f"unauthorized_key_id:{_cap_str(key_id) or ''}"
        return True, None

    def expected_start_version(self, app_id: str, ledger_id: str, stream_key: str) -> int | None:
        self._maybe_reload()
        pins = self.config.expected_start_versions
        for candidate in (
            f"{app_id}/{ledger_id}/{stream_key}",
            f"{app_id}/{ledger_id}/*",
            f"{app_id}/*/*",
            "*/*/*",
        ):
            if candidate in pins:
                pin = pins[candidate]
                return None if pin == "any" else pin
        return 1

    @staticmethod
    def _load_allowlist_from_env(
        environ: Mapping[str, str] | None = None,
    ) -> AllowlistConfig | None:
        cfg, _ = AllowlistPolicy._load_allowlist_source(environ)
        return cfg

    @staticmethod
    def _load_allowlist_source(
        environ: Mapping[str, str] | None = None,
    ) -> tuple[AllowlistConfig | None, Path | None]:
        env = os.environ if environ is None else environ
        raw_json = env.get("ALLOWLIST_JSON", "").strip()
        raw_path = env.get("ALLOWLIST_PATH", "").strip()

        if raw_json:
            return AllowlistConfig.model_validate_json(raw_json), None
        if raw_path:
            path = Path(raw_path)
            data = json.loads(path.read_text(encoding="utf-8"))
            return AllowlistConfig.model_validate(data), path
        return None, None

    @classmethod
    def _resolve_reload_args(
        cls,
        environ: Mapping[str, str] | None,
        reload_interval_seconds: float | None,
        clock: Callable[[], float],
    ) -> dict[str, Any]:
        env = os.environ if environ is None else environ
        raw_interval = env.get("ALLOWLIST_RELOAD_INTERVAL_SECONDS")
        interval = (
            _parse_reload_interval(raw_interval)
            if raw_interval is not None and raw_interval.strip()
            else reload_interval_seconds
        )
        return {"reload_interval_seconds": interval, "clock": clock}

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        reload_interval_seconds: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> AllowlistPolicy:
        """Build AllowlistPolicy from env, requiring ALLOWLIST_JSON or ALLOWLIST_PATH."""
        cfg, source_path = cls._load_allowlist_source(environ)
        if cfg is None:
            raise ValueError(
                "ALLOWLIST_JSON or ALLOWLIST_PATH is required "
                "(use AllowlistPolicy.from_env_insecure_dev() for local development)"
            )
        if cfg.allow_all_local and not cfg.apps:
            raise ValueError(
                "allow_all_local without apps accepts any producer; "
                "use AllowlistPolicy.from_env_insecure_dev() for local development"
            )
        extra = (
            cls._resolve_reload_args(environ, reload_interval_seconds, clock)
            if source_path is not None
            else {}
        )
        return cls(cfg, source_path=source_path, strict=True, **extra)

    @classmethod
    def from_env_insecure_dev(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        reload_interval_seconds: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> AllowlistPolicy:
        """Build AllowlistPolicy from env, accepting ANY producer if no allowlist is set.

        Local development only: any key the resolver knows may then sign for any app_id.
        """
        cfg, source_path = cls._load_allowlist_source(environ)
        if cfg is None:
            logger.warning("No allowlist configured: accepting any producer (insecure dev mode)")
            cfg = AllowlistConfig(allow_all_local=True)
        extra = (
            cls._resolve_reload_args(environ, reload_interval_seconds, clock)
            if source_path is not None
            else {}
        )
        return cls(cfg, source_path=source_path, strict=False, **extra)


def _compute_checkpoint_hash(
    *,
    entry_hash: str,
    prev_checkpoint_hash: str | None,
    start_version: int,
    key_id: str,
    algorithm: str,
    signature: str,
) -> str:
    payload = {
        "format_version": 1,
        "entry_hash": entry_hash,
        "prev_checkpoint_hash": prev_checkpoint_hash,
        "start_version": start_version,
        "key_id": key_id,
        "algorithm": algorithm,
        "signature": signature,
    }
    return hashlib.sha256(canonicalize(payload)).hexdigest()


def _normalized_entry_dict(entry: LedgerEntryData) -> dict[str, Any]:
    dumped = entry.model_dump(mode="json")
    try:
        dumped["timestamp"] = normalize_timestamp(entry.timestamp)
    except (TypeError, ValueError):
        pass
    return dumped


def _safe_compute_checkpoint_hash(
    *,
    entry_hash: str,
    prev_checkpoint_hash: str | None,
    start_version: int,
    key_id: str,
    algorithm: str,
    signature: str,
) -> str | None:
    try:
        return _compute_checkpoint_hash(
            entry_hash=entry_hash,
            prev_checkpoint_hash=prev_checkpoint_hash,
            start_version=start_version,
            key_id=key_id,
            algorithm=algorithm,
            signature=signature,
        )
    except (TypeError, ValueError, RecursionError):
        return None


def _records_equivalent(a: CheckpointRecord, b: CheckpointRecord) -> bool:
    if a.entry_hash != b.entry_hash or a.key_id != b.key_id or a.algorithm != b.algorithm:
        return False
    try:
        return canonicalize(_normalized_entry_dict(a.entry)) == canonicalize(
            _normalized_entry_dict(b.entry)
        )
    except (TypeError, ValueError, RecursionError):
        return False


def _entries_equivalent(existing: CheckpointRecord, incoming: LedgerEntryAppendedEvent) -> bool:
    """Same signed entry content. Signature bytes are ignored on purpose: ECDSA signatures are
    malleable ((r, s) and (r, n - s) are both valid), and the incoming one is already verified."""
    return (
        existing.entry_hash == incoming.entry_hash
        and existing.key_id == incoming.key_id
        and existing.algorithm == incoming.algorithm
        and canonicalize(_normalized_entry_dict(existing.entry))
        == canonicalize(_normalized_entry_dict(incoming.entry))
    )


def _parse_utc(ts: str) -> datetime:
    return datetime.fromisoformat(normalize_timestamp(ts).replace("Z", "+00:00"))


_MAX_UNTRUSTED_RAW_BYTES = 4096
_MAX_INCIDENT_STR = 256
_MAX_INFLIGHT_ATTESTATION_CHUNKS = 64
_MAX_RAW_EVENT_DEPTH = 64


def _exceeds_depth(obj: Any, max_depth: int = _MAX_RAW_EVENT_DEPTH) -> bool:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, (dict, list, tuple)):
            if depth >= max_depth:
                return True
            vals = cur.values() if isinstance(cur, dict) else cur
            for v in vals:
                if isinstance(v, (dict, list, tuple)):
                    stack.append((v, depth + 1))
    return False


def _cap_str(val: Any, limit: int = _MAX_INCIDENT_STR) -> str | None:
    if not isinstance(val, str) or not val:
        return None
    clean = "".join("?" if (ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F) else c for c in val)
    return clean if len(clean) <= limit else f"{clean[:limit]}...[truncated]"


def _cap_raw_event(raw_event: dict[str, Any]) -> dict[str, Any]:
    """Bound what an unauthenticated sender can make us persist per incident."""
    try:
        encoded = json.dumps(raw_event, default=str, separators=(",", ":")).encode("utf-8")
    except (RecursionError, ValueError, TypeError):
        return {"truncated": True, "unserializable": True}
    if len(encoded) <= _MAX_UNTRUSTED_RAW_BYTES and not _exceeds_depth(raw_event):
        return raw_event
    return {
        "truncated": True,
        "size_bytes": len(encoded),
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "prefix": encoded[:_MAX_UNTRUSTED_RAW_BYTES].decode("utf-8", errors="replace"),
    }


@dataclass
class _StreamLock:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    users: int = 0


@dataclass
class _GapState:
    expected_version: int
    first_seen: float
    incident_recorded: bool = False


def _incident_metric_reason(reason: str) -> str:
    return reason.split(":", 1)[0] or "unknown"


def _resolve_otel_meter(meter: Any) -> Any:
    if meter is not None:
        return meter
    if "opentelemetry" not in sys.modules:
        return None
    try:
        from opentelemetry import metrics

        return metrics.get_meter("dapr_ledger.checkpoint", __version__)
    except Exception:
        return None


class CheckpointReceiver:
    """Framework-agnostic WORM Checkpoint Receiver verifying LedgerEntryAppended events."""

    def __init__(
        self,
        *,
        storage: CheckpointStorage,
        key_resolver: KeyResolver,
        policy: AllowlistPolicy,
        attestation_clock_skew_seconds: float = 60.0,
        gap_timeout_seconds: float | None = 60.0,
        clock: Callable[[], float] = time.monotonic,
        meter: Any = None,
    ) -> None:
        """`attestation_clock_skew_seconds` must exceed producer clock skew plus the time
        between taking an entry timestamp and committing the entry (includes signing)."""
        if attestation_clock_skew_seconds < 0:
            raise ValueError("attestation_clock_skew_seconds must be >= 0")
        if gap_timeout_seconds is not None and gap_timeout_seconds <= 0:
            raise ValueError("gap_timeout_seconds must be > 0 or None")
        self._storage = storage
        self._key_resolver = key_resolver
        self._policy = policy
        self._attestation_skew = timedelta(seconds=attestation_clock_skew_seconds)
        self._gap_timeout_seconds = gap_timeout_seconds
        self._clock = clock
        self._meter = meter
        self._otel_counters: dict[str, Any] = {}
        self._stream_locks: dict[tuple[str, str, str], _StreamLock] = {}
        self._gap_states: dict[tuple[str, str, str], _GapState] = {}
        self._attestation_chunks: dict[tuple[str, str, str, str, int], dict[int, set[str]]] = {}
        self._checkpoints_written = 0
        self._duplicates_accepted = 0
        self._gaps_deferred = 0
        self._gap_timeouts = 0
        self._incidents_recorded = 0
        self._last_accepted_at: str | None = None
        self._attestations_verified = 0
        self._last_attestation_at: str | None = None

    def _emit_counter(
        self, name: str, amount: int = 1, attributes: dict[str, Any] | None = None
    ) -> None:
        meter = _resolve_otel_meter(self._meter)
        if meter is None:
            return
        try:
            counter = self._otel_counters.get(name)
            if counter is None:
                counter = meter.create_counter(name)
                self._otel_counters[name] = counter
            if attributes:
                counter.add(amount, attributes=attributes)
            else:
                counter.add(amount)
        except Exception:
            return

    @asynccontextmanager
    async def _acquire_stream_lock(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> AsyncIterator[None]:
        key = (app_id, ledger_id, stream_key)
        entry = self._stream_locks.get(key)
        if entry is None:
            entry = _StreamLock()
            self._stream_locks[key] = entry
        entry.users += 1
        try:
            async with entry.lock:
                yield
        finally:
            entry.users -= 1
            if entry.users == 0 and self._stream_locks.get(key) is entry:
                self._stream_locks.pop(key, None)

    async def _persist_halted_cursor(
        self,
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
        now = utc_now_iso()
        cur, cur_etag = cursor, etag
        for attempt in range(max_retries):
            if fetch_first or attempt > 0:
                cur, cur_etag = await self._storage.get_cursor(app_id, ledger_id, stream_key)
            if cur is not None and not fetch_first and cur.status == "halted":
                return cur, cur_etag
            halted = (
                StreamCursor(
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
                    updated_at=now,
                )
                if cur is None
                else cur.model_copy(
                    update={
                        "status": "halted",
                        "halted_reason": cur.halted_reason or reason,
                        "halted_at": cur.halted_at or halted_at,
                        "updated_at": now,
                    }
                )
            )
            try:
                await self._storage.put_cursor(halted, cur_etag)
                return halted, None
            except PreconditionFailedError:
                if attempt == max_retries - 1:
                    raise
        raise AssertionError("unreachable")  # pragma: no cover

    async def _record_incident(
        self,
        *,
        reason: str,
        raw_event: dict[str, Any],
        entry: LedgerEntryData | None = None,
        app_id: str | None = None,
        ledger_id: str | None = None,
        stream_key: str | None = None,
        version: int | None = None,
        key_id: str | None = None,
        event_id: str | None = None,
        halt_stream: bool = True,
    ) -> SecurityIncident:
        """Record an incident. Only callers holding a validly signed event may halt a stream;
        non-halting incidents store a size-capped summary of the (untrusted) raw event."""
        now = utc_now_iso()
        safe_reason = _cap_str(reason, 490) or "unknown"
        halted = bool(halt_stream and entry is not None)
        incident = SecurityIncident(
            incident_id=uuid.uuid4().hex,
            detected_at=now,
            reason=safe_reason,
            app_id=entry.app_id if entry is not None else app_id,
            ledger_id=entry.ledger_id if entry is not None else ledger_id,
            stream_key=entry.stream_key if entry is not None else stream_key,
            version=entry.version if entry is not None else version,
            halted=halted,
            key_id=_cap_str(key_id),
            event_id=_cap_str(event_id),
            raw_event=(
                raw_event
                if halt_stream and not _exceeds_depth(raw_event)
                else _cap_raw_event(raw_event)
            ),
        )
        await self._storage.put_incident(incident)
        self._incidents_recorded += 1
        self._emit_counter(
            "dapr_ledger.incidents_recorded",
            attributes={"reason": _incident_metric_reason(safe_reason), "halted": halted},
        )
        logger.error(
            "Security incident recorded (%s): %s",
            incident.incident_id,
            safe_reason,
            extra={
                "event": "security_incident",
                "incident_id": incident.incident_id,
                "detected_at": incident.detected_at,
                "reason": safe_reason,
                "halt_stream": halted,
                "severity": "critical" if halted else "warning",
                "app_id": incident.app_id,
                "ledger_id": incident.ledger_id,
                "stream_key": incident.stream_key,
                "version": incident.version,
                "key_id": incident.key_id,
                "event_id": incident.event_id,
            },
        )

        if halt_stream and entry is not None:
            await self._persist_halted_cursor(
                entry.app_id,
                entry.ledger_id,
                entry.stream_key,
                start_version=entry.version,
                reason=safe_reason,
                halted_at=now,
            )
            self._gap_states.pop((entry.app_id, entry.ledger_id, entry.stream_key), None)
        return incident

    async def _maybe_record_gap_timeout(
        self,
        *,
        stream_id: tuple[str, str, str],
        expected_version: int,
        reason: str,
        raw_event: dict[str, Any],
        entry: LedgerEntryData | None = None,
        version: int | None = None,
        key_id: str | None = None,
        event_id: str | None = None,
    ) -> SecurityIncident | None:
        now = self._clock()
        state = self._gap_states.get(stream_id)
        if state is None or state.expected_version != expected_version:
            state = _GapState(expected_version=expected_version, first_seen=now)
            self._gap_states[stream_id] = state
        if (
            self._gap_timeout_seconds is None
            or state.incident_recorded
            or (now - state.first_seen) < self._gap_timeout_seconds
        ):
            return None
        incident = await self._record_incident(
            reason=reason,
            raw_event=raw_event,
            entry=entry,
            app_id=stream_id[0],
            ledger_id=stream_id[1],
            stream_key=stream_id[2],
            version=version,
            key_id=key_id,
            event_id=event_id,
            halt_stream=False,
        )
        state.incident_recorded = True
        self._gap_timeouts += 1
        self._emit_counter("dapr_ledger.gap_timeouts")
        return incident

    async def _defer_version_gap(
        self,
        *,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent,
        expected_version: int,
        detail: str,
    ) -> ProcessResult:
        self._gaps_deferred += 1
        self._emit_counter("dapr_ledger.gaps_deferred")
        entry = event.entry
        incident = await self._maybe_record_gap_timeout(
            stream_id=(entry.app_id, entry.ledger_id, entry.stream_key),
            expected_version=expected_version,
            reason=f"version_gap_timeout:expected_{expected_version}_got_{entry.version}",
            raw_event=raw_event,
            entry=entry,
            key_id=event.key_id,
            event_id=event.event_id,
        )
        return ProcessResult(action="RETRY", detail=detail, incident=incident)

    async def _drop_with_incident(
        self,
        *,
        reason: str,
        raw_event: dict[str, Any],
        entry: LedgerEntryData | None = None,
        key_id: str | None = None,
        event_id: str | None = None,
        halt_stream: bool = True,
    ) -> ProcessResult:
        incident = await self._record_incident(
            reason=reason,
            raw_event=raw_event,
            entry=entry,
            key_id=key_id,
            event_id=event_id,
            halt_stream=halt_stream,
        )
        return ProcessResult(action="DROP", detail=incident.reason, incident=incident)

    async def handle_event(self, payload: dict[str, Any]) -> ProcessResult:
        """Process a Dapr CloudEvent envelope or unwrapped event dict."""
        raw_event = payload.get("data", payload) if isinstance(payload, dict) else payload
        if not isinstance(raw_event, dict):
            try:
                return await self._drop_with_incident(
                    reason="invalid_event_payload",
                    raw_event={"raw": payload},
                    halt_stream=False,
                )
            except (
                StorageUnavailableError,
                PreconditionFailedError,
                KeyResolutionTransientError,
            ) as exc:
                return ProcessResult(action="RETRY", detail=str(exc))
        if raw_event.get("event_type") == "head_attestation":
            return await self.process_head_attestation(raw_event)
        return await self.process_raw_event(raw_event)

    async def process_raw_event(self, raw_event: dict[str, Any]) -> ProcessResult:
        """Process an unwrapped LedgerEntryAppendedEvent dict."""
        try:
            try:
                event = LedgerEntryAppendedEvent.model_validate(raw_event)
            except ValidationError as exc:
                return await self._drop_with_incident(
                    reason=f"invalid_event_schema:{exc.error_count()}",
                    raw_event=raw_event,
                    event_id=raw_event.get("event_id") if isinstance(raw_event, dict) else None,
                    halt_stream=False,
                )

            # Authenticate before touching stream state: nothing below may halt a stream
            # unless the event is validly signed by a key allowlisted for its app_id.
            reject = await self._authenticate_entry(event)
            if reject is not None:
                return await self._drop_with_incident(
                    reason=reject,
                    raw_event=raw_event,
                    entry=event.entry,
                    key_id=event.key_id,
                    event_id=event.event_id,
                    halt_stream=False,
                )

            entry = event.entry
            async with self._acquire_stream_lock(entry.app_id, entry.ledger_id, entry.stream_key):
                return await self._apply_state_machine(raw_event, event)
        except (
            StorageUnavailableError,
            PreconditionFailedError,
            KeyResolutionTransientError,
        ) as exc:
            return ProcessResult(action="RETRY", detail=str(exc))

    async def _authenticate_entry(self, event: LedgerEntryAppendedEvent) -> str | None:
        """Return a rejection reason, or None if the event is authentic and well-formed."""
        entry = event.entry
        if event.event_version != 1 or event.algorithm != "ES256":
            return "unsupported_event_version_or_algorithm"
        authorized, auth_reason = self._policy.is_authorized(
            entry.app_id, entry.ledger_id, event.key_id
        )
        if not authorized:
            return auth_reason or "unauthorized_producer"
        check = await verify_entry(
            entry,
            entry_hash=event.entry_hash,
            key_id=event.key_id,
            algorithm=event.algorithm,
            signature=event.signature,
            key_resolver=self._key_resolver,
        )
        if not check.is_valid:
            return check.tamper_reasons[0]
        if not entry.actor.strip() or not entry.notes.strip():
            return "missing_actor_or_notes"
        try:
            _parse_utc(entry.timestamp)
        except (TypeError, ValueError):
            return "invalid_timestamp"
        return None

    async def _scan_worm_tip(self, start_cp: CheckpointRecord) -> CheckpointRecord:
        e = start_cp.entry
        lo = e.version
        nxt = await self._storage.get_checkpoint(e.app_id, e.ledger_id, e.stream_key, lo + 1)
        if nxt is None:
            return start_cp
        tip, lo, step = nxt, lo + 1, 2
        while True:
            cand = await self._storage.get_checkpoint(
                e.app_id, e.ledger_id, e.stream_key, lo + step
            )
            if cand is None:
                hi = lo + step
                break
            tip, lo = cand, lo + step
            step *= 2
        while lo + 1 < hi:
            mid = (lo + hi) // 2
            cand = await self._storage.get_checkpoint(e.app_id, e.ledger_id, e.stream_key, mid)
            if cand is None:
                hi = mid
            else:
                tip, lo = cand, mid
        return tip

    async def _advance_cursor_to_checkpoint(
        self, tip: CheckpointRecord, etag: str | None = None
    ) -> tuple[StreamCursor | None, str | None]:
        restored = StreamCursor(
            app_id=tip.entry.app_id,
            ledger_id=tip.entry.ledger_id,
            stream_key=tip.entry.stream_key,
            start_version=tip.start_version,
            last_version=tip.entry.version,
            last_entry_hash=tip.entry_hash,
            last_checkpoint_hash=tip.checkpoint_hash,
            status="active",
            updated_at=utc_now_iso(),
        )
        try:
            await self._storage.put_cursor(restored, etag)
            self._gap_states.pop(
                (tip.entry.app_id, tip.entry.ledger_id, tip.entry.stream_key), None
            )
        except PreconditionFailedError:
            pass
        return await self._storage.get_cursor(
            tip.entry.app_id, tip.entry.ledger_id, tip.entry.stream_key
        )

    async def _fast_forward_stale_cursor(
        self, cursor: StreamCursor, etag: str | None
    ) -> tuple[StreamCursor, str | None]:
        nxt = await self._storage.get_checkpoint(
            cursor.app_id, cursor.ledger_id, cursor.stream_key, cursor.last_version + 1
        )
        if nxt is None:
            return cursor, etag
        tip = await self._scan_worm_tip(nxt)
        updated, new_etag = await self._advance_cursor_to_checkpoint(tip, etag)
        return (updated, new_etag) if updated is not None else (cursor, etag)

    async def _recover_cursor_if_worm_exists(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        *,
        probe_versions: Iterable[int],
        etag: str | None = None,
    ) -> tuple[StreamCursor | None, str | None]:
        for ver in sorted({v for v in probe_versions if v >= 1}, reverse=True):
            cp = await self._storage.get_checkpoint(app_id, ledger_id, stream_key, ver)
            if cp is not None:
                tip = await self._scan_worm_tip(cp)
                return await self._advance_cursor_to_checkpoint(tip, etag)
        latest_fn = getattr(self._storage, "get_latest_checkpoint", None)
        if callable(latest_fn):
            cp = await latest_fn(app_id, ledger_id, stream_key)
            if cp is not None:
                tip = await self._scan_worm_tip(cp)
                return await self._advance_cursor_to_checkpoint(tip, etag)
        return None, etag

    async def _verify_or_heal_cursor(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        cursor: StreamCursor,
        etag: str | None,
    ) -> tuple[StreamCursor | None, str | None, CheckpointRecord | None]:
        cp = (
            await self._storage.get_checkpoint(app_id, ledger_id, stream_key, cursor.last_version)
            if cursor.last_version >= 1
            else None
        )
        if cp is not None and (
            cp.start_version,
            cp.entry_hash,
            cp.checkpoint_hash,
        ) == (cursor.start_version, cursor.last_entry_hash, cursor.last_checkpoint_hash):
            return cursor, etag, cp
        healed, new_etag = await self._recover_cursor_if_worm_exists(
            app_id,
            ledger_id,
            stream_key,
            probe_versions=[1, cursor.start_version, cursor.last_version],
            etag=etag,
        )
        if healed is None:
            return None, new_etag, None
        tip = await self._storage.get_checkpoint(app_id, ledger_id, stream_key, healed.last_version)
        return healed, new_etag, tip

    async def _enforce_worm_halt(
        self,
        app_id: str,
        ledger_id: str,
        stream_key: str,
        cursor: StreamCursor | None,
        etag: str | None,
    ) -> tuple[StreamCursor | None, str | None, SecurityIncident | None]:
        if cursor is not None and cursor.status == "halted":
            return cursor, etag, None
        get_halt = getattr(self._storage, "get_halt", None)
        if not callable(get_halt):
            return cursor, etag, None
        halt_inc = await get_halt(app_id, ledger_id, stream_key)
        if halt_inc is None:
            return cursor, etag, None
        halted, new_etag = await self._persist_halted_cursor(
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
        return halted, new_etag, halt_inc

    async def _apply_state_machine(
        self, raw_event: dict[str, Any], event: LedgerEntryAppendedEvent
    ) -> ProcessResult:
        entry = event.entry
        cursor, etag = await self._storage.get_cursor(
            entry.app_id, entry.ledger_id, entry.stream_key
        )
        cursor, etag, healed_inc = await self._enforce_worm_halt(
            entry.app_id, entry.ledger_id, entry.stream_key, cursor, etag
        )
        if healed_inc is not None and healed_inc.event_id == _cap_str(event.event_id):
            return ProcessResult(action="DROP", detail=healed_inc.reason, incident=healed_inc)

        if cursor is not None and cursor.status == "halted":
            return await self._drop_with_incident(
                reason=f"stream_halted:{cursor.halted_reason}",
                raw_event=raw_event,
                entry=entry,
                key_id=event.key_id,
                event_id=event.event_id,
                halt_stream=False,
            )

        pinned = self._policy.expected_start_version(
            entry.app_id, entry.ledger_id, entry.stream_key
        )
        if cursor is None and (entry.version > 1 or pinned != 1):
            probes = [1, entry.version - 1, entry.version]
            if pinned is not None and pinned > 1:
                probes.append(pinned)
            cursor, etag = await self._recover_cursor_if_worm_exists(
                entry.app_id, entry.ledger_id, entry.stream_key, probe_versions=probes, etag=etag
            )

        prev_cp: CheckpointRecord | None = None
        if cursor is not None:
            cursor, etag, prev_cp = await self._verify_or_heal_cursor(
                entry.app_id, entry.ledger_id, entry.stream_key, cursor, etag
            )
            if cursor is not None and cursor.status == "halted":
                return await self._drop_with_incident(
                    reason=f"stream_halted:{cursor.halted_reason}",
                    raw_event=raw_event,
                    entry=entry,
                    key_id=event.key_id,
                    event_id=event.event_id,
                    halt_stream=False,
                )

        if cursor is None or prev_cp is None:
            return await self._handle_empty_stream(raw_event, event, etag=etag)

        if entry.version > cursor.last_version + 1:
            cursor, etag = await self._fast_forward_stale_cursor(cursor, etag)
            if cursor.status == "halted":
                return await self._drop_with_incident(
                    reason=f"stream_halted:{cursor.halted_reason}",
                    raw_event=raw_event,
                    entry=entry,
                    key_id=event.key_id,
                    event_id=event.event_id,
                    halt_stream=False,
                )
            if cursor.last_version != prev_cp.entry.version:
                refreshed = await self._storage.get_checkpoint(
                    entry.app_id, entry.ledger_id, entry.stream_key, cursor.last_version
                )
                if refreshed is None:
                    raise StorageUnavailableError("WORM checkpoint vanished during fast-forward")
                prev_cp = refreshed

        if entry.version < prev_cp.start_version:
            return await self._drop_with_incident(
                reason=f"version_before_start:{entry.version}<{prev_cp.start_version}",
                raw_event=raw_event,
                entry=entry,
                key_id=event.key_id,
                event_id=event.event_id,
            )

        if entry.version <= cursor.last_version:
            existing = await self._storage.get_checkpoint(
                entry.app_id, entry.ledger_id, entry.stream_key, entry.version
            )
            if existing is not None and _entries_equivalent(existing, event):
                self._duplicates_accepted += 1
                self._emit_counter("dapr_ledger.duplicates_accepted")
                return ProcessResult(action="SUCCESS", detail="duplicate_accepted")
            return await self._drop_with_incident(
                reason=(
                    f"fork_detected:v{entry.version}"
                    if existing is not None
                    else f"checkpoint_missing_for_known_version:v{entry.version}"
                ),
                raw_event=raw_event,
                entry=entry,
                key_id=event.key_id,
                event_id=event.event_id,
            )

        if entry.version > cursor.last_version + 1:
            return await self._defer_version_gap(
                raw_event=raw_event,
                event=event,
                expected_version=cursor.last_version + 1,
                detail=f"version_gap:expected_{cursor.last_version + 1}_got_{entry.version}",
            )

        if entry.prev_hash != prev_cp.entry_hash:
            return await self._drop_with_incident(
                reason="prev_hash_mismatch",
                raw_event=raw_event,
                entry=entry,
                key_id=event.key_id,
                event_id=event.event_id,
            )

        return await self._persist_checkpoint_and_cursor(
            raw_event=raw_event,
            event=event,
            start_version=prev_cp.start_version,
            prev_checkpoint_hash=prev_cp.checkpoint_hash,
            etag=etag,
        )

    async def _handle_empty_stream(
        self,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent,
        *,
        etag: str | None = None,
    ) -> ProcessResult:
        entry = event.entry
        pinned = self._policy.expected_start_version(
            entry.app_id, entry.ledger_id, entry.stream_key
        )
        if pinned is not None and entry.version != pinned:
            if entry.version > pinned:
                return await self._defer_version_gap(
                    raw_event=raw_event,
                    event=event,
                    expected_version=pinned,
                    detail=f"waiting_for_pinned_start_version:{pinned}",
                )
            return await self._drop_with_incident(
                reason=f"start_version_below_pin:{entry.version}<{pinned}",
                raw_event=raw_event,
                entry=entry,
                key_id=event.key_id,
                event_id=event.event_id,
            )

        if entry.version == 1 and entry.prev_hash is not None:
            return await self._drop_with_incident(
                reason="invalid_genesis_prev_hash",
                raw_event=raw_event,
                entry=entry,
                key_id=event.key_id,
                event_id=event.event_id,
            )

        if entry.version > 1 and entry.prev_hash is None:
            return await self._drop_with_incident(
                reason="invalid_non_genesis_prev_hash",
                raw_event=raw_event,
                entry=entry,
                key_id=event.key_id,
                event_id=event.event_id,
            )

        return await self._persist_checkpoint_and_cursor(
            raw_event=raw_event,
            event=event,
            start_version=entry.version,
            prev_checkpoint_hash=None,
            etag=etag,
        )

    async def _persist_checkpoint_and_cursor(
        self,
        *,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent,
        start_version: int,
        prev_checkpoint_hash: str | None,
        etag: str | None,
    ) -> ProcessResult:
        entry = event.entry
        now = utc_now_iso()
        checkpoint_hash = _compute_checkpoint_hash(
            entry_hash=event.entry_hash,
            prev_checkpoint_hash=prev_checkpoint_hash,
            start_version=start_version,
            key_id=event.key_id,
            algorithm=event.algorithm,
            signature=event.signature,
        )
        record = CheckpointRecord(
            format_version=1,
            entry=entry,
            entry_hash=event.entry_hash,
            checkpoint_hash=checkpoint_hash,
            prev_checkpoint_hash=prev_checkpoint_hash,
            start_version=start_version,
            key_id=event.key_id,
            algorithm=event.algorithm,
            signature=event.signature,
            accepted_at=now,
        )

        created_blob = False
        try:
            await self._storage.put_checkpoint_if_absent(record)
            created_blob = True
        except BlobAlreadyExistsError:
            existing = await self._storage.get_checkpoint(
                entry.app_id, entry.ledger_id, entry.stream_key, entry.version
            )
            if existing is None:
                return await self._drop_with_incident(
                    reason=f"checkpoint_missing_for_known_version:v{entry.version}",
                    raw_event=raw_event,
                    entry=entry,
                    key_id=event.key_id,
                    event_id=event.event_id,
                )
            tip = await self._scan_worm_tip(existing)
            if not _entries_equivalent(existing, event):
                if etag is None or tip.entry.version > entry.version:
                    await self._advance_cursor_to_checkpoint(tip, etag)
                return await self._drop_with_incident(
                    reason=f"fork_detected:v{entry.version}",
                    raw_event=raw_event,
                    entry=entry,
                    key_id=event.key_id,
                    event_id=event.event_id,
                )
            record = tip

        new_cursor = StreamCursor(
            app_id=entry.app_id,
            ledger_id=entry.ledger_id,
            stream_key=entry.stream_key,
            start_version=record.start_version,
            last_version=record.entry.version,
            last_entry_hash=record.entry_hash,
            last_checkpoint_hash=record.checkpoint_hash,
            status="active",
            updated_at=now,
        )
        await self._storage.put_cursor(new_cursor, etag)
        self._gap_states.pop((entry.app_id, entry.ledger_id, entry.stream_key), None)

        if created_blob:
            self._checkpoints_written += 1
            self._emit_counter("dapr_ledger.checkpoints_written")
            self._last_accepted_at = now
            return ProcessResult(action="SUCCESS", detail="checkpoint_created")

        self._duplicates_accepted += 1
        self._emit_counter("dapr_ledger.duplicates_accepted")
        return ProcessResult(action="SUCCESS", detail="recovered_existing_checkpoint")

    async def process_head_attestation(self, raw_event: dict[str, Any]) -> ProcessResult:
        """Compare a producer's signed Head Attestation with the checkpointed stream state.

        Unauthenticated or invalid attestations are recorded as incidents but never halt a
        stream. A validly signed attestation that shows an older head than the receiver has
        checkpointed (`rollback_detected`) or a different hash at a checkpointed version
        (`fork_detected`) records an incident and halts that stream.
        """
        try:
            try:
                event = HeadAttestationEvent.model_validate(raw_event)
            except ValidationError as exc:
                return await self._drop_with_incident(
                    reason=f"invalid_attestation_schema:{exc.error_count()}",
                    raw_event=raw_event,
                    event_id=raw_event.get("event_id"),
                    halt_stream=False,
                )
            data = event.attestation
            reject: str | None = None
            attested_at_dt: datetime | None = None
            attested_at_iso = ""
            if event.event_version != 1 or event.algorithm != "ES256":
                reject = "unsupported_attestation_version_or_algorithm"
            elif (
                (data.chunk_index is None) != (data.total_chunks is None)
                or (
                    data.chunk_index is not None
                    and data.total_chunks is not None
                    and data.chunk_index >= data.total_chunks
                )
                or (data.total_chunks is not None and data.total_chunks > 1 and not data.batch_id)
            ):
                reject = "invalid_attestation_chunks"
            else:
                try:
                    attested_at_iso = normalize_timestamp(data.attested_at)
                    attested_at_dt = _parse_utc(attested_at_iso)
                except (TypeError, ValueError):
                    reject = "invalid_attested_at"

            if reject is None:
                authorized, auth_reason = self._policy.is_authorized(
                    data.app_id, data.ledger_id, event.key_id
                )
                if not authorized:
                    reject = auth_reason or "unauthorized_producer"
                else:
                    check = await verify_head_attestation(
                        data,
                        attestation_hash=event.attestation_hash,
                        key_id=event.key_id,
                        algorithm=event.algorithm,
                        signature=event.signature,
                        key_resolver=self._key_resolver,
                    )
                    if not check.is_valid:
                        reject = check.tamper_reasons[0]
            if reject is not None or attested_at_dt is None:
                return await self._drop_with_incident(
                    reason=f"attestation_rejected:{reject or 'invalid_attested_at'}",
                    raw_event=raw_event,
                    key_id=event.key_id,
                    event_id=event.event_id,
                    halt_stream=False,
                )

            self._attestations_verified += 1
            self._emit_counter("dapr_ledger.attestations_verified")
            self._last_attestation_at = utc_now_iso()
            counts: dict[str, int] = {}
            incidents: list[SecurityIncident] = []
            for head in data.heads:
                async with self._acquire_stream_lock(data.app_id, data.ledger_id, head.stream_key):
                    outcome = await self._check_attested_head(raw_event, event, head)
                if isinstance(outcome, SecurityIncident):
                    incidents.append(outcome)
                    outcome = "incident"
                counts[outcome] = counts.get(outcome, 0) + 1

            eff_index = data.chunk_index if data.chunk_index is not None else 0
            eff_total = data.total_chunks if data.total_chunks is not None else 1
            chunk_keys = {h.stream_key for h in data.heads}
            batch_key: tuple[str, str, str, str, int] | None = None
            complete_keys: set[str] | None
            if eff_total == 1:
                complete_keys = chunk_keys
            else:
                batch_key = (
                    data.app_id,
                    data.ledger_id,
                    data.batch_id or "",
                    attested_at_iso,
                    eff_total,
                )
                if (
                    batch_key not in self._attestation_chunks
                    and len(self._attestation_chunks) >= _MAX_INFLIGHT_ATTESTATION_CHUNKS
                ):
                    self._attestation_chunks.pop(next(iter(self._attestation_chunks)), None)
                chunk_map = self._attestation_chunks.setdefault(batch_key, {})
                chunk_map[eff_index] = chunk_keys
                complete_keys = (
                    set().union(*chunk_map.values()) if len(chunk_map) == eff_total else None
                )

            if complete_keys is not None:
                cursors = await self._storage.list_cursors()
                for cur in cursors:
                    if (
                        cur.app_id == data.app_id
                        and cur.ledger_id == data.ledger_id
                        and cur.status == "active"
                        and cur.stream_key not in complete_keys
                    ):
                        async with self._acquire_stream_lock(
                            data.app_id, data.ledger_id, cur.stream_key
                        ):
                            outcome = await self._check_missing_attested_stream(
                                raw_event, event, cur.stream_key, attested_at=attested_at_dt
                            )
                        if isinstance(outcome, SecurityIncident):
                            incidents.append(outcome)
                            outcome = "incident"
                        counts[outcome] = counts.get(outcome, 0) + 1
                if batch_key is not None:
                    self._attestation_chunks.pop(batch_key, None)

            summary = ",".join(f"{k}={v}" for k, v in sorted(counts.items())) or "empty"
            if incidents:
                return ProcessResult(
                    action="DROP",
                    detail=f"attestation_incidents:{len(incidents)}:{summary}",
                    incident=incidents[0],
                )
            return ProcessResult(action="SUCCESS", detail=f"attestation_checked:{summary}")
        except (
            StorageUnavailableError,
            PreconditionFailedError,
            KeyResolutionTransientError,
        ) as exc:
            return ProcessResult(action="RETRY", detail=str(exc))

    async def _check_attested_head(
        self, raw_event: dict[str, Any], event: HeadAttestationEvent, head: StreamHead
    ) -> str | SecurityIncident:
        data = event.attestation
        stream_id = (data.app_id, data.ledger_id, head.stream_key)
        cursor, etag = await self._storage.get_cursor(data.app_id, data.ledger_id, head.stream_key)
        cursor, etag, _ = await self._enforce_worm_halt(
            data.app_id, data.ledger_id, head.stream_key, cursor, etag
        )
        if cursor is not None and cursor.status == "halted":
            self._gap_states.pop(stream_id, None)
            return "skipped"
        if cursor is None:
            pinned = self._policy.expected_start_version(
                data.app_id, data.ledger_id, head.stream_key
            )
            probes = [1, head.version]
            if pinned is not None and pinned > 1:
                probes.append(pinned)
            cursor, etag = await self._recover_cursor_if_worm_exists(
                data.app_id, data.ledger_id, head.stream_key, probe_versions=probes, etag=etag
            )
        if cursor is not None:
            cursor, etag, _ = await self._verify_or_heal_cursor(
                data.app_id, data.ledger_id, head.stream_key, cursor, etag
            )
        if cursor is None:
            pinned = self._policy.expected_start_version(
                data.app_id, data.ledger_id, head.stream_key
            )
            if pinned is not None and head.version < pinned:
                return "skipped"
            expected_v = pinned if pinned is not None else 0
            exp_label = str(expected_v) if expected_v >= 1 else "start"
            incident = await self._maybe_record_gap_timeout(
                stream_id=stream_id,
                expected_version=expected_v,
                reason=f"version_gap_timeout:expected_{exp_label}_attested_{head.version}",
                raw_event=raw_event,
                version=head.version,
                key_id=event.key_id,
                event_id=event.event_id,
            )
            return incident if incident is not None else "unknown_stream"
        if cursor.status != "halted":
            cursor, etag = await self._fast_forward_stale_cursor(cursor, etag)
        if cursor.status == "halted":
            self._gap_states.pop(stream_id, None)
            return "skipped"
        if head.version < cursor.start_version:
            first_cp = await self._storage.get_checkpoint(
                data.app_id, data.ledger_id, head.stream_key, cursor.start_version
            )
            if first_cp is None:
                return "skipped"
            try:
                attested_at = _parse_utc(data.attested_at)
            except (TypeError, ValueError):
                return "skipped"
            return await self._check_rollback_skew(
                raw_event=raw_event,
                event=event,
                cursor=cursor,
                lost_cp=first_cp,
                attested_at=attested_at,
                reason=f"rollback_detected:attested_v{head.version}_checkpointed_v{cursor.last_version}",
            )
        if head.version > cursor.last_version:
            expected_v = cursor.last_version + 1
            incident = await self._maybe_record_gap_timeout(
                stream_id=stream_id,
                expected_version=expected_v,
                reason=f"version_gap_timeout:expected_{expected_v}_attested_{head.version}",
                raw_event=raw_event,
                version=head.version,
                key_id=event.key_id,
                event_id=event.event_id,
            )
            return incident if incident is not None else "producer_ahead"

        checkpoint = await self._storage.get_checkpoint(
            data.app_id, data.ledger_id, head.stream_key, head.version
        )
        if checkpoint is None:
            return "skipped"
        if checkpoint.entry_hash != head.entry_hash:
            return await self._record_incident(
                reason=f"fork_detected:attested_v{head.version}_hash_differs",
                raw_event=raw_event,
                entry=checkpoint.entry,
                key_id=event.key_id,
                event_id=event.event_id,
            )
        if head.version == cursor.last_version:
            self._gap_states.pop(stream_id, None)
            return "in_sync"

        next_cp = await self._storage.get_checkpoint(
            data.app_id, data.ledger_id, head.stream_key, head.version + 1
        )
        if next_cp is None:
            return "skipped"
        try:
            attested_at = _parse_utc(data.attested_at)
        except (TypeError, ValueError):
            return "skipped"
        return await self._check_rollback_skew(
            raw_event=raw_event,
            event=event,
            cursor=cursor,
            lost_cp=next_cp,
            attested_at=attested_at,
            reason=f"rollback_detected:attested_v{head.version}_checkpointed_v{cursor.last_version}",
            ref_entry=checkpoint.entry,
        )

    async def _check_rollback_skew(
        self,
        *,
        raw_event: dict[str, Any],
        event: HeadAttestationEvent,
        cursor: StreamCursor,
        lost_cp: CheckpointRecord,
        attested_at: datetime,
        reason: str,
        ref_entry: LedgerEntryData | None = None,
    ) -> str | SecurityIncident:
        try:
            lost_at = _parse_utc(lost_cp.entry.timestamp)
        except (TypeError, ValueError):
            return "skipped"
        if lost_at + self._attestation_skew > attested_at:
            return "stale"
        if ref_entry is None:
            data = event.attestation
            latest_cp = (
                await self._storage.get_checkpoint(
                    data.app_id, data.ledger_id, cursor.stream_key, cursor.last_version
                )
                if cursor.last_version != lost_cp.entry.version
                else lost_cp
            )
            ref_entry = (latest_cp or lost_cp).entry
        return await self._record_incident(
            reason=reason,
            raw_event=raw_event,
            entry=ref_entry,
            key_id=event.key_id,
            event_id=event.event_id,
        )

    async def _check_missing_attested_stream(
        self,
        raw_event: dict[str, Any],
        event: HeadAttestationEvent,
        stream_key: str,
        *,
        attested_at: datetime,
    ) -> str | SecurityIncident:
        data = event.attestation
        stream_id = (data.app_id, data.ledger_id, stream_key)
        cursor, etag = await self._storage.get_cursor(data.app_id, data.ledger_id, stream_key)
        cursor, etag, _ = await self._enforce_worm_halt(
            data.app_id, data.ledger_id, stream_key, cursor, etag
        )
        if cursor is None or cursor.status == "halted":
            return "skipped"
        cursor, etag, _ = await self._verify_or_heal_cursor(
            data.app_id, data.ledger_id, stream_key, cursor, etag
        )
        if cursor is None or cursor.status == "halted":
            return "skipped"
        cursor, etag = await self._fast_forward_stale_cursor(cursor, etag)
        if cursor.status == "halted":
            self._gap_states.pop(stream_id, None)
            return "skipped"
        first_cp = await self._storage.get_checkpoint(
            data.app_id, data.ledger_id, stream_key, cursor.start_version
        )
        if first_cp is None:
            return "skipped"
        return await self._check_rollback_skew(
            raw_event=raw_event,
            event=event,
            cursor=cursor,
            lost_cp=first_cp,
            attested_at=attested_at,
            reason=f"rollback_detected:attested_missing_checkpointed_v{cursor.last_version}",
        )

    @staticmethod
    def _overlay_worm_halt(cursor: StreamCursor | None, h: SecurityIncident) -> StreamCursor:
        if cursor is None:
            return StreamCursor(
                app_id=h.app_id or "",
                ledger_id=h.ledger_id or "",
                stream_key=h.stream_key or "",
                start_version=h.version or 1,
                last_version=0,
                last_entry_hash="",
                last_checkpoint_hash="",
                status="halted",
                halted_reason=h.reason,
                halted_at=h.detected_at,
                updated_at=h.detected_at,
            )
        if cursor.status == "halted":
            return cursor
        return cursor.model_copy(
            update={
                "status": "halted",
                "halted_reason": cursor.halted_reason or h.reason,
                "halted_at": cursor.halted_at or h.detected_at,
            }
        )

    async def get_cursor(self, app_id: str, ledger_id: str, stream_key: str) -> StreamCursor | None:
        cursor, _ = await self._storage.get_cursor(app_id, ledger_id, stream_key)
        if cursor is not None and cursor.status == "halted":
            return cursor
        get_halt = getattr(self._storage, "get_halt", None)
        if callable(get_halt):
            halt_inc = await get_halt(app_id, ledger_id, stream_key)
            if halt_inc is not None and halt_inc.halted:
                return self._overlay_worm_halt(cursor, halt_inc)
        return cursor

    async def _authoritative_cursors(self) -> list[StreamCursor]:
        cursors = await self._storage.list_cursors()
        list_halts = getattr(self._storage, "list_halts", None)
        if not callable(list_halts):
            return cursors
        halts = await list_halts()
        by_sid = {(c.app_id, c.ledger_id, c.stream_key): c for c in cursors}
        for h in halts:
            if not (h.halted and h.app_id and h.ledger_id and h.stream_key):
                continue
            sid = (h.app_id, h.ledger_id, h.stream_key)
            by_sid[sid] = self._overlay_worm_halt(by_sid.get(sid), h)
        return [by_sid[sid] for sid in sorted(by_sid)]

    async def list_cursors(
        self,
        *,
        app_id: str | None = None,
        ledger_id: str | None = None,
        status: Literal["active", "halted"] | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> StreamCursorPage:
        """List stream cursors with optional app/ledger/status filters and offset pagination."""
        if app_id is not None:
            app_id = validate_identifier(app_id, field_name="app_id")
        if ledger_id is not None:
            ledger_id = validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
        if status is not None and status not in ("active", "halted"):
            raise ValueError(f"Unsupported cursor status filter: {status!r}")
        if limit < 1:
            raise ValueError("limit must be >= 1")
        if offset < 0:
            raise ValueError("offset must be >= 0")

        cursors = await self._authoritative_cursors()
        filtered = [
            c
            for c in cursors
            if (app_id is None or c.app_id == app_id)
            and (ledger_id is None or c.ledger_id == ledger_id)
            and (status is None or c.status == status)
        ]
        filtered.sort(key=lambda c: (c.app_id, c.ledger_id, c.stream_key))
        page = filtered[offset : offset + limit]
        return StreamCursorPage(
            items=page,
            total=len(filtered),
            limit=limit,
            offset=offset,
            has_more=(offset + len(page)) < len(filtered),
        )

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        return await self._storage.get_checkpoint(app_id, ledger_id, stream_key, version)

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise ValueError("limit must be a non-negative integer")
        if limit == 0:
            return []
        return await self._storage.list_incidents(limit=limit)

    async def get_metrics(self) -> MetricsSummary:
        cursors = await self._authoritative_cursors()
        halted = sum(1 for c in cursors if c.status == "halted")
        return MetricsSummary(
            total_streams=len(cursors),
            active_streams=len(cursors) - halted,
            halted_streams=halted,
            checkpoints_written=self._checkpoints_written,
            duplicates_accepted=self._duplicates_accepted,
            gaps_deferred=self._gaps_deferred,
            gap_timeouts=self._gap_timeouts,
            incidents_recorded=self._incidents_recorded,
            last_accepted_at=self._last_accepted_at,
            attestations_verified=self._attestations_verified,
            last_attestation_at=self._last_attestation_at,
        )
