from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import datetime
from typing import Annotated, Any, Generic, Literal, TypeVar

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

TPayload = TypeVar("TPayload")

_MAX_SAFE_INT = (1 << 53) - 1
_IDENTIFIER_RE = re.compile(r"\A[A-Za-z0-9._-]{1,128}\Z")
MAX_SCHEMA_VERSION = 65535
POLICY_STREAM_KEY = "system.policy"
POLICY_OPT_IN_HASH = "policy:chain_reset_opt_in"
POLICY_SEALED_HASH = "policy:chain_reset_sealed"
LedgerPolicyMarker = Literal["opt_in", "sealed"]
SchemaSpec = type[BaseModel] | Sequence[tuple[int, type[BaseModel]]]
SchemaTable = tuple[type[BaseModel] | None, ...]


def _validate_schema_version_int(value: Any, *, name: str = "schema_version") -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be an int")
    if not 0 <= value <= MAX_SCHEMA_VERSION:
        raise ValueError(f"{name} must be between 0 and {MAX_SCHEMA_VERSION}")
    return value


def compile_schema_table(
    schema: SchemaSpec | None,
    *,
    schema_version: int | None = None,
) -> tuple[SchemaTable | None, tuple[tuple[int, type[BaseModel]], ...] | None, int]:
    """Compile a single model or [(min_schema_v, Model), ...] into an O(1) lookup tuple."""
    explicit_sv = (
        None
        if schema_version is None
        else _validate_schema_version_int(schema_version, name="schema_version")
    )
    if schema is None:
        return None, None, 0 if explicit_sv is None else explicit_sv
    if isinstance(schema, type):
        if not issubclass(schema, BaseModel):
            raise TypeError(
                "schema must be a Pydantic BaseModel subclass, "
                "a sequence of (min_schema_v, Model) tuples, or None"
            )
        pairs: list[tuple[int, type[BaseModel]]] = [(0, schema)]
    elif isinstance(schema, Sequence) and not isinstance(schema, (str, bytes, bytearray)):
        if not schema:
            raise ValueError("schema sequence cannot be empty")
        seen: set[int] = set()
        pairs = []
        for item in schema:
            if not isinstance(item, tuple) or len(item) != 2:
                raise TypeError("schema sequence entries must be (min_schema_v, Model) 2-tuples")
            min_v = _validate_schema_version_int(item[0], name="min_schema_v")
            model_cls = item[1]
            if not (isinstance(model_cls, type) and issubclass(model_cls, BaseModel)):
                raise TypeError("schema sequence model must be a Pydantic BaseModel subclass")
            if min_v in seen:
                raise ValueError(f"Duplicate min_schema_v {min_v} in schema sequence")
            seen.add(min_v)
            pairs.append((min_v, model_cls))
        pairs.sort(key=lambda pair: pair[0])
    else:
        raise TypeError(
            "schema must be a Pydantic BaseModel subclass, "
            "a sequence of (min_schema_v, Model) tuples, or None"
        )

    max_min_v = pairs[-1][0]
    if explicit_sv is None:
        active_sv = max_min_v
    elif explicit_sv < max_min_v:
        raise ValueError(
            f"schema_version ({explicit_sv}) cannot be less than highest min_schema_v ({max_min_v})"
        )
    else:
        active_sv = explicit_sv

    flat: list[type[BaseModel] | None] = [None] * (active_sv + 1)
    for idx, (start_v, model_cls) in enumerate(pairs):
        end_v = pairs[idx + 1][0] if idx + 1 < len(pairs) else active_sv + 1
        flat[start_v:end_v] = [model_cls] * (end_v - start_v)
    return tuple(flat), tuple(pairs), active_sv


def resolve_schema_for_version(table: SchemaTable, schema_version: int) -> type[BaseModel] | None:
    """Return the Pydantic model class registered for schema_version in O(1)."""
    sv = _validate_schema_version_int(schema_version)
    return table[sv] if sv < len(table) else table[-1]


def validate_identifier(
    value: str,
    *,
    field_name: str,
    is_ledger_id: bool = False,
    disallow_system: bool = False,
) -> str:
    """Validate app_id, ledger_id, or stream_key against safe identifier rules."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a string")
    if value in (".", "..") or not _IDENTIFIER_RE.fullmatch(value):
        raise ValueError(
            f"{field_name} must be 1-128 chars of [A-Za-z0-9._-] and cannot be '.' or '..'"
        )
    if (is_ledger_id or disallow_system) and value.startswith("system."):
        raise ValueError(f"{field_name} cannot start with 'system.'")
    return value


SafeAppId = Annotated[str, AfterValidator(lambda v: validate_identifier(v, field_name="app_id"))]
SafeLedgerId = Annotated[
    str, AfterValidator(lambda v: validate_identifier(v, field_name="ledger_id", is_ledger_id=True))
]
SafeStreamKey = Annotated[
    str, AfterValidator(lambda v: validate_identifier(v, field_name="stream_key"))
]
SafeEntryStreamKey = Annotated[
    str,
    AfterValidator(lambda v: validate_identifier(v, field_name="stream_key", disallow_system=True)),
]


class LedgerEntryData(BaseModel):
    app_id: SafeAppId
    ledger_id: SafeLedgerId
    ledger_module_version: str = Field(..., min_length=1, max_length=128)
    stream_key: SafeEntryStreamKey
    version: int = Field(..., strict=True, ge=1, le=_MAX_SAFE_INT)
    schema_version: int = Field(default=0, strict=True, ge=0, le=MAX_SCHEMA_VERSION)
    allow_chain_reset: bool = Field(default=False, strict=True)
    actor: str = Field(..., min_length=1, max_length=512)
    notes: str = Field(..., min_length=1, max_length=500)
    timestamp: str = Field(..., min_length=1, max_length=64)
    prev_hash: Annotated[str, Field(min_length=1, max_length=128)] | None
    payload: dict[str, Any]


class LedgerEntryAppendedEvent(BaseModel):
    event_type: Literal["ledger_entry_appended"] = "ledger_entry_appended"
    event_version: int = Field(default=1, strict=True)
    event_id: str = Field(..., min_length=1, max_length=512)
    entry: LedgerEntryData
    entry_hash: str = Field(..., min_length=1, max_length=128)
    key_id: str = Field(..., min_length=1, max_length=512)
    algorithm: str = Field(..., min_length=1, max_length=32)
    signature: str = Field(..., min_length=1, max_length=512)


HEAD_ATTESTATION_TYPE = "dapr-ledger/head-attestation/v1"
STREAM_SNAPSHOT_TYPE = "dapr-ledger/stream-snapshot/v1"


class StreamSnapshotData(BaseModel):
    """Signed body of a Stream Snapshot anchoring cold-start incremental verification."""

    snapshot_type: Literal["dapr-ledger/stream-snapshot/v1"] = STREAM_SNAPSHOT_TYPE
    app_id: SafeAppId
    ledger_id: SafeLedgerId
    ledger_module_version: str = Field(..., min_length=1, max_length=128)
    stream_key: SafeStreamKey
    version: int = Field(..., strict=True, ge=1, le=_MAX_SAFE_INT)
    entry_hash: str = Field(..., min_length=1, max_length=128)
    created_at: str = Field(..., min_length=1, max_length=64)


class StreamSnapshot(BaseModel):
    """Signed tail anchor proving a stream was verified up to `snapshot.version`."""

    model_config = ConfigDict(frozen=True)

    snapshot: StreamSnapshotData
    snapshot_hash: str = Field(..., min_length=1, max_length=128)
    key_id: str = Field(..., min_length=1, max_length=512)
    algorithm: str = Field(..., min_length=1, max_length=32)
    signature: str = Field(..., min_length=1, max_length=512)


class StreamHead(BaseModel):
    """Latest (version, entry_hash) of one Ledger Stream as seen in producer storage."""

    stream_key: SafeEntryStreamKey
    version: int = Field(..., strict=True, ge=1, le=_MAX_SAFE_INT)
    entry_hash: str = Field(..., min_length=1, max_length=128)


class HeadAttestationData(BaseModel):
    """Signed body of a Head Attestation (the signed domain is fixed by attestation_type)."""

    attestation_type: Literal["dapr-ledger/head-attestation/v1"] = HEAD_ATTESTATION_TYPE
    app_id: SafeAppId
    ledger_id: SafeLedgerId
    ledger_module_version: str = Field(..., min_length=1, max_length=128)
    attested_at: str = Field(..., min_length=1, max_length=64)
    heads: list[StreamHead]
    batch_id: str | None = Field(default=None, min_length=1, max_length=128)
    chunk_index: int | None = Field(default=None, strict=True, ge=0, le=_MAX_SAFE_INT)
    total_chunks: int | None = Field(default=None, strict=True, ge=1, le=_MAX_SAFE_INT)


class HeadAttestationEvent(BaseModel):
    """Periodic producer statement: 'my storage currently shows these stream heads'."""

    event_type: Literal["head_attestation"] = "head_attestation"
    event_version: int = Field(default=1, strict=True)
    event_id: str = Field(..., min_length=1, max_length=512)
    attestation: HeadAttestationData
    attestation_hash: str = Field(..., min_length=1, max_length=128)
    key_id: str = Field(..., min_length=1, max_length=512)
    algorithm: str = Field(..., min_length=1, max_length=32)
    signature: str = Field(..., min_length=1, max_length=512)


class StoredLedgerEntry(BaseModel):
    """Immutable persisted Ledger Entry exchanged across the LedgerStorage seam."""

    model_config = ConfigDict(frozen=True)

    app_id: str
    ledger_id: str
    ledger_module_version: str
    stream_key: str
    version: int = Field(..., strict=True, ge=1, le=_MAX_SAFE_INT)
    schema_version: int = Field(default=0, strict=True, ge=0, le=MAX_SCHEMA_VERSION)
    allow_chain_reset: bool = Field(default=False, strict=True)
    actor: str
    notes: str
    timestamp: str
    prev_hash: str | None
    payload: dict[str, Any]
    entry_hash: str
    key_id: str
    algorithm: str
    signature: str


class LedgerEntry(BaseModel, Generic[TPayload]):
    app_id: str
    ledger_id: str
    ledger_module_version: str
    stream_key: str
    version: int = Field(..., strict=True, ge=1, le=_MAX_SAFE_INT)
    schema_version: int = Field(default=0, strict=True, ge=0, le=MAX_SCHEMA_VERSION)
    allow_chain_reset: bool = Field(default=False, strict=True)
    payload: TPayload
    notes: str = Field(..., min_length=1, max_length=500)
    actor: str
    timestamp: datetime
    prev_hash: str | None
    entry_hash: str
    key_id: str
    algorithm: str
    signature: str


class VerifiedLedgerEntry(BaseModel, Generic[TPayload]):
    entry: LedgerEntry[TPayload] | dict[str, Any]
    status: Literal["valid", "tampered"]
    tamper_reasons: list[str] = Field(default_factory=list)


class StreamSummary(BaseModel, Generic[TPayload]):
    stream_key: str
    latest_version: int | None
    schema_version: int | None = None
    payload: TPayload | dict[str, Any] | Any = None
    actor: str | None = None
    timestamp: datetime | str | None = None
    key_id: str | None = None
    algorithm: str | None = None
    status: Literal["unverified", "valid", "tampered"] = "unverified"
    tamper_reasons: list[str] = Field(default_factory=list)


class CheckpointRecord(BaseModel):
    format_version: int = Field(default=1, strict=True)
    entry: LedgerEntryData
    entry_hash: str
    checkpoint_hash: str
    prev_checkpoint_hash: str | None
    start_version: int = Field(..., strict=True, ge=1, le=_MAX_SAFE_INT)
    chain_reset: bool = Field(default=False, strict=True)
    key_id: str
    algorithm: str
    signature: str
    accepted_at: str


class StreamCursor(BaseModel):
    app_id: str
    ledger_id: str
    stream_key: str
    start_version: int = Field(..., strict=True, ge=1, le=_MAX_SAFE_INT)
    last_version: int = Field(..., strict=True, ge=0, le=_MAX_SAFE_INT)
    last_entry_hash: str
    last_checkpoint_hash: str
    status: Literal["active", "halted"] = "active"
    halted_reason: str | None = None
    halted_at: str | None = None
    updated_at: str


class StreamCursorPage(BaseModel):
    items: list[StreamCursor]
    total: int
    limit: int
    offset: int
    has_more: bool


class SecurityIncident(BaseModel):
    incident_id: str
    detected_at: str
    reason: str = Field(..., max_length=512)
    app_id: str | None = None
    ledger_id: str | None = None
    stream_key: str | None = None
    version: int | None = Field(default=None, strict=True, ge=0, le=_MAX_SAFE_INT)
    halted: bool = False
    key_id: str | None = Field(default=None, max_length=512)
    event_id: str | None = Field(default=None, max_length=512)
    raw_event: dict[str, Any]


class LedgerPolicyRecord(BaseModel):
    """Immutable per-ledger policy marker persisted in receiver WORM storage."""

    app_id: SafeAppId
    ledger_id: SafeLedgerId
    marker: LedgerPolicyMarker
    recorded_at: str = Field(..., min_length=1, max_length=64)


class AppAllowlistEntry(BaseModel):
    ledgers: list[str] = Field(default_factory=list)
    chain_reset_ledgers: list[str] = Field(default_factory=list)
    key_ids: list[str] = Field(default_factory=list)


StartVersionPin = Annotated[int, Field(strict=True, ge=1, le=_MAX_SAFE_INT)] | Literal["any"]


class AllowlistConfig(BaseModel):
    apps: dict[str, AppAllowlistEntry] = Field(default_factory=dict)
    expected_start_versions: dict[str, StartVersionPin] = Field(default_factory=dict)
    allow_all_local: bool = False

    @model_validator(mode="after")
    def _validate_identifiers(self) -> AllowlistConfig:
        for app_id, entry in self.apps.items():
            validate_identifier(app_id, field_name="app_id")
            for ledger_id in entry.ledgers:
                validate_identifier(ledger_id, field_name="ledger_id", is_ledger_id=True)
            allowed_ledgers = set(entry.ledgers)
            for reset_ledger in entry.chain_reset_ledgers:
                validate_identifier(reset_ledger, field_name="ledger_id", is_ledger_id=True)
                if reset_ledger not in allowed_ledgers:
                    raise ValueError(
                        f"chain_reset_ledgers entry {reset_ledger!r} for app {app_id!r} "
                        "must also appear in ledgers"
                    )
        for pattern in self.expected_start_versions:
            parts = pattern.split("/")
            if len(parts) != 3:
                raise ValueError(
                    f"expected_start_versions pattern must have 3 '/' segments: {pattern!r}"
                )
            for part, fname, is_ldg in zip(
                parts, ("app_id", "ledger_id", "stream_key"), (False, True, False), strict=True
            ):
                if part != "*":
                    validate_identifier(part, field_name=fname, is_ledger_id=is_ldg)
        return self


class MetricsSummary(BaseModel):
    total_streams: int
    active_streams: int
    halted_streams: int
    checkpoints_written: int
    duplicates_accepted: int
    gaps_deferred: int
    gap_timeouts: int = 0
    incidents_recorded: int
    last_accepted_at: str | None = None
    attestations_verified: int = 0
    last_attestation_at: str | None = None
