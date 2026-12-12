from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field

TPayload = TypeVar("TPayload")


class LedgerEntryData(BaseModel):
    app_id: str = Field(..., min_length=1)
    ledger_id: str = Field(..., min_length=1)
    ledger_module_version: str = Field(..., min_length=1)
    stream_key: str = Field(..., min_length=1)
    version: int = Field(..., ge=1)
    actor: str = Field(..., min_length=1)
    notes: str = Field(..., min_length=1, max_length=500)
    timestamp: str = Field(..., min_length=1)
    prev_hash: str | None
    payload: dict[str, Any]


class LedgerEntryAppendedEvent(BaseModel):
    event_type: Literal["ledger_entry_appended"] = "ledger_entry_appended"
    event_version: int = 1
    event_id: str = Field(..., min_length=1)
    entry: LedgerEntryData
    entry_hash: str = Field(..., min_length=1)
    key_id: str = Field(..., min_length=1)
    algorithm: str = Field(..., min_length=1)
    signature: str = Field(..., min_length=1)


HEAD_ATTESTATION_TYPE = "dapr-ledger/head-attestation/v1"


class StreamHead(BaseModel):
    """Latest (version, entry_hash) of one Ledger Stream as seen in producer storage."""

    stream_key: str = Field(..., min_length=1)
    version: int = Field(..., ge=1)
    entry_hash: str = Field(..., min_length=1)


class HeadAttestationData(BaseModel):
    """Signed body of a Head Attestation (the signed domain is fixed by attestation_type)."""

    attestation_type: Literal["dapr-ledger/head-attestation/v1"] = HEAD_ATTESTATION_TYPE
    app_id: str = Field(..., min_length=1)
    ledger_id: str = Field(..., min_length=1)
    ledger_module_version: str = Field(..., min_length=1)
    attested_at: str = Field(..., min_length=1)
    heads: list[StreamHead]


class HeadAttestationEvent(BaseModel):
    """Periodic producer statement: 'my storage currently shows these stream heads'."""

    event_type: Literal["head_attestation"] = "head_attestation"
    event_version: int = 1
    event_id: str = Field(..., min_length=1)
    attestation: HeadAttestationData
    attestation_hash: str = Field(..., min_length=1)
    key_id: str = Field(..., min_length=1)
    algorithm: str = Field(..., min_length=1)
    signature: str = Field(..., min_length=1)


class StoredLedgerEntry(BaseModel):
    """Immutable persisted Ledger Entry exchanged across the LedgerStorage seam."""

    model_config = ConfigDict(frozen=True)

    app_id: str
    ledger_id: str
    ledger_module_version: str
    stream_key: str
    version: int
    actor: str
    notes: str
    timestamp: str
    prev_hash: str | None
    payload: dict[str, Any]
    entry_hash: str
    key_id: str
    algorithm: str
    signature: str
    published: bool = False


class LedgerEntry(BaseModel, Generic[TPayload]):
    app_id: str
    ledger_id: str
    ledger_module_version: str
    stream_key: str
    version: int
    payload: TPayload
    notes: str = Field(..., min_length=1, max_length=500)
    actor: str
    timestamp: datetime
    prev_hash: str | None
    entry_hash: str
    key_id: str
    algorithm: str
    signature: str
    published: bool = False


class VerifiedLedgerEntry(BaseModel, Generic[TPayload]):
    entry: LedgerEntry[TPayload] | dict[str, Any]
    status: Literal["valid", "tampered"]
    tamper_reasons: list[str] = Field(default_factory=list)


class StreamSummary(BaseModel, Generic[TPayload]):
    stream_key: str
    latest_version: int
    payload: TPayload | dict[str, Any]
    actor: str
    timestamp: datetime
    key_id: str
    algorithm: str
    status: Literal["unverified", "valid", "tampered"] = "unverified"
    tamper_reasons: list[str] = Field(default_factory=list)


class CheckpointRecord(BaseModel):
    format_version: int = 1
    entry: LedgerEntryData
    entry_hash: str
    checkpoint_hash: str
    prev_checkpoint_hash: str | None
    start_version: int
    key_id: str
    algorithm: str
    signature: str
    accepted_at: str


class StreamCursor(BaseModel):
    app_id: str
    ledger_id: str
    stream_key: str
    start_version: int
    last_version: int
    last_entry_hash: str
    last_checkpoint_hash: str
    status: Literal["active", "halted"] = "active"
    halted_reason: str | None = None
    halted_at: str | None = None
    updated_at: str


class SecurityIncident(BaseModel):
    incident_id: str
    detected_at: str
    reason: str
    app_id: str | None = None
    ledger_id: str | None = None
    stream_key: str | None = None
    version: int | None = None
    key_id: str | None = None
    event_id: str | None = None
    raw_event: dict[str, Any]


class AppAllowlistEntry(BaseModel):
    ledgers: list[str] = Field(default_factory=list)
    key_ids: list[str] = Field(default_factory=list)


StartVersionPin = Annotated[int, Field(strict=True, ge=1)] | Literal["any"]


class AllowlistConfig(BaseModel):
    apps: dict[str, AppAllowlistEntry] = Field(default_factory=dict)
    expected_start_versions: dict[str, StartVersionPin] = Field(default_factory=dict)
    allow_all_local: bool = False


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
