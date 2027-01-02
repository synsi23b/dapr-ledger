from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from dapr_ledger._internal import validate_pos_int
from dapr_ledger.errors import StorageUnavailableError
from dapr_ledger.ledger import Ledger
from dapr_ledger.models import LedgerEntry, validate_identifier
from dapr_ledger.publisher import EventPublisher
from dapr_ledger.signing import KeyResolver, Signer
from dapr_ledger.storage import LedgerStorage

PRIVACY_AUDIT_ACTIONS: frozenset[str] = frozenset(
    {
        "subject_rename",
        "subject_erase",
        "kek_rewrap",
        "decrypt_read",
        "subject_request_created",
        "subject_request_approved",
        "subject_request_rejected",
        "subject_request_cancelled",
        "subject_request_failed",
    }
)
FORBIDDEN_PRIVACY_SUMMARY_KEYS: frozenset[str] = frozenset(
    {
        "external_id",
        "old_external_id",
        "new_external_id",
        "email",
        "plaintext",
        "wrapped_dek",
        "dek",
    }
)
_MAX_STREAM_KEY_LEN = 128


def _check_no_forbidden_keys(value: Any) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str) and key.lower() in FORBIDDEN_PRIVACY_SUMMARY_KEYS:
                raise ValueError(f"Forbidden key {key!r} in GDPR-safe audit summary")
            _check_no_forbidden_keys(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _check_no_forbidden_keys(item)


def _audit_stream_key(target_app_id: str, action: str) -> str:
    combined = f"{target_app_id}__{action}"
    if len(combined) <= _MAX_STREAM_KEY_LEN:
        return combined
    digest = hashlib.sha256(combined.encode("utf-8")).hexdigest()[:16]
    return f"{target_app_id[:48]}__{action[:48]}__{digest}"


class OpsAuditPayload(BaseModel):
    """GDPR-safe operator action payload persisted in the Command Center audit ledger."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action: str = Field(..., min_length=1, max_length=64)
    operator_actor: str = Field(..., min_length=1, max_length=512)
    operator_roles: tuple[str, ...] = ()
    target_app_id: str = Field(..., min_length=1, max_length=128)
    target_ledger_id: str | None = None
    target_ref: str = Field(..., min_length=1, max_length=256)
    reason: str = Field(..., min_length=1, max_length=1024)
    plan_digest: str | None = None
    outcome: Literal["succeeded", "failed", "partial"]
    summary: dict[str, Any] = Field(default_factory=dict)

    @field_validator("action")
    @classmethod
    def _check_action(cls, value: str) -> str:
        return validate_identifier(value, field_name="action", disallow_system=True)

    @field_validator("target_app_id")
    @classmethod
    def _check_target_app_id(cls, value: str) -> str:
        return validate_identifier(value, field_name="target_app_id", disallow_system=True)

    @model_validator(mode="after")
    def _check_gdpr_safety(self) -> OpsAuditPayload:
        if self.action in PRIVACY_AUDIT_ACTIONS:
            if "@" in self.target_ref:
                raise ValueError(
                    f"target_ref must not contain '@' for privacy action {self.action!r}"
                )
            _check_no_forbidden_keys(self.summary)
        return self


class OpsAuditTrail:
    """Append-only, WORM-flushed audit trail wrapping a dedicated Ledger[OpsAuditPayload]."""

    def __init__(
        self,
        *,
        storage: LedgerStorage,
        publisher: EventPublisher,
        app_id: str = "dapr-ledger-ops",
        ledger_id: str = "ops_audit",
        signer: Signer | None = None,
        key_resolver: KeyResolver | None = None,
    ) -> None:
        self._ledger: Ledger[OpsAuditPayload] = Ledger(
            app_id=app_id,
            ledger_id=ledger_id,
            stream_key="target_app_id",
            storage=storage,
            signer=signer,
            publisher=publisher,
            schema=OpsAuditPayload,
            key_resolver=key_resolver,
        )

    async def record(self, payload: OpsAuditPayload) -> LedgerEntry[OpsAuditPayload]:
        """Append an audit entry and immediately flush its stream to WORM storage."""
        sk = _audit_stream_key(payload.target_app_id, payload.action)
        entry = await self._ledger.append(
            payload,
            actor=payload.operator_actor,
            notes=payload.reason,
            stream_key=sk,
        )
        flushed = await self._ledger.flush(stream_keys=[sk])
        if not flushed:
            raise StorageUnavailableError("Ops audit entry failed to flush to WORM")
        return entry

    async def list_entries(
        self,
        *,
        app_id: str | None = None,
        action: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List audit entries newest-first with optional app_id/action filters and pagination."""
        validate_pos_int("limit", limit)
        if isinstance(offset, bool) or offset < 0:
            raise ValueError("offset must be >= 0")
        expected_sk = (
            _audit_stream_key(app_id, action) if app_id is not None and action is not None else None
        )
        summaries = await self._ledger.list_streams()
        entries: list[LedgerEntry[OpsAuditPayload]] = []
        for summary in summaries:
            if expected_sk is not None and summary.stream_key != expected_sk:
                continue
            for entry in await self._ledger.get_history(summary.stream_key):
                if app_id is not None and entry.payload.target_app_id != app_id:
                    continue
                if action is not None and entry.payload.action != action:
                    continue
                entries.append(entry)
        entries.sort(key=lambda e: (e.timestamp, e.version, e.stream_key), reverse=True)
        total = len(entries)
        page = [entry.model_dump(mode="json") for entry in entries[offset : offset + limit]]
        return {
            "items": page,
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": offset + len(page) < total,
        }

    async def stream_count(self) -> int:
        """Return the number of audit streams stored in the audit ledger."""
        return len(await self._ledger.list_streams())

    async def verify_all(self) -> list[dict[str, Any]]:
        """Verify integrity across every audit stream and return serialized summaries."""
        summaries = await self._ledger.verify_all()
        return [summary.model_dump(mode="json") for summary in summaries]
