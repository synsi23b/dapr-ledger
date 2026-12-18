from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Collection, Sequence
from dataclasses import dataclass
from typing import Any, Generic, Literal, TypeVar, cast, overload

from pydantic import BaseModel, ValidationError

from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.errors import (
    KeyResolutionTransientError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.models import (
    LedgerEntryAppendedEvent,
    SchemaSpec,
    SchemaTable,
    _validate_schema_version_int,
    compile_schema_table,
    resolve_schema_for_version,
)
from dapr_ledger.signing import KeyResolver
from dapr_ledger.verification import (
    DropReason,
    IgnoredEvent,
    IncomingResult,
    RejectedEvent,
    VerifiedEntry,
    verify_incoming,
    verify_incoming_entry,
)

TPayload = TypeVar("TPayload")
TModel = TypeVar("TModel", bound=BaseModel)
_TRANSIENT_ERRORS = (StorageUnavailableError, PreconditionFailedError, KeyResolutionTransientError)


@dataclass(frozen=True, slots=True)
class DroppedEvent:
    """Details passed to the optional on_drop handler when an Entry fails verification."""

    reason: DropReason
    detail: str
    raw_event: dict[str, Any]
    event: LedgerEntryAppendedEvent | None = None
    event_id: str | None = None


@dataclass(frozen=True, slots=True)
class DeliveryResult:
    """Transport-agnostic delivery outcome returned to the caller or ingress adapter."""

    action: Literal["SUCCESS", "RETRY", "DROP"]
    detail: str


EntryHandler = Callable[
    [LedgerEntryAppendedEvent, TPayload], DeliveryResult | None | Awaitable[DeliveryResult | None]
]
DropHandler = Callable[[DroppedEvent], DeliveryResult | None | Awaitable[DeliveryResult | None]]


def _normalize_str_set(value: str | Collection[str] | None) -> frozenset[str] | None:
    if value is None:
        return None
    return frozenset({value}) if isinstance(value, str) else frozenset(value)


async def _maybe_await(result: Any) -> Any:
    return await result if inspect.isawaitable(result) else result


class LedgerSubscriber(Generic[TPayload]):
    """Framework-agnostic verified subscriber for incoming Ledger Entry events."""

    @overload
    def __init__(
        self,
        *,
        key_resolver: KeyResolver,
        on_entry: EntryHandler[TModel],
        schema: type[TModel] | Sequence[tuple[int, type[TModel]]],
        policy: AllowlistPolicy | None = None,
        expected_app_id: str | Collection[str] | None = None,
        ledger_id: str | Collection[str] | None = None,
        allowed_key_ids: str | Collection[str] | None = None,
        on_drop: DropHandler | None = None,
    ) -> None: ...

    @overload
    def __init__(
        self,
        *,
        key_resolver: KeyResolver,
        on_entry: EntryHandler[dict[str, Any]],
        schema: None = None,
        policy: AllowlistPolicy | None = None,
        expected_app_id: str | Collection[str] | None = None,
        ledger_id: str | Collection[str] | None = None,
        allowed_key_ids: str | Collection[str] | None = None,
        on_drop: DropHandler | None = None,
    ) -> None: ...

    def __init__(
        self,
        *,
        key_resolver: KeyResolver,
        on_entry: EntryHandler[Any],
        schema: SchemaSpec | None = None,
        policy: AllowlistPolicy | None = None,
        expected_app_id: str | Collection[str] | None = None,
        ledger_id: str | Collection[str] | None = None,
        allowed_key_ids: str | Collection[str] | None = None,
        on_drop: DropHandler | None = None,
    ) -> None:
        schema_table, _, _ = compile_schema_table(schema)
        if policy is not None and (expected_app_id is not None or allowed_key_ids is not None):
            raise ValueError("Cannot pass both policy and expected_app_id/allowed_key_ids")

        self._schema_table = schema_table
        self._schema = schema_table[-1] if schema_table is not None else None
        self._on_entry = on_entry
        self._on_drop = on_drop
        self._policy = policy
        self._verify_kwargs: dict[str, Any] = {
            "key_resolver": key_resolver,
            "policy": policy,
            "ledger_ids": _normalize_str_set(ledger_id),
            "expected_app_ids": _normalize_str_set(expected_app_id),
            "allowed_key_ids": _normalize_str_set(allowed_key_ids),
        }

    @property
    def policy(self) -> AllowlistPolicy | None:
        """Read-only Allowlist policy configured on this subscriber."""
        return self._policy

    @property
    def schema_table(self) -> SchemaTable | None:
        """Flattened O(1) lookup tuple mapping schema_version to model class, if any."""
        return self._schema_table

    def schema_for_version(self, schema_version: int) -> type[BaseModel] | None:
        """Return the registered payload schema for schema_version in O(1)."""
        sv = _validate_schema_version_int(schema_version)
        return (
            None
            if self._schema_table is None
            else resolve_schema_for_version(self._schema_table, sv)
        )

    async def handle_bytes(self, raw: bytes) -> DeliveryResult:
        """Decode raw JSON bytes and process the resulting event payload."""
        return await self._run_incoming(
            verify_incoming(raw, **self._verify_kwargs, accept_attestations=False)
        )

    async def handle_event(self, payload: Any) -> DeliveryResult:
        """Process a Dapr CloudEvent envelope or unwrapped event dict."""
        return await self._run_incoming(
            verify_incoming(payload, **self._verify_kwargs, accept_attestations=False)
        )

    async def process_raw_event(self, raw_event: dict[str, Any]) -> DeliveryResult:
        """Verify and dispatch an unwrapped LedgerEntryAppendedEvent dict."""
        if isinstance(raw_event, dict) and raw_event.get("event_type") == "head_attestation":
            return DeliveryResult(action="SUCCESS", detail="ignored_head_attestation")
        return await self._run_incoming(verify_incoming_entry(raw_event, **self._verify_kwargs))

    async def _run_incoming(self, coro: Awaitable[IncomingResult]) -> DeliveryResult:
        try:
            outcome = await coro
            if isinstance(outcome, IgnoredEvent):
                return DeliveryResult(action="SUCCESS", detail=outcome.detail)
            if isinstance(outcome, RejectedEvent):
                entry_ev = (
                    outcome.event if isinstance(outcome.event, LedgerEntryAppendedEvent) else None
                )
                return await self._emit_drop(
                    cast(DropReason, outcome.reason),
                    outcome.detail,
                    raw_event=outcome.raw_event,
                    event=entry_ev,
                    event_id=outcome.event_id,
                )

            verified = cast(VerifiedEntry, outcome)
            event = verified.event
            parsed: Any = event.entry.payload
            if self._schema_table is not None:
                model_cls = resolve_schema_for_version(
                    self._schema_table, event.entry.schema_version
                )
                if model_cls is None:
                    return await self._emit_drop(
                        DropReason.INVALID_PAYLOAD_SCHEMA,
                        f"unregistered_schema_version:{event.entry.schema_version}",
                        raw_event=verified.raw_event,
                        event=event,
                    )
                try:
                    parsed = model_cls.model_validate(parsed)
                except ValidationError as exc:
                    return await self._emit_drop(
                        DropReason.INVALID_PAYLOAD_SCHEMA,
                        f"invalid_payload_schema:{exc.error_count()}",
                        raw_event=verified.raw_event,
                        event=event,
                    )

            res = await _maybe_await(self._on_entry(event, parsed))
            return res if isinstance(res, DeliveryResult) else DeliveryResult("SUCCESS", "accepted")
        except _TRANSIENT_ERRORS as exc:
            return DeliveryResult(action="RETRY", detail=str(exc))

    async def _emit_drop(
        self,
        reason: DropReason,
        detail: str,
        *,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent | None = None,
        event_id: str | None = None,
    ) -> DeliveryResult:
        dropped = DroppedEvent(
            reason=reason,
            detail=detail,
            raw_event=raw_event,
            event=event,
            event_id=event.event_id if event is not None else event_id,
        )
        if self._on_drop is not None:
            res = await _maybe_await(self._on_drop(dropped))
            if isinstance(res, DeliveryResult):
                return res
        return DeliveryResult(action="DROP", detail=detail)
