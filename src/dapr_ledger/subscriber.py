from __future__ import annotations

import hmac
import inspect
import json
import logging
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Generic, Literal, Protocol, TypeVar

from pydantic import BaseModel, ValidationError

from dapr_ledger._internal import _cap_str
from dapr_ledger.errors import (
    KeyResolutionTransientError,
    PreconditionFailedError,
    StorageUnavailableError,
)
from dapr_ledger.models import LedgerEntryAppendedEvent, SecurityIncident
from dapr_ledger.signing import KeyResolver
from dapr_ledger.verification import normalize_timestamp, verify_entry

logger = logging.getLogger(__name__)

TPayload = TypeVar("TPayload")
_TRANSIENT_ERRORS = (StorageUnavailableError, PreconditionFailedError, KeyResolutionTransientError)


class DropReason(StrEnum):
    """Reason why an incoming event was dropped before delivery to the application handler."""

    INVALID_EVENT_PAYLOAD = "invalid_event_payload"
    INVALID_EVENT_SCHEMA = "invalid_event_schema"
    UNSUPPORTED_VERSION_OR_ALGORITHM = "unsupported_event_version_or_algorithm"
    UNAUTHORIZED_APP_ID = "unauthorized_app_id"
    UNAUTHORIZED_LEDGER_ID = "unauthorized_ledger_id"
    UNAUTHORIZED_KEY_ID = "unauthorized_key_id"
    UNAUTHORIZED_PRODUCER = "unauthorized_producer"
    NON_CANONICAL_PAYLOAD = "non_canonical_payload"
    ENTRY_HASH_MISMATCH = "entry_hash_mismatch"
    UNKNOWN_SIGNING_KEY = "unknown_signing_key"
    SIGNATURE_INVALID = "signature_invalid"
    MISSING_ACTOR_OR_NOTES = "missing_actor_or_notes"
    INVALID_TIMESTAMP = "invalid_timestamp"
    INVALID_PAYLOAD_SCHEMA = "invalid_payload_schema"


@dataclass(frozen=True)
class DroppedEvent:
    """Details passed to the optional on_drop handler when an event fails verification."""

    reason: DropReason
    detail: str
    raw_event: dict[str, Any]
    event: LedgerEntryAppendedEvent | None = None
    event_id: str | None = None


@dataclass(frozen=True)
class ProcessResult:
    """Dapr pub/sub handler result telling the sidecar whether to accept, retry, or drop."""

    action: Literal["SUCCESS", "RETRY", "DROP"]
    detail: str
    incident: SecurityIncident | None = None


class AuthorizationPolicy(Protocol):
    """Structural interface for producer authorization policies."""

    def is_authorized(
        self, app_id: str, ledger_id: str, key_id: str
    ) -> tuple[bool, str | None]: ...


EntryHandler = Callable[
    [LedgerEntryAppendedEvent, TPayload], ProcessResult | None | Awaitable[ProcessResult | None]
]
DropHandler = Callable[[DroppedEvent], ProcessResult | None | Awaitable[ProcessResult | None]]
AttestationHandler = Callable[
    [dict[str, Any]], ProcessResult | None | Awaitable[ProcessResult | None]
]


def _normalize_str_set(value: str | Collection[str] | None) -> frozenset[str] | None:
    if value is None:
        return None
    if isinstance(value, str):
        return frozenset({value})
    return frozenset(value)


async def _maybe_await(result: Any) -> Any:
    if inspect.isawaitable(result):
        return await result
    return result


def _drop_reason_from_policy(reason: str | None) -> DropReason:
    if reason:
        prefix = reason.split(":", 1)[0]
        if prefix == DropReason.UNAUTHORIZED_APP_ID:
            return DropReason.UNAUTHORIZED_APP_ID
        if prefix == DropReason.UNAUTHORIZED_LEDGER_ID:
            return DropReason.UNAUTHORIZED_LEDGER_ID
        if prefix == DropReason.UNAUTHORIZED_KEY_ID:
            return DropReason.UNAUTHORIZED_KEY_ID
    return DropReason.UNAUTHORIZED_PRODUCER


def _drop_reason_from_tamper(reason: str) -> DropReason:
    mapping = {
        "non_canonical_payload": DropReason.NON_CANONICAL_PAYLOAD,
        "entry_hash_mismatch": DropReason.ENTRY_HASH_MISMATCH,
        "unknown_signing_key": DropReason.UNKNOWN_SIGNING_KEY,
        "signature_invalid": DropReason.SIGNATURE_INVALID,
        "unauthorized_key_id": DropReason.UNAUTHORIZED_KEY_ID,
        "unsupported_algorithm": DropReason.UNSUPPORTED_VERSION_OR_ALGORITHM,
    }
    return mapping.get(reason, DropReason.SIGNATURE_INVALID)


class LedgerSubscriber(Generic[TPayload]):
    """Framework-agnostic verified subscriber for ledger-entry Dapr pub/sub topics."""

    def __init__(
        self,
        *,
        key_resolver: KeyResolver,
        on_entry: EntryHandler[TPayload],
        schema: type[BaseModel] | None = None,
        policy: AuthorizationPolicy | None = None,
        expected_app_id: str | Collection[str] | None = None,
        ledger_id: str | Collection[str] | None = None,
        allowed_key_ids: str | Collection[str] | None = None,
        on_drop: DropHandler | None = None,
        on_attestation: AttestationHandler | None = None,
        pubsub_name: str = "pubsub",
        topic: str = "ledger-entries",
        route: str = "/events/ledger-entries",
    ) -> None:
        if schema is not None and not (isinstance(schema, type) and issubclass(schema, BaseModel)):
            raise TypeError("schema must be a Pydantic BaseModel subclass or None")
        clean_pubsub = pubsub_name.strip()
        clean_topic = topic.strip()
        clean_route = route.strip()
        if not clean_pubsub:
            raise ValueError("pubsub_name must not be empty")
        if not clean_topic:
            raise ValueError("topic must not be empty")
        if not clean_route or not clean_route.startswith("/"):
            raise ValueError("route must start with '/' and not be empty")

        self._key_resolver = key_resolver
        self._on_entry = on_entry
        self._schema = schema
        self.policy = policy
        self._expected_app_ids = _normalize_str_set(expected_app_id)
        self._ledger_ids = _normalize_str_set(ledger_id)
        self._allowed_key_ids = _normalize_str_set(allowed_key_ids)
        self._on_drop = on_drop
        self._on_attestation = on_attestation
        self.pubsub_name = clean_pubsub
        self.topic = clean_topic
        self.route = clean_route

    def subscription_config(self) -> dict[str, str]:
        """Return the Dapr programmatic subscription entry for this subscriber."""
        return {
            "pubsubname": self.pubsub_name,
            "topic": self.topic,
            "route": self.route,
        }

    async def handle_bytes(self, raw: bytes) -> ProcessResult:
        """Decode raw JSON bytes and process the resulting event payload."""
        try:
            body = json.loads(raw)
        except (ValueError, RecursionError):
            logger.warning("Malformed JSON body (%d bytes) on %s", len(raw), self.route)
            return await self.handle_event(raw[:4096].decode("utf-8", errors="replace"))
        return await self.handle_event(body)

    async def handle_event(self, payload: Any) -> ProcessResult:
        """Process a Dapr CloudEvent envelope or unwrapped event dict."""
        raw_event = payload.get("data", payload) if isinstance(payload, dict) else payload
        try:
            if not isinstance(raw_event, dict):
                return await self._emit_drop(
                    DropReason.INVALID_EVENT_PAYLOAD,
                    "invalid_event_payload",
                    raw_event={"raw": payload},
                )
            if raw_event.get("event_type") == "head_attestation":
                if self._on_attestation is not None:
                    res = await _maybe_await(self._on_attestation(raw_event))
                    if isinstance(res, ProcessResult):
                        return res
                    return ProcessResult(action="SUCCESS", detail="attestation_handled")
                return ProcessResult(action="SUCCESS", detail="ignored_head_attestation")
            return await self.process_raw_event(raw_event)
        except _TRANSIENT_ERRORS as exc:
            return ProcessResult(action="RETRY", detail=str(exc))

    async def process_raw_event(self, raw_event: dict[str, Any]) -> ProcessResult:
        """Verify and dispatch an unwrapped LedgerEntryAppendedEvent dict."""
        try:
            try:
                event = LedgerEntryAppendedEvent.model_validate(raw_event)
            except ValidationError as exc:
                event_id = raw_event.get("event_id")
                return await self._emit_drop(
                    DropReason.INVALID_EVENT_SCHEMA,
                    f"invalid_event_schema:{exc.error_count()}",
                    raw_event=raw_event,
                    event_id=event_id if isinstance(event_id, str) else None,
                )

            entry = event.entry
            if self._ledger_ids is not None and entry.ledger_id not in self._ledger_ids:
                return ProcessResult(action="SUCCESS", detail="ignored_ledger")

            if event.event_version != 1 or event.algorithm != "ES256":
                return await self._emit_drop(
                    DropReason.UNSUPPORTED_VERSION_OR_ALGORITHM,
                    "unsupported_event_version_or_algorithm",
                    raw_event=raw_event,
                    event=event,
                )

            if self.policy is not None:
                authorized, auth_reason = self.policy.is_authorized(
                    entry.app_id, entry.ledger_id, event.key_id
                )
                if not authorized:
                    return await self._emit_drop(
                        _drop_reason_from_policy(auth_reason),
                        auth_reason or "unauthorized_producer",
                        raw_event=raw_event,
                        event=event,
                    )

            if self._expected_app_ids is not None and entry.app_id not in self._expected_app_ids:
                return await self._emit_drop(
                    DropReason.UNAUTHORIZED_APP_ID,
                    f"unauthorized_app_id:{entry.app_id}",
                    raw_event=raw_event,
                    event=event,
                )

            if self._allowed_key_ids is not None and event.key_id not in self._allowed_key_ids:
                return await self._emit_drop(
                    DropReason.UNAUTHORIZED_KEY_ID,
                    f"unauthorized_key_id:{_cap_str(event.key_id) or ''}",
                    raw_event=raw_event,
                    event=event,
                )

            check = await verify_entry(
                entry,
                entry_hash=event.entry_hash,
                key_id=event.key_id,
                algorithm=event.algorithm,
                signature=event.signature,
                key_resolver=self._key_resolver,
            )
            if not check.is_valid:
                reason_str = check.tamper_reasons[0]
                return await self._emit_drop(
                    _drop_reason_from_tamper(reason_str),
                    reason_str,
                    raw_event=raw_event,
                    event=event,
                )

            if not entry.actor.strip() or not entry.notes.strip():
                return await self._emit_drop(
                    DropReason.MISSING_ACTOR_OR_NOTES,
                    "missing_actor_or_notes",
                    raw_event=raw_event,
                    event=event,
                )

            try:
                normalize_timestamp(entry.timestamp)
            except (TypeError, ValueError):
                return await self._emit_drop(
                    DropReason.INVALID_TIMESTAMP,
                    "invalid_timestamp",
                    raw_event=raw_event,
                    event=event,
                )

            parsed: Any
            if self._schema is not None:
                try:
                    parsed = self._schema.model_validate(entry.payload)
                except ValidationError as exc:
                    return await self._emit_drop(
                        DropReason.INVALID_PAYLOAD_SCHEMA,
                        f"invalid_payload_schema:{exc.error_count()}",
                        raw_event=raw_event,
                        event=event,
                    )
            else:
                parsed = entry.payload

            res = await _maybe_await(self._on_entry(event, parsed))
            if isinstance(res, ProcessResult):
                return res
            return ProcessResult(action="SUCCESS", detail="accepted")
        except _TRANSIENT_ERRORS as exc:
            return ProcessResult(action="RETRY", detail=str(exc))

    async def _emit_drop(
        self,
        reason: DropReason,
        detail: str,
        *,
        raw_event: dict[str, Any],
        event: LedgerEntryAppendedEvent | None = None,
        event_id: str | None = None,
    ) -> ProcessResult:
        dropped = DroppedEvent(
            reason=reason,
            detail=detail,
            raw_event=raw_event,
            event=event,
            event_id=event.event_id if event is not None else event_id,
        )
        if self._on_drop is not None:
            res = await _maybe_await(self._on_drop(dropped))
            if isinstance(res, ProcessResult):
                return res
        return ProcessResult(action="DROP", detail=detail)

    def mount_fastapi(
        self,
        app: Any,
        *,
        app_api_token: str | None = None,
        max_event_bytes: int = 1024 * 1024,
        register_subscribe_route: bool = True,
    ) -> None:
        """Register Dapr pub/sub routes for this subscriber on a FastAPI app."""
        if isinstance(max_event_bytes, bool) or max_event_bytes < 1:
            raise ValueError("max_event_bytes must be >= 1")
        try:
            from fastapi import Depends, HTTPException, Request, status
        except ImportError as exc:
            raise ImportError(
                "mount_fastapi requires the 'fastapi' extra (pip install 'dapr-ledger[fastapi]')"
            ) from exc

        expected_token = app_api_token.strip() or None if app_api_token is not None else None

        def _verify_token(request) -> None:  # type: ignore[no-untyped-def]
            if not expected_token:
                return
            provided = request.headers.get("dapr-api-token", "")
            if not hmac.compare_digest(provided, expected_token):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or missing dapr-api-token header",
                )

        _verify_token.__annotations__ = {"request": Request, "return": None}

        deps = [Depends(_verify_token)]
        if register_subscribe_route:

            @app.get("/dapr/subscribe", dependencies=deps)
            async def _dapr_subscribe() -> list[dict[str, str]]:
                return [self.subscription_config()]

        async def _on_ledger_event(request) -> dict[str, str]:  # type: ignore[no-untyped-def]
            declared = request.headers.get("content-length")
            if (
                declared is not None
                and declared.isascii()
                and declared.isdigit()
                and int(declared) > max_event_bytes
            ):
                raise HTTPException(status_code=413)
            chunks: list[bytes] = []
            total = 0
            async for chunk in request.stream():
                total += len(chunk)
                if total > max_event_bytes:
                    raise HTTPException(status_code=413)
                chunks.append(chunk)
            result = await self.handle_bytes(b"".join(chunks))
            return {"status": result.action}

        _on_ledger_event.__annotations__ = {"request": Request, "return": dict[str, str]}
        app.post(self.route, dependencies=deps)(_on_ledger_event)
