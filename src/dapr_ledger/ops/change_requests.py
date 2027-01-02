from __future__ import annotations

import hashlib
import math
import re
import uuid
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from dapr_ledger._internal import validate_pos_int
from dapr_ledger.errors import PreconditionFailedError
from dapr_ledger.ops.audit import OpsAuditPayload, OpsAuditTrail
from dapr_ledger.ops.change_request_store import (
    ChangeRequestStatus,
    ChangeRequestStore,
    SubjectChangeRequest,
)
from dapr_ledger.ops.config import CapabilityConfig
from dapr_ledger.ops.privacy_ops import (
    PrivacyExecuteResponse,
    PrivacyOpsService,
    _require_local_kek_wrapper,
    _require_non_blank_reason,
    _require_privacy_app,
    _require_privacy_write,
)
from dapr_ledger.ops.registry import ManagedAppRegistry
from dapr_ledger.privacy import normalize_external_id
from dapr_ledger.privacy_admin import get_cache_epoch, get_kek_inventory, rewrap_subject_deks

_EMAIL_LIKE_RE = re.compile(r"\S+@\S+")
_DEFAULT_APPROVAL_TTL_SECONDS = 7 * 86400.0
_MAX_ERROR_LEN = 512

__all__ = ["SubjectChangeRequestService"]


def _to_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _format_utc(dt: datetime) -> str:
    return _to_utc(dt).isoformat().replace("+00:00", "Z")


def _parse_utc_iso(raw: str, *, field_name: str) -> datetime:
    if not isinstance(raw, str) or not (cleaned := raw.strip()):
        raise ValueError(f"{field_name} must be a non-empty ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO-8601 timestamp for {field_name}: {raw!r}") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field_name} must be a timezone-aware ISO-8601 timestamp")
    return parsed.astimezone(UTC)


def _parse_scheduled_for(raw: str | None, *, now: datetime) -> str | None:
    if raw is None:
        return None
    parsed = _parse_utc_iso(raw, field_name="scheduled_for")
    if parsed < now:
        raise ValueError(
            "scheduled_for must be in the future (or omit for immediate execution on approval)"
        )
    return _format_utc(parsed)


def _require_actor(actor: str) -> str:
    if not isinstance(actor, str) or not (cleaned := actor.strip()):
        raise ValueError("actor must be a non-empty string")
    return cleaned


def _ensure_different_admin(requested_by: str, actor: str, *, verb: str) -> str:
    clean_actor = _require_actor(actor)
    if clean_actor.lower() == requested_by.strip().lower():
        raise PermissionError(f"Self-{verb} is forbidden; a second admin must {verb} this request")
    return clean_actor


def _rename_aad(app_id: str, request_id: str) -> str:
    return f"dapr-ledger:ops:change-request:{app_id}:{request_id}:new_external_id"


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _safe_error(exc: Exception, *secrets: str | None) -> str:
    msg = str(exc) or type(exc).__name__
    for secret in secrets:
        if secret:
            msg = msg.replace(secret, "[REDACTED]")
    return _EMAIL_LIKE_RE.sub("[REDACTED]", msg)[:_MAX_ERROR_LEN]


def _request_target_ref(req: SubjectChangeRequest) -> str:
    if req.subject_id is not None:
        return req.subject_id
    target_key_id = str(req.plan_summary.get("target_key_id", "active"))
    return f"kek:{req.source_key_id or 'any'}->{target_key_id}"


class SubjectChangeRequestService:
    """Dual-approval and scheduled workflow service for rename, GDPR erase, and KEK re-wrap."""

    def __init__(
        self,
        registry: ManagedAppRegistry,
        privacy_ops: PrivacyOpsService,
        store: ChangeRequestStore,
        audit_trail: OpsAuditTrail | None = None,
        capabilities: CapabilityConfig | None = None,
        *,
        approval_ttl_seconds: float = _DEFAULT_APPROVAL_TTL_SECONDS,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if (
            isinstance(approval_ttl_seconds, bool)
            or not math.isfinite(approval_ttl_seconds)
            or approval_ttl_seconds <= 0
        ):
            raise ValueError("approval_ttl_seconds must be finite and > 0")
        self._registry = registry
        self._privacy_ops = privacy_ops
        self._store = store
        self._audit_trail = audit_trail
        self._capabilities = capabilities or CapabilityConfig()
        self._approval_ttl_seconds = float(approval_ttl_seconds)
        self._clock: Callable[[], datetime] = (
            (lambda: datetime.now(UTC)) if clock is None else clock
        )

    def _now(self) -> datetime:
        return _to_utc(self._clock())

    def _expiry_iso(self, now: datetime) -> str:
        return _format_utc(now + timedelta(seconds=self._approval_ttl_seconds))

    async def _record_audit(
        self,
        *,
        action: str,
        app_id: str,
        target_ref: str,
        actor: str,
        roles: Sequence[str],
        reason: str,
        summary: dict[str, Any],
        outcome: Literal["succeeded", "failed", "partial"] = "succeeded",
    ) -> str | None:
        if self._audit_trail is None:
            return None
        entry = await self._audit_trail.record(
            OpsAuditPayload(
                action=action,
                operator_actor=actor,
                operator_roles=tuple(roles),
                target_app_id=app_id,
                target_ref=target_ref,
                reason=reason,
                outcome=outcome,
                summary=summary,
            )
        )
        return entry.entry_hash

    async def _require_request(
        self, app_id: str, request_id: str
    ) -> tuple[SubjectChangeRequest, str]:
        loaded = await self._store.get(app_id, request_id)
        if loaded is None:
            raise FileNotFoundError(f"Change request {request_id!r} not found")
        return loaded

    async def _expire_if_overdue(
        self, req: SubjectChangeRequest, etag: str, *, now: datetime
    ) -> tuple[SubjectChangeRequest, str]:
        if req.status != "pending_approval":
            return req, etag
        if now <= _parse_utc_iso(req.approval_expires_at, field_name="approval_expires_at"):
            return req, etag
        expired = req.model_copy(update={"status": "expired", "encrypted_new_external_id": None})
        try:
            new_etag = await self._store.update_cas(expired, etag)
            return expired, new_etag
        except PreconditionFailedError:
            return await self._require_request(req.app_id, req.request_id)

    async def _persist_created(
        self, req: SubjectChangeRequest, *, roles: Sequence[str]
    ) -> SubjectChangeRequest:
        await self._store.create(req)
        await self._record_audit(
            action="subject_request_created",
            app_id=req.app_id,
            target_ref=_request_target_ref(req),
            actor=req.requested_by,
            roles=roles,
            reason=req.reason,
            summary={
                "request_id": req.request_id,
                "action": req.action,
                "requested_by": req.requested_by,
                "scheduled_for": req.scheduled_for,
                "approval_expires_at": req.approval_expires_at,
            },
        )
        return req

    async def create_rename_request(
        self,
        app_id: str,
        old_external_id: str,
        new_external_id: str,
        *,
        reason: str,
        scheduled_for: str | None = None,
        actor: str,
        roles: Sequence[str] = (),
    ) -> SubjectChangeRequest:
        """Create a pending dual-approval rename request storing only encrypted new_external_id."""
        _, store, privacy = _require_privacy_app(self._registry, app_id)
        _require_privacy_write(self._capabilities)
        clean_reason = _require_non_blank_reason(reason)
        clean_actor = _require_actor(actor)
        now = self._now()
        sched = _parse_scheduled_for(scheduled_for, now=now)
        old_n = normalize_external_id(old_external_id)
        new_n = normalize_external_id(new_external_id)
        if old_n == new_n:
            raise ValueError("new_external_id must differ from old_external_id")
        rec = await store.get_by_external_id(old_n)
        if rec is None:
            raise FileNotFoundError("Subject not found")
        if await store.get_by_external_id(new_n) is not None:
            raise ValueError("Target external_id already exists")
        cache_epoch = await get_cache_epoch(store)
        req_id = uuid.uuid4().hex
        enc_new = await privacy.encrypt_text(
            rec.subject_id, new_n, by_subject_id=True, aad=_rename_aad(app_id, req_id)
        )
        plan_summary: dict[str, Any] = {
            "subject_id": rec.subject_id,
            "ledger_count": len(rec.stream_epochs),
            "stream_epochs": dict(rec.stream_epochs),
            "cache_epoch": cache_epoch,
            "warnings": [
                "Executing rename bumps cache_epoch so CachingSubjectStore replicas "
                "evict stale entries on their next poll."
            ],
            "new_external_id_sha256": _sha256_hex(new_n),
        }
        req = SubjectChangeRequest(
            request_id=req_id,
            app_id=app_id,
            action="subject_rename",
            status="pending_approval",
            subject_id=rec.subject_id,
            encrypted_new_external_id=enc_new,
            plan_summary=plan_summary,
            reason=clean_reason,
            requested_by=clean_actor,
            requested_at=_format_utc(now),
            scheduled_for=sched,
            approval_expires_at=self._expiry_iso(now),
        )
        return await self._persist_created(req, roles=roles)

    async def create_erase_request(
        self,
        app_id: str,
        *,
        external_id: str | None = None,
        subject_id: str | None = None,
        reason: str,
        scheduled_for: str | None = None,
        actor: str,
        roles: Sequence[str] = (),
    ) -> SubjectChangeRequest:
        """Create a pending dual-approval GDPR erasure request storing only opaque subject_id."""
        _require_privacy_app(self._registry, app_id)
        _require_privacy_write(self._capabilities)
        clean_reason = _require_non_blank_reason(reason)
        clean_actor = _require_actor(actor)
        now = self._now()
        sched = _parse_scheduled_for(scheduled_for, now=now)
        detail = await self._privacy_ops.get_subject_detail(
            app_id, external_id=external_id, subject_id=subject_id
        )
        warnings = [
            "Irreversible GDPR crypto-shredding: deleting the subject DEK permanently "
            "renders encrypted notes and payloads unreadable.",
            "Database backups, PITR snapshots, and WAL archives may retain wrapped DEKs "
            "until retention expires.",
        ]
        if detail.total_unpublished > 0:
            warnings.append(
                f"Outbox lag warning: {detail.total_unpublished} unpublished entry(ies) remain."
            )
        plan_summary: dict[str, Any] = {
            "ledger_count": len({s.ledger_id for s in detail.streams}),
            "stream_count": len(detail.streams),
            "total_entries": detail.total_entries,
            "total_unpublished": detail.total_unpublished,
            "stream_epochs": dict(detail.stream_epochs),
            "warnings": warnings,
        }
        req = SubjectChangeRequest(
            request_id=uuid.uuid4().hex,
            app_id=app_id,
            action="subject_erase",
            status="pending_approval",
            subject_id=detail.subject_id,
            plan_summary=plan_summary,
            reason=clean_reason,
            requested_by=clean_actor,
            requested_at=_format_utc(now),
            scheduled_for=sched,
            approval_expires_at=self._expiry_iso(now),
        )
        return await self._persist_created(req, roles=roles)

    async def create_rewrap_request(
        self,
        app_id: str,
        *,
        source_key_id: str | None = None,
        batch_size: int = 200,
        reason: str,
        scheduled_for: str | None = None,
        actor: str,
        roles: Sequence[str] = (),
    ) -> SubjectChangeRequest:
        """Create a pending dual-approval KEK re-wrap request backed by a dry-run preview."""
        app, store, _ = _require_privacy_app(self._registry, app_id)
        _require_privacy_write(self._capabilities)
        clean_reason = _require_non_blank_reason(reason)
        clean_actor = _require_actor(actor)
        now = self._now()
        sched = _parse_scheduled_for(scheduled_for, now=now)
        validate_pos_int("batch_size", batch_size)
        wrapper = _require_local_kek_wrapper(app)
        preview = await rewrap_subject_deks(
            store, wrapper, source_key_id=source_key_id, batch_size=batch_size, dry_run=True
        )
        inv = await get_kek_inventory(store)
        loaded_set = set(wrapper.key_ids)
        unloaded = sorted(k for k in inv.counts if k not in loaded_set)
        warnings: list[str] = []
        if unloaded:
            warnings.append(
                f"Unloaded KEK key_id(s) present in subject store: {', '.join(unloaded)}"
            )
        if preview.remaining_source_count > batch_size:
            left = preview.remaining_source_count - batch_size
            warnings.append(f"{left} matching subject(s) will remain after this batch.")
        plan_summary: dict[str, Any] = {
            "source_key_id": source_key_id,
            "target_key_id": preview.target_key_id,
            "batch_size": batch_size,
            "scanned": preview.scanned,
            "would_rewrap": min(batch_size, preview.remaining_source_count),
            "remaining_source_count": preview.remaining_source_count,
            "warnings": warnings,
        }
        req = SubjectChangeRequest(
            request_id=uuid.uuid4().hex,
            app_id=app_id,
            action="kek_rewrap",
            status="pending_approval",
            source_key_id=source_key_id,
            batch_size=batch_size,
            plan_summary=plan_summary,
            reason=clean_reason,
            requested_by=clean_actor,
            requested_at=_format_utc(now),
            scheduled_for=sched,
            approval_expires_at=self._expiry_iso(now),
        )
        return await self._persist_created(req, roles=roles)

    async def get_request(self, app_id: str, request_id: str) -> SubjectChangeRequest:
        """Fetch one change request, lazily expiring overdue pending_approval records."""
        req, etag = await self._require_request(app_id, request_id)
        updated, _ = await self._expire_if_overdue(req, etag, now=self._now())
        return updated

    async def list_requests(
        self,
        app_id: str | None = None,
        *,
        status: ChangeRequestStatus | None = None,
        limit: int = 100,
    ) -> list[SubjectChangeRequest]:
        """List change requests newest-first while lazily expiring overdue pending_approval rows."""
        now = self._now()
        query_status = None if status in (None, "pending_approval", "expired") else status
        raw_items = await self._store.list_requests(app_id, status=query_status, limit=limit)
        items: list[SubjectChangeRequest] = []
        for item in raw_items:
            if item.status == "pending_approval" and now > _parse_utc_iso(
                item.approval_expires_at, field_name="approval_expires_at"
            ):
                loaded = await self._store.get(item.app_id, item.request_id)
                if loaded is not None:
                    item, _ = await self._expire_if_overdue(loaded[0], loaded[1], now=now)
            if status is None or item.status == status:
                items.append(item)
        return items[:limit]

    async def approve_request(
        self,
        app_id: str,
        request_id: str,
        *,
        actor: str,
        roles: Sequence[str] = (),
        comment: str | None = None,
    ) -> SubjectChangeRequest:
        """Approve a pending request as a distinct second admin; execute immediately if due."""
        _require_privacy_write(self._capabilities)
        req, etag = await self._require_request(app_id, request_id)
        now = self._now()
        req, etag = await self._expire_if_overdue(req, etag, now=now)
        if req.status == "expired":
            raise ValueError("Change request approval window has expired")
        if req.status != "pending_approval":
            raise ValueError(f"Cannot approve request in status {req.status!r}")
        approver = _ensure_different_admin(req.requested_by, actor, verb="approve")
        clean_comment = (comment.strip() or None) if isinstance(comment, str) else None
        approved = req.model_copy(
            update={
                "status": "approved",
                "approved_by": approver,
                "approved_at": _format_utc(now),
                "approval_comment": clean_comment,
            }
        )
        await self._store.update_cas(approved, etag)
        await self._record_audit(
            action="subject_request_approved",
            app_id=approved.app_id,
            target_ref=_request_target_ref(approved),
            actor=approver,
            roles=roles,
            reason=clean_comment or approved.reason,
            summary={
                "request_id": approved.request_id,
                "action": approved.action,
                "requested_by": approved.requested_by,
                "approved_by": approver,
                "scheduled_for": approved.scheduled_for,
            },
        )
        if (
            approved.scheduled_for is None
            or _parse_utc_iso(approved.scheduled_for, field_name="scheduled_for") <= self._now()
        ):
            return await self.execute_request(app_id, request_id, executed_by=approver, roles=roles)
        return approved

    async def reject_request(
        self,
        app_id: str,
        request_id: str,
        *,
        actor: str,
        roles: Sequence[str] = (),
        reason: str,
    ) -> SubjectChangeRequest:
        """Reject a pending request as a distinct second admin and scrub any encrypted payload."""
        _require_privacy_write(self._capabilities)
        clean_reason = _require_non_blank_reason(reason)
        req, etag = await self._require_request(app_id, request_id)
        now = self._now()
        req, etag = await self._expire_if_overdue(req, etag, now=now)
        if req.status == "expired":
            raise ValueError("Change request approval window has expired")
        if req.status != "pending_approval":
            raise ValueError(f"Cannot reject request in status {req.status!r}")
        rejector = _ensure_different_admin(req.requested_by, actor, verb="reject")
        rejected = req.model_copy(
            update={
                "status": "rejected",
                "encrypted_new_external_id": None,
                "rejected_by": rejector,
                "rejected_at": _format_utc(now),
                "rejection_reason": clean_reason,
            }
        )
        await self._store.update_cas(rejected, etag)
        await self._record_audit(
            action="subject_request_rejected",
            app_id=rejected.app_id,
            target_ref=_request_target_ref(rejected),
            actor=rejector,
            roles=roles,
            reason=clean_reason,
            summary={
                "request_id": rejected.request_id,
                "action": rejected.action,
                "requested_by": rejected.requested_by,
                "rejected_by": rejector,
            },
        )
        return rejected

    async def cancel_request(
        self,
        app_id: str,
        request_id: str,
        *,
        actor: str,
        roles: Sequence[str] = (),
        reason: str,
    ) -> SubjectChangeRequest:
        """Cancel a pending or approved (not yet executing) request and scrub encrypted payload."""
        _require_privacy_write(self._capabilities)
        clean_reason = _require_non_blank_reason(reason)
        clean_actor = _require_actor(actor)
        req, etag = await self._require_request(app_id, request_id)
        now = self._now()
        req, etag = await self._expire_if_overdue(req, etag, now=now)
        if req.status not in ("pending_approval", "approved"):
            raise ValueError(f"Cannot cancel request in status {req.status!r}")
        cancelled = req.model_copy(
            update={
                "status": "cancelled",
                "encrypted_new_external_id": None,
                "cancelled_by": clean_actor,
                "cancelled_at": _format_utc(now),
                "cancellation_reason": clean_reason,
            }
        )
        await self._store.update_cas(cancelled, etag)
        await self._record_audit(
            action="subject_request_cancelled",
            app_id=cancelled.app_id,
            target_ref=_request_target_ref(cancelled),
            actor=clean_actor,
            roles=roles,
            reason=clean_reason,
            summary={
                "request_id": cancelled.request_id,
                "action": cancelled.action,
                "requested_by": cancelled.requested_by,
                "cancelled_by": clean_actor,
            },
        )
        return cancelled

    async def _run_claimed_mutation(
        self,
        req: SubjectChangeRequest,
        *,
        executed_by: str,
        roles: Sequence[str],
        secrets: list[str],
    ) -> PrivacyExecuteResponse:
        approved_by = req.approved_by
        if not approved_by:
            raise ValueError("Change request is missing approved_by provenance")
        if req.action == "subject_rename":
            if not req.subject_id or not req.encrypted_new_external_id:
                raise ValueError("Rename request is missing subject_id or encrypted payload")
            _, store, privacy = _require_privacy_app(self._registry, req.app_id)
            rec = await store.get_by_subject_id(req.subject_id)
            if rec is None:
                raise FileNotFoundError("Subject was erased before scheduled rename executed")
            secrets.append(rec.external_id)
            new_ext = await privacy.decrypt_text(
                req.encrypted_new_external_id, aad=_rename_aad(req.app_id, req.request_id)
            )
            secrets.append(new_ext)
            return await self._privacy_ops.apply_approved_rename(
                req.app_id,
                req.subject_id,
                new_ext,
                reason=req.reason,
                requested_by=req.requested_by,
                approved_by=approved_by,
                request_id=req.request_id,
                scheduled_for=req.scheduled_for,
                executed_by=executed_by,
                roles=roles,
            )
        if req.action == "subject_erase":
            if not req.subject_id:
                raise ValueError("Erase request is missing subject_id")
            return await self._privacy_ops.apply_approved_erase(
                req.app_id,
                req.subject_id,
                reason=req.reason,
                requested_by=req.requested_by,
                approved_by=approved_by,
                request_id=req.request_id,
                scheduled_for=req.scheduled_for,
                executed_by=executed_by,
                roles=roles,
            )
        if req.batch_size is None:
            raise ValueError("Rewrap request is missing batch_size")
        return await self._privacy_ops.apply_approved_rewrap(
            req.app_id,
            source_key_id=req.source_key_id,
            batch_size=req.batch_size,
            reason=req.reason,
            requested_by=req.requested_by,
            approved_by=approved_by,
            request_id=req.request_id,
            scheduled_for=req.scheduled_for,
            executed_by=executed_by,
            roles=roles,
        )

    async def execute_request(
        self,
        app_id: str,
        request_id: str,
        *,
        executed_by: str = "scheduler",
        roles: Sequence[str] = (),
    ) -> SubjectChangeRequest:
        """Atomically claim and execute one due approved request, scrubbing encrypted payload."""
        _require_privacy_write(self._capabilities)
        clean_exec = _require_actor(executed_by)
        req, etag = await self._require_request(app_id, request_id)
        if req.status != "approved":
            raise ValueError(f"Cannot execute request in status {req.status!r}")
        now = self._now()
        if (
            req.scheduled_for is not None
            and _parse_utc_iso(req.scheduled_for, field_name="scheduled_for") > now
        ):
            raise ValueError("Request is not due for execution yet")
        claimed = req.model_copy(update={"status": "executing", "executed_by": clean_exec})
        claimed_etag = await self._store.update_cas(claimed, etag)
        secrets: list[str] = []
        try:
            resp = await self._run_claimed_mutation(
                claimed, executed_by=clean_exec, roles=roles, secrets=secrets
            )
        except Exception as exc:
            safe_err = _safe_error(exc, *secrets)
            audit_hash = await self._record_audit(
                action="subject_request_failed",
                app_id=claimed.app_id,
                target_ref=_request_target_ref(claimed),
                actor=clean_exec,
                roles=roles,
                reason=claimed.reason,
                outcome="failed",
                summary={
                    "request_id": claimed.request_id,
                    "action": claimed.action,
                    "requested_by": claimed.requested_by,
                    "approved_by": claimed.approved_by,
                    "scheduled_for": claimed.scheduled_for,
                    "executed_by": clean_exec,
                    "error": safe_err,
                },
            )
            failed = claimed.model_copy(
                update={
                    "status": "failed",
                    "encrypted_new_external_id": None,
                    "executed_at": _format_utc(self._now()),
                    "executed_by": clean_exec,
                    "error": safe_err,
                    "audit_entry_hash": audit_hash,
                }
            )
            await self._store.update_cas(failed, claimed_etag)
            return failed
        done = claimed.model_copy(
            update={
                "status": "executed",
                "encrypted_new_external_id": None,
                "executed_at": _format_utc(self._now()),
                "executed_by": clean_exec,
                "result": resp.result,
                "audit_entry_hash": resp.audit_entry_hash,
            }
        )
        await self._store.update_cas(done, claimed_etag)
        return done

    async def execute_due_requests(self, app_id: str | None = None) -> list[SubjectChangeRequest]:
        """Expire overdue pending requests and execute all due approved requests with CAS."""
        await self.list_requests(app_id, status="pending_approval", limit=1000)
        now = self._now()
        approved = await self._store.list_requests(app_id, status="approved", limit=1000)
        outcomes: list[SubjectChangeRequest] = []
        for req in approved:
            if (
                req.scheduled_for is not None
                and _parse_utc_iso(req.scheduled_for, field_name="scheduled_for") > now
            ):
                continue
            try:
                outcomes.append(
                    await self.execute_request(req.app_id, req.request_id, executed_by="scheduler")
                )
            except PreconditionFailedError:
                continue
        return outcomes
