from __future__ import annotations

import hashlib
import hmac
from collections.abc import Sequence
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from dapr_ledger._internal import validate_pos_int
from dapr_ledger.ops.audit import OpsAuditPayload, OpsAuditTrail
from dapr_ledger.ops.config import CapabilityConfig
from dapr_ledger.ops.registry import AppResources, ManagedAppRegistry
from dapr_ledger.ops.tokens import ConfirmationTokenManager, TokenError, compute_plan_digest
from dapr_ledger.privacy import (
    LocalAesKeyWrapper,
    PrivacyManager,
    SubjectRecord,
    SubjectStore,
    normalize_external_id,
    normalize_raw_entry,
)
from dapr_ledger.privacy_admin import (
    bump_cache_epoch,
    get_cache_epoch,
    get_kek_inventory,
    list_subjects,
    parse_wrapped_dek_key_id,
    rewrap_subject_deks,
)
from dapr_ledger.storage_ops import StreamOutboxStatus, list_outbox_status

_ACTION_RENAME = "subject_rename"
_ACTION_ERASE = "subject_erase"
_ACTION_REWRAP = "kek_rewrap"

__all__ = [
    "KekInventoryView",
    "PrivacyExecuteResponse",
    "PrivacyOpsService",
    "PrivacyPlanResponse",
    "SubjectDetailView",
    "SubjectEpochStreamInfo",
]


class SubjectEpochStreamInfo(BaseModel):
    """Per-ledger, per-epoch storage, outbox, and watermark summary for one subject stream."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ledger_id: str
    stream_key: str
    epoch_label: Literal["active", "retired"]
    head_version: int
    published_through: int
    unpublished_count: int
    watermark_version: int | None


class SubjectDetailView(BaseModel):
    """Full multi-ledger, multi-epoch detail view for one registered subject."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    app_id: str
    subject_id: str
    external_id: str
    kek_key_id: str | None
    stream_epochs: dict[str, str]
    streams: tuple[SubjectEpochStreamInfo, ...]
    total_entries: int
    total_unpublished: int
    cache_epoch: int


class KekInventoryView(BaseModel):
    """KEK key_id counts cross-referenced against the app's loaded LocalAesKeyWrapper keys."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    app_id: str
    counts: dict[str, int]
    total_subjects: int
    unprefixed_count: int
    active_key_id: str | None
    loaded_key_ids: tuple[str, ...]
    safe_to_retire_key_ids: tuple[str, ...]
    unloaded_warning_key_ids: tuple[str, ...]
    cache_epoch: int


class PrivacyPlanResponse(BaseModel):
    """Dry-run plan and single-use confirmation token for a mutating privacy operation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action: str
    app_id: str
    target: str
    plan: dict[str, Any]
    warnings: tuple[str, ...]
    confirm_token: str
    expires_at: str
    plan_digest: str


class PrivacyExecuteResponse(BaseModel):
    """Result returned after executing a confirmed, audited privacy lifecycle mutation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action: str
    app_id: str
    target_ref: str
    result: dict[str, Any]
    cache_epoch: int
    audit_entry_hash: str | None


def _require_privacy_app(
    registry: ManagedAppRegistry, app_id: str
) -> tuple[AppResources, SubjectStore, PrivacyManager]:
    app = registry.app(app_id)
    if not app.config.privacy_enabled or app.subject_store is None or app.privacy is None:
        raise ValueError(f"Privacy is not enabled for app {app_id!r}")
    return app, app.subject_store, app.privacy


def _require_privacy_write(capabilities: CapabilityConfig) -> None:
    if not capabilities.enable_privacy_write:
        raise PermissionError("OPS_ENABLE_PRIVACY_WRITE is disabled")


def _require_inline_privacy_write(capabilities: CapabilityConfig) -> None:
    _require_privacy_write(capabilities)
    if capabilities.require_dual_approval:
        raise PermissionError(
            "OPS_REQUIRE_DUAL_APPROVAL is enabled; submit a subject change request "
            "for second-admin approval instead"
        )


def _provenance_summary(
    *,
    requested_by: str,
    approved_by: str,
    request_id: str,
    scheduled_for: str | None,
    executed_by: str,
) -> dict[str, Any]:
    return {
        "requested_by": requested_by,
        "approved_by": approved_by,
        "request_id": request_id,
        "scheduled_for": scheduled_for,
        "executed_by": executed_by,
    }


def _require_non_blank_reason(reason: str) -> str:
    if not isinstance(reason, str) or not (cleaned := reason.strip()):
        raise ValueError("reason must be a non-empty string")
    return cleaned


def _require_local_kek_wrapper(app: AppResources) -> LocalAesKeyWrapper:
    if not isinstance(app.key_wrapper, LocalAesKeyWrapper):
        raise ValueError(
            f"App {app.config.app_id!r} requires a LocalAesKeyWrapper for KEK operations"
        )
    return app.key_wrapper


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _verify_plan_digest(expected_digest: str, actual_digest: str) -> None:
    if not hmac.compare_digest(expected_digest, actual_digest):
        raise TokenError("Plan state changed since confirmation token was issued")


def _rename_digest(subject_id: str, old_ext: str, new_ext: str) -> str:
    return compute_plan_digest(
        {
            "subject_id": subject_id,
            "old_external_id_sha256": _sha256_hex(old_ext),
            "new_external_id_sha256": _sha256_hex(new_ext),
        }
    )


def _erase_digest(detail: SubjectDetailView) -> str:
    return compute_plan_digest(
        {
            "subject_id": detail.subject_id,
            "stream_epochs": detail.stream_epochs,
            "total_entries": detail.total_entries,
            "total_unpublished": detail.total_unpublished,
        }
    )


def _rewrap_digest(source_key_id: str | None, target_key_id: str, batch_size: int) -> str:
    return compute_plan_digest(
        {
            "source_key_id": source_key_id,
            "target_key_id": target_key_id,
            "batch_size": batch_size,
        }
    )


async def _resolve_subject(
    store: SubjectStore,
    *,
    external_id: str | None,
    subject_id: str | None,
) -> SubjectRecord:
    if (external_id is None) == (subject_id is None):
        raise ValueError("Specify exactly one of external_id or subject_id")
    if external_id is not None:
        rec = await store.get_by_external_id(normalize_external_id(external_id))
        if rec is None:
            raise FileNotFoundError("Subject not found")
        return rec
    sid = subject_id.strip() if isinstance(subject_id, str) else ""
    if not sid:
        raise ValueError("subject_id must be a non-empty string")
    rec = await store.get_by_subject_id(sid)
    if rec is None:
        raise FileNotFoundError(f"Subject {sid!r} not found")
    return rec


async def _build_stream_info(
    app: AppResources,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    epoch_label: Literal["active", "retired"],
    status: StreamOutboxStatus | None,
) -> SubjectEpochStreamInfo:
    wm = (
        await app.watermark_store.get_watermark(app_id, ledger_id, stream_key)
        if app.watermark_store is not None
        else None
    )
    return SubjectEpochStreamInfo(
        ledger_id=ledger_id,
        stream_key=stream_key,
        epoch_label=epoch_label,
        head_version=status.head_version if status is not None else 0,
        published_through=status.published_through if status is not None else 0,
        unpublished_count=status.unpublished_count if status is not None else 0,
        watermark_version=wm.verified_version if wm is not None else None,
    )


async def _collect_subject_streams(
    app: AppResources,
    app_id: str,
    rec: SubjectRecord,
) -> tuple[SubjectEpochStreamInfo, ...]:
    streams: list[SubjectEpochStreamInfo] = []
    for lcfg in app.config.ledgers:
        policy = lcfg.build_privacy_policy()
        if policy is None:
            continue
        lid = lcfg.ledger_id
        outbox_by_sk = {st.stream_key: st for st in await list_outbox_status(app.storage, lid)}
        if policy.pseudonymize_stream_key:
            active_sk = rec.active_stream_key(lid)
            for sk in rec.epoch_stream_keys(lid):
                st = outbox_by_sk.get(sk)
                if st is None and sk != active_sk:
                    continue
                label: Literal["active", "retired"] = "active" if sk == active_sk else "retired"
                streams.append(await _build_stream_info(app, app_id, lid, sk, label, st))
        else:
            heads = await app.storage.list_stream_heads(lid)
            for sk in sorted(heads):
                if normalize_raw_entry(heads[sk]).get("actor") != rec.subject_id:
                    continue
                streams.append(
                    await _build_stream_info(app, app_id, lid, sk, "active", outbox_by_sk.get(sk))
                )
    return tuple(streams)


class PrivacyOpsService:
    """Subject inspection and guarded 2-step rename, GDPR erasure, and KEK re-wrap operations."""

    def __init__(
        self,
        registry: ManagedAppRegistry,
        tokens: ConfirmationTokenManager,
        audit_trail: OpsAuditTrail | None = None,
        capabilities: CapabilityConfig | None = None,
    ) -> None:
        self._registry = registry
        self._tokens = tokens
        self._audit_trail = audit_trail
        self._capabilities = capabilities or CapabilityConfig()

    async def _record_audit(
        self,
        *,
        action: str,
        app_id: str,
        target_ref: str,
        actor: str,
        roles: Sequence[str],
        reason: str,
        plan_digest: str | None,
        summary: dict[str, Any],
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
                plan_digest=plan_digest,
                outcome="succeeded",
                summary=summary,
            )
        )
        return entry.entry_hash

    async def list_subjects(
        self,
        app_id: str,
        *,
        query: str | None = None,
        kek_key_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List subject summaries for app_id without exposing wrapped DEKs."""
        _, store, _ = _require_privacy_app(self._registry, app_id)
        page = await list_subjects(
            store, query=query, kek_key_id=kek_key_id, limit=limit, offset=offset
        )
        cache_epoch = await get_cache_epoch(store)
        return {
            "app_id": app_id,
            "items": [
                {
                    "subject_id": item.subject_id,
                    "external_id": item.external_id,
                    "kek_key_id": item.kek_key_id,
                    "stream_epochs": dict(item.stream_epochs),
                }
                for item in page.items
            ],
            "total": page.total,
            "limit": page.limit,
            "offset": page.offset,
            "has_more": page.has_more,
            "cache_epoch": cache_epoch,
        }

    async def get_subject_detail(
        self,
        app_id: str,
        *,
        external_id: str | None = None,
        subject_id: str | None = None,
    ) -> SubjectDetailView:
        """Inspect subject epochs, outbox lag, and watermarks across all configured ledgers.

        For non-pseudonymized stream ledgers (config_ledger), matching inspects stream heads
        via list_stream_heads to avoid N+1 history scans.
        """
        app, store, _ = _require_privacy_app(self._registry, app_id)
        rec = await _resolve_subject(store, external_id=external_id, subject_id=subject_id)
        streams = await _collect_subject_streams(app, app_id, rec)
        cache_epoch = await get_cache_epoch(store)
        return SubjectDetailView(
            app_id=app_id,
            subject_id=rec.subject_id,
            external_id=rec.external_id,
            kek_key_id=parse_wrapped_dek_key_id(rec.wrapped_dek),
            stream_epochs=dict(rec.stream_epochs),
            streams=streams,
            total_entries=sum(s.head_version for s in streams),
            total_unpublished=sum(s.unpublished_count for s in streams),
            cache_epoch=cache_epoch,
        )

    async def get_kek_inventory(self, app_id: str) -> KekInventoryView:
        """Report wrapped-DEK KEK counts cross-referenced with loaded LocalAesKeyWrapper keys."""
        app, store, _ = _require_privacy_app(self._registry, app_id)
        inv = await get_kek_inventory(store)
        cache_epoch = await get_cache_epoch(store)
        if isinstance(app.key_wrapper, LocalAesKeyWrapper):
            active_key_id: str | None = app.key_wrapper.active_key_id
            loaded_key_ids = app.key_wrapper.key_ids
            loaded_set = set(loaded_key_ids)
            safe_to_retire = tuple(
                sorted(
                    k for k in loaded_key_ids if k != active_key_id and inv.counts.get(k, 0) == 0
                )
            )
            unloaded_warnings = tuple(sorted(k for k in inv.counts if k not in loaded_set))
        else:
            active_key_id = None
            loaded_key_ids = ()
            safe_to_retire = ()
            unloaded_warnings = ()
        return KekInventoryView(
            app_id=app_id,
            counts=dict(inv.counts),
            total_subjects=inv.total_subjects,
            unprefixed_count=inv.unprefixed_count,
            active_key_id=active_key_id,
            loaded_key_ids=loaded_key_ids,
            safe_to_retire_key_ids=safe_to_retire,
            unloaded_warning_key_ids=unloaded_warnings,
            cache_epoch=cache_epoch,
        )

    async def plan_rename(
        self,
        app_id: str,
        old_external_id: str,
        new_external_id: str,
        *,
        actor: str,
    ) -> PrivacyPlanResponse:
        """Validate a subject rename and issue a single-use token bound to subject_id."""
        _, store, _ = _require_privacy_app(self._registry, app_id)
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
        digest = _rename_digest(rec.subject_id, old_n, new_n)
        issued = self._tokens.issue(
            actor=actor,
            action=_ACTION_RENAME,
            app_id=app_id,
            target=rec.subject_id,
            plan_digest=digest,
        )
        plan = {
            "subject_id": rec.subject_id,
            "stream_epochs": dict(rec.stream_epochs),
            "affected_ledger_count": len(rec.stream_epochs),
            "cache_epoch": cache_epoch,
        }
        warnings = (
            "Executing rename bumps cache_epoch so CachingSubjectStore replicas "
            "automatically evict stale entries on their next poll.",
        )
        return PrivacyPlanResponse(
            action=_ACTION_RENAME,
            app_id=app_id,
            target=rec.subject_id,
            plan=plan,
            warnings=warnings,
            confirm_token=issued.token,
            expires_at=issued.expires_at,
            plan_digest=issued.plan_digest,
        )

    async def _do_rename(
        self, app_id: str, *, store: SubjectStore, privacy: PrivacyManager,
        rec: SubjectRecord, new_n: str, reason: str, actor: str, roles: Sequence[str],
        plan_digest: str | None, extra: dict[str, Any] | None = None,
    ) -> PrivacyExecuteResponse:  # fmt: skip
        renamed_sid = await privacy.rename_subject(rec.external_id, new_n)
        if renamed_sid is None:
            raise FileNotFoundError("Subject not found")
        new_epoch = await bump_cache_epoch(store)
        result = {"subject_id": renamed_sid, "ledger_count": len(rec.stream_epochs)}
        audit_hash = await self._record_audit(
            action=_ACTION_RENAME, app_id=app_id, target_ref=renamed_sid,
            actor=actor, roles=roles, reason=reason, plan_digest=plan_digest,
            summary={**result, "cache_epoch": new_epoch, **(extra or {})},
        )  # fmt: skip
        return PrivacyExecuteResponse(
            action=_ACTION_RENAME, app_id=app_id, target_ref=renamed_sid,
            result=result, cache_epoch=new_epoch, audit_entry_hash=audit_hash,
        )  # fmt: skip

    async def execute_rename(
        self, app_id: str, old_external_id: str, new_external_id: str, *,
        confirm_token: str, reason: str, actor: str, roles: Sequence[str] = (),
    ) -> PrivacyExecuteResponse:  # fmt: skip
        """Execute a confirmed rename, bump cache_epoch, and write a GDPR-safe audit entry."""
        _, store, privacy = _require_privacy_app(self._registry, app_id)
        _require_inline_privacy_write(self._capabilities)
        clean_reason = _require_non_blank_reason(reason)
        old_n = normalize_external_id(old_external_id)
        new_n = normalize_external_id(new_external_id)
        if old_n == new_n:
            raise ValueError("new_external_id must differ from old_external_id")
        rec = await store.get_by_external_id(old_n)
        if rec is None:
            raise FileNotFoundError("Subject not found")
        verified = self._tokens.consume(
            confirm_token, actor=actor, action=_ACTION_RENAME, app_id=app_id, target=rec.subject_id
        )
        _verify_plan_digest(verified.plan_digest, _rename_digest(rec.subject_id, old_n, new_n))
        return await self._do_rename(
            app_id, store=store, privacy=privacy, rec=rec, new_n=new_n,
            reason=clean_reason, actor=actor, roles=roles, plan_digest=verified.plan_digest,
        )  # fmt: skip

    async def apply_approved_rename(
        self, app_id: str, subject_id: str, new_external_id: str, *,
        reason: str, requested_by: str, approved_by: str, request_id: str,
        scheduled_for: str | None, executed_by: str, roles: Sequence[str] = (),
    ) -> PrivacyExecuteResponse:  # fmt: skip
        """Execute a dual-approved subject rename without exposing plaintext emails in audit."""
        _, store, privacy = _require_privacy_app(self._registry, app_id)
        _require_privacy_write(self._capabilities)
        clean_reason = _require_non_blank_reason(reason)
        rec = await _resolve_subject(store, external_id=None, subject_id=subject_id)
        new_n = normalize_external_id(new_external_id)
        if rec.external_id == new_n:
            raise ValueError("new_external_id must differ from old_external_id")
        if await store.get_by_external_id(new_n) is not None:
            raise ValueError("Target external_id already exists")
        extra = _provenance_summary(
            requested_by=requested_by, approved_by=approved_by,
            request_id=request_id, scheduled_for=scheduled_for, executed_by=executed_by,
        )  # fmt: skip
        return await self._do_rename(
            app_id, store=store, privacy=privacy, rec=rec, new_n=new_n,
            reason=clean_reason, actor=executed_by, roles=roles,
            plan_digest=_rename_digest(rec.subject_id, rec.external_id, new_n), extra=extra,
        )  # fmt: skip

    async def plan_erase(
        self,
        app_id: str,
        *,
        external_id: str | None = None,
        subject_id: str | None = None,
        actor: str,
    ) -> PrivacyPlanResponse:
        """Compute multi-ledger GDPR crypto-shredding blast radius and issue confirmation token."""
        detail = await self.get_subject_detail(
            app_id, external_id=external_id, subject_id=subject_id
        )
        digest = _erase_digest(detail)
        issued = self._tokens.issue(
            actor=actor,
            action=_ACTION_ERASE,
            app_id=app_id,
            target=detail.subject_id,
            plan_digest=digest,
        )
        warnings: list[str] = [
            "Irreversible GDPR crypto-shredding: deleting the subject DEK permanently "
            "renders encrypted notes and payloads unreadable.",
            "Database backups, PITR snapshots, and WAL archives may retain wrapped DEKs "
            "until their retention windows expire.",
            "Executing erasure bumps cache_epoch so CachingSubjectStore replicas "
            "automatically evict cached keys on their next poll.",
        ]
        if detail.total_unpublished > 0:
            warnings.append(
                f"Outbox lag warning: {detail.total_unpublished} unpublished entry(ies) "
                "remain across affected streams."
            )
        plan = {
            "subject_id": detail.subject_id,
            "stream_epochs": dict(detail.stream_epochs),
            "streams": [s.model_dump(mode="json") for s in detail.streams],
            "ledger_count": len({s.ledger_id for s in detail.streams}),
            "stream_count": len(detail.streams),
            "total_entries": detail.total_entries,
            "total_unpublished": detail.total_unpublished,
            "cache_epoch": detail.cache_epoch,
        }
        return PrivacyPlanResponse(
            action=_ACTION_ERASE,
            app_id=app_id,
            target=detail.subject_id,
            plan=plan,
            warnings=tuple(warnings),
            confirm_token=issued.token,
            expires_at=issued.expires_at,
            plan_digest=issued.plan_digest,
        )

    async def _do_erase(
        self, app_id: str, *, store: SubjectStore, privacy: PrivacyManager,
        detail: SubjectDetailView, reason: str, actor: str, roles: Sequence[str],
        plan_digest: str | None, extra: dict[str, Any] | None = None,
    ) -> PrivacyExecuteResponse:  # fmt: skip
        sid = detail.subject_id
        erased = await privacy.erase_by_subject_id(sid)
        new_epoch = await bump_cache_epoch(store)
        result = {
            "erased": erased,
            "ledger_count": len({s.ledger_id for s in detail.streams}),
            "stream_count": len(detail.streams),
            "total_entries": detail.total_entries,
        }
        audit_hash = await self._record_audit(
            action=_ACTION_ERASE, app_id=app_id, target_ref=sid,
            actor=actor, roles=roles, reason=reason, plan_digest=plan_digest,
            summary={**result, "cache_epoch": new_epoch, **(extra or {})},
        )  # fmt: skip
        return PrivacyExecuteResponse(
            action=_ACTION_ERASE, app_id=app_id, target_ref=sid,
            result=result, cache_epoch=new_epoch, audit_entry_hash=audit_hash,
        )  # fmt: skip

    async def execute_erase(
        self, app_id: str, *, subject_id: str, confirm_token: str, reason: str,
        actor: str, roles: Sequence[str] = (),
    ) -> PrivacyExecuteResponse:  # fmt: skip
        """Execute confirmed GDPR erasure, bump cache_epoch, and write GDPR-safe audit entry."""
        _, store, privacy = _require_privacy_app(self._registry, app_id)
        _require_inline_privacy_write(self._capabilities)
        clean_reason = _require_non_blank_reason(reason)
        sid = subject_id.strip() if isinstance(subject_id, str) else ""
        if not sid:
            raise ValueError("subject_id must be a non-empty string")
        verified = self._tokens.consume(
            confirm_token, actor=actor, action=_ACTION_ERASE, app_id=app_id, target=sid
        )
        detail = await self.get_subject_detail(app_id, subject_id=sid)
        _verify_plan_digest(verified.plan_digest, _erase_digest(detail))
        return await self._do_erase(
            app_id, store=store, privacy=privacy, detail=detail,
            reason=clean_reason, actor=actor, roles=roles, plan_digest=verified.plan_digest,
        )  # fmt: skip

    async def apply_approved_erase(
        self, app_id: str, subject_id: str, *, reason: str, requested_by: str,
        approved_by: str, request_id: str, scheduled_for: str | None,
        executed_by: str, roles: Sequence[str] = (),
    ) -> PrivacyExecuteResponse:  # fmt: skip
        """Execute a dual-approved GDPR erasure without exposing plaintext emails in audit."""
        _, store, privacy = _require_privacy_app(self._registry, app_id)
        _require_privacy_write(self._capabilities)
        clean_reason = _require_non_blank_reason(reason)
        detail = await self.get_subject_detail(app_id, subject_id=subject_id)
        extra = _provenance_summary(
            requested_by=requested_by, approved_by=approved_by,
            request_id=request_id, scheduled_for=scheduled_for, executed_by=executed_by,
        )  # fmt: skip
        return await self._do_erase(
            app_id, store=store, privacy=privacy, detail=detail,
            reason=clean_reason, actor=executed_by, roles=roles,
            plan_digest=_erase_digest(detail), extra=extra,
        )  # fmt: skip

    async def plan_rewrap(
        self,
        app_id: str,
        *,
        source_key_id: str | None = None,
        batch_size: int = 200,
        actor: str,
    ) -> PrivacyPlanResponse:
        """Preview one resumable batch of KEK re-wrapping and issue a confirmation token."""
        app, store, _ = _require_privacy_app(self._registry, app_id)
        wrapper = _require_local_kek_wrapper(app)
        validate_pos_int("batch_size", batch_size)
        preview = await rewrap_subject_deks(
            store, wrapper, source_key_id=source_key_id, batch_size=batch_size, dry_run=True
        )
        inv = await get_kek_inventory(store)
        cache_epoch = await get_cache_epoch(store)
        loaded_set = set(wrapper.key_ids)
        unloaded_warnings = tuple(sorted(k for k in inv.counts if k not in loaded_set))
        target = f"kek:{source_key_id or 'any'}->{preview.target_key_id}"
        digest = _rewrap_digest(source_key_id, preview.target_key_id, batch_size)
        issued = self._tokens.issue(
            actor=actor,
            action=_ACTION_REWRAP,
            app_id=app_id,
            target=target,
            plan_digest=digest,
        )
        warnings: list[str] = []
        if unloaded_warnings:
            warnings.append(
                f"Unloaded KEK key_id(s) present in subject store: {', '.join(unloaded_warnings)}"
            )
        if preview.remaining_source_count > batch_size:
            left = preview.remaining_source_count - batch_size
            warnings.append(
                f"{left} matching subject(s) will remain after this batch; "
                "re-run plan/execute until remaining_source_count reaches 0."
            )
        plan = {
            "source_key_id": source_key_id,
            "target_key_id": preview.target_key_id,
            "batch_size": batch_size,
            "scanned": preview.scanned,
            "skipped": preview.skipped,
            "remaining_source_count": preview.remaining_source_count,
            "would_rewrap": min(batch_size, preview.remaining_source_count),
            "unloaded_warning_key_ids": list(unloaded_warnings),
            "cache_epoch": cache_epoch,
        }
        return PrivacyPlanResponse(
            action=_ACTION_REWRAP,
            app_id=app_id,
            target=target,
            plan=plan,
            warnings=tuple(warnings),
            confirm_token=issued.token,
            expires_at=issued.expires_at,
            plan_digest=issued.plan_digest,
        )

    async def _do_rewrap(
        self, app_id: str, *, store: SubjectStore, wrapper: LocalAesKeyWrapper,
        source_key_id: str | None, batch_size: int, reason: str, actor: str,
        roles: Sequence[str], plan_digest: str | None, extra: dict[str, Any] | None = None,
    ) -> PrivacyExecuteResponse:  # fmt: skip
        target_key_id = wrapper.active_key_id
        target = f"kek:{source_key_id or 'any'}->{target_key_id}"
        res = await rewrap_subject_deks(
            store, wrapper, source_key_id=source_key_id, batch_size=batch_size, dry_run=False
        )
        new_epoch = (
            await bump_cache_epoch(store) if res.rewrapped > 0 else await get_cache_epoch(store)
        )
        safe_to_retire = (
            source_key_id is not None
            and source_key_id != target_key_id
            and res.remaining_source_count == 0
        )
        result = {
            "scanned": res.scanned, "rewrapped": res.rewrapped, "skipped": res.skipped,
            "conflicts": res.conflicts, "target_key_id": res.target_key_id,
            "remaining_source_count": res.remaining_source_count,
            "safe_to_retire_source": safe_to_retire,
        }  # fmt: skip
        audit_hash = await self._record_audit(
            action=_ACTION_REWRAP, app_id=app_id, target_ref=target,
            actor=actor, roles=roles, reason=reason, plan_digest=plan_digest,
            summary={**result, "cache_epoch": new_epoch, **(extra or {})},
        )  # fmt: skip
        return PrivacyExecuteResponse(
            action=_ACTION_REWRAP, app_id=app_id, target_ref=target,
            result=result, cache_epoch=new_epoch, audit_entry_hash=audit_hash,
        )  # fmt: skip

    async def execute_rewrap(
        self, app_id: str, *, source_key_id: str | None = None, batch_size: int = 200,
        confirm_token: str, reason: str, actor: str, roles: Sequence[str] = (),
    ) -> PrivacyExecuteResponse:  # fmt: skip
        """Execute one CAS-safe batch of KEK re-wrapping and audit the result."""
        app, store, _ = _require_privacy_app(self._registry, app_id)
        _require_inline_privacy_write(self._capabilities)
        clean_reason = _require_non_blank_reason(reason)
        wrapper = _require_local_kek_wrapper(app)
        validate_pos_int("batch_size", batch_size)
        target_key_id = wrapper.active_key_id
        target = f"kek:{source_key_id or 'any'}->{target_key_id}"
        verified = self._tokens.consume(
            confirm_token, actor=actor, action=_ACTION_REWRAP, app_id=app_id, target=target
        )
        _verify_plan_digest(
            verified.plan_digest, _rewrap_digest(source_key_id, target_key_id, batch_size)
        )
        return await self._do_rewrap(
            app_id, store=store, wrapper=wrapper, source_key_id=source_key_id,
            batch_size=batch_size, reason=clean_reason, actor=actor, roles=roles,
            plan_digest=verified.plan_digest,
        )  # fmt: skip

    async def apply_approved_rewrap(
        self, app_id: str, *, source_key_id: str | None, batch_size: int, reason: str,
        requested_by: str, approved_by: str, request_id: str, scheduled_for: str | None,
        executed_by: str, roles: Sequence[str] = (),
    ) -> PrivacyExecuteResponse:  # fmt: skip
        """Execute one dual-approved batch of KEK re-wrapping with provenance auditing."""
        app, store, _ = _require_privacy_app(self._registry, app_id)
        _require_privacy_write(self._capabilities)
        clean_reason = _require_non_blank_reason(reason)
        wrapper = _require_local_kek_wrapper(app)
        validate_pos_int("batch_size", batch_size)
        extra = _provenance_summary(
            requested_by=requested_by, approved_by=approved_by,
            request_id=request_id, scheduled_for=scheduled_for, executed_by=executed_by,
        )  # fmt: skip
        return await self._do_rewrap(
            app_id, store=store, wrapper=wrapper, source_key_id=source_key_id,
            batch_size=batch_size, reason=clean_reason, actor=executed_by, roles=roles,
            plan_digest=_rewrap_digest(source_key_id, wrapper.active_key_id, batch_size),
            extra=extra,
        )  # fmt: skip
