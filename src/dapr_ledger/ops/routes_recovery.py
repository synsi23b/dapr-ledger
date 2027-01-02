from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field

from dapr_ledger.ops._deps import require_admin_actor, require_capability, require_verify_actor
from dapr_ledger.ops.governance_ops import GovernanceOpsService
from dapr_ledger.ops.recovery_ops import (
    RecoveryExecuteResponse,
    RecoveryOpsService,
    RecoveryPlanResponse,
)
from dapr_ledger.reference.auth import AuthenticatedActor

router = APIRouter()
_RECOVERY_WRITE = [Depends(require_capability("enable_recovery_write"))]


class VerifyBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ledger_ids: list[str] | None = None
    stream_keys: list[str] | None = None
    full_verify: bool = False
    max_ahead_age_seconds: float | None = Field(default=None, gt=0)


class RestorePlanBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ledger_ids: list[str] | None = None
    stream_keys: list[str] | None = None
    probe_seconds: float = Field(default=0.0, ge=0.0, le=30.0)


class RestoreExecuteBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ledger_ids: list[str] | None = None
    stream_keys: list[str] | None = None
    confirm_token: str
    reason: str
    force_ignore_leases: bool = False


class ReplayPlanBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ledger_ids: list[str] | None = None
    stream_keys: list[str] | None = None
    full_verify: bool = False


class ReplayExecuteBody(ReplayPlanBody):
    confirm_token: str
    reason: str


class CutoverPlanBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ledger_id: str
    stream_key: str
    new_stream_key: str | None = None
    extra_payload: dict[str, Any] | None = None


class CutoverExecuteBody(CutoverPlanBody):
    confirm_token: str
    reason: str


class WatermarkResetPlanBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ledger_id: str | None = None
    stream_key: str | None = None


class WatermarkResetExecuteBody(WatermarkResetPlanBody):
    confirm_token: str
    reason: str


class CreateSnapshotsBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ledger_id: str
    stream_keys: list[str] | None = None
    min_gap: int = Field(default=100, strict=True, ge=0)


@router.post("/api/apps/{app_id}/verify")
async def verify_app(
    app_id: str,
    body: VerifyBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_verify_actor),
) -> dict[str, Any]:
    """Run an on-demand read-only verification pass and save the report if enabled."""
    svc: RecoveryOpsService = request.app.state.recovery_ops
    return await svc.run_verify(
        app_id,
        ledger_ids=body.ledger_ids,
        stream_keys=body.stream_keys,
        full_verify=body.full_verify,
        max_ahead_age_seconds=body.max_ahead_age_seconds,
        actor=actor.actor,
        trigger="manual",
    )


@router.post(
    "/api/apps/{app_id}/restore/plan",
    response_model=RecoveryPlanResponse,
    dependencies=_RECOVERY_WRITE,
)
async def plan_restore(
    app_id: str,
    body: RestorePlanBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_admin_actor),
) -> RecoveryPlanResponse:
    svc: RecoveryOpsService = request.app.state.recovery_ops
    return await svc.plan_restore(
        app_id,
        ledger_ids=body.ledger_ids,
        stream_keys=body.stream_keys,
        probe_seconds=body.probe_seconds,
        actor=actor.actor,
    )


@router.post(
    "/api/apps/{app_id}/restore/execute",
    response_model=RecoveryExecuteResponse,
    dependencies=_RECOVERY_WRITE,
)
async def execute_restore(
    app_id: str,
    body: RestoreExecuteBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_admin_actor),
) -> RecoveryExecuteResponse:
    svc: RecoveryOpsService = request.app.state.recovery_ops
    return await svc.execute_restore(
        app_id,
        ledger_ids=body.ledger_ids,
        stream_keys=body.stream_keys,
        confirm_token=body.confirm_token,
        reason=body.reason,
        actor=actor.actor,
        roles=actor.roles,
        force_ignore_leases=body.force_ignore_leases,
    )


@router.post(
    "/api/apps/{app_id}/replay-ahead/plan",
    response_model=RecoveryPlanResponse,
    dependencies=_RECOVERY_WRITE,
)
async def plan_replay_ahead(
    app_id: str,
    body: ReplayPlanBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_admin_actor),
) -> RecoveryPlanResponse:
    svc: RecoveryOpsService = request.app.state.recovery_ops
    return await svc.plan_replay_ahead(
        app_id,
        ledger_ids=body.ledger_ids,
        stream_keys=body.stream_keys,
        full_verify=body.full_verify,
        actor=actor.actor,
    )


@router.post(
    "/api/apps/{app_id}/replay-ahead/execute",
    response_model=RecoveryExecuteResponse,
    dependencies=_RECOVERY_WRITE,
)
async def execute_replay_ahead(
    app_id: str,
    body: ReplayExecuteBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_admin_actor),
) -> RecoveryExecuteResponse:
    svc: RecoveryOpsService = request.app.state.recovery_ops
    return await svc.execute_replay_ahead(
        app_id,
        ledger_ids=body.ledger_ids,
        stream_keys=body.stream_keys,
        full_verify=body.full_verify,
        confirm_token=body.confirm_token,
        reason=body.reason,
        actor=actor.actor,
        roles=actor.roles,
    )


@router.post(
    "/api/apps/{app_id}/cutover/plan",
    response_model=RecoveryPlanResponse,
    dependencies=_RECOVERY_WRITE,
)
async def plan_cutover(
    app_id: str,
    body: CutoverPlanBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_admin_actor),
) -> RecoveryPlanResponse:
    svc: RecoveryOpsService = request.app.state.recovery_ops
    return await svc.plan_cutover(
        app_id,
        body.ledger_id,
        body.stream_key,
        new_stream_key=body.new_stream_key,
        extra_payload=body.extra_payload,
        actor=actor.actor,
    )


@router.post(
    "/api/apps/{app_id}/cutover/execute",
    response_model=RecoveryExecuteResponse,
    dependencies=_RECOVERY_WRITE,
)
async def execute_cutover(
    app_id: str,
    body: CutoverExecuteBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_admin_actor),
) -> RecoveryExecuteResponse:
    svc: RecoveryOpsService = request.app.state.recovery_ops
    return await svc.execute_cutover(
        app_id,
        body.ledger_id,
        body.stream_key,
        new_stream_key=body.new_stream_key,
        extra_payload=body.extra_payload,
        confirm_token=body.confirm_token,
        reason=body.reason,
        actor=actor.actor,
        roles=actor.roles,
    )


@router.post(
    "/api/apps/{app_id}/watermarks/reset/plan",
    response_model=RecoveryPlanResponse,
    dependencies=_RECOVERY_WRITE,
)
async def plan_watermark_reset(
    app_id: str,
    body: WatermarkResetPlanBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_admin_actor),
) -> RecoveryPlanResponse:
    svc: RecoveryOpsService = request.app.state.recovery_ops
    return await svc.plan_watermark_reset(
        app_id, ledger_id=body.ledger_id, stream_key=body.stream_key, actor=actor.actor
    )


@router.post(
    "/api/apps/{app_id}/watermarks/reset/execute",
    response_model=RecoveryExecuteResponse,
    dependencies=_RECOVERY_WRITE,
)
async def execute_watermark_reset(
    app_id: str,
    body: WatermarkResetExecuteBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_admin_actor),
) -> RecoveryExecuteResponse:
    svc: RecoveryOpsService = request.app.state.recovery_ops
    return await svc.execute_watermark_reset(
        app_id,
        ledger_id=body.ledger_id,
        stream_key=body.stream_key,
        confirm_token=body.confirm_token,
        reason=body.reason,
        actor=actor.actor,
        roles=actor.roles,
    )


@router.post("/api/apps/{app_id}/snapshots/create", dependencies=_RECOVERY_WRITE)
async def create_snapshots(
    app_id: str,
    body: CreateSnapshotsBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_admin_actor),
) -> dict[str, Any]:
    """Create signed tail snapshots for explicit streams or those exceeding min_gap."""
    governance: GovernanceOpsService = request.app.state.governance_ops
    return await governance.create_snapshots(
        app_id,
        body.ledger_id,
        stream_keys=body.stream_keys,
        min_gap=body.min_gap,
        actor=actor.actor,
        roles=actor.roles,
    )
