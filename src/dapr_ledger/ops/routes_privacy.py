from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from dapr_ledger.ops._deps import (
    require_approver_actor,
    require_capability,
    require_privacy_actor,
    require_read_actor,
)
from dapr_ledger.ops.change_request_store import ChangeRequestStatus, SubjectChangeRequest
from dapr_ledger.ops.change_requests import SubjectChangeRequestService
from dapr_ledger.ops.privacy_ops import (
    KekInventoryView,
    PrivacyExecuteResponse,
    PrivacyOpsService,
    PrivacyPlanResponse,
    SubjectDetailView,
)
from dapr_ledger.reference.auth import AuthenticatedActor

router = APIRouter()
_PRIVACY_WRITE = [Depends(require_capability("enable_privacy_write"))]


class RenamePlanBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    old_external_id: str
    new_external_id: str


class RenameExecuteBody(RenamePlanBody):
    confirm_token: str
    reason: str


class ErasePlanBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    external_id: str | None = None
    subject_id: str | None = None


class EraseExecuteBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    subject_id: str
    confirm_token: str
    reason: str


class RewrapPlanBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_key_id: str | None = None
    batch_size: int = Field(default=200, strict=True, ge=1)


class RewrapExecuteBody(RewrapPlanBody):
    confirm_token: str
    reason: str


class CreateRenameRequestBody(RenamePlanBody):
    reason: str
    scheduled_for: str | None = None


class CreateEraseRequestBody(ErasePlanBody):
    reason: str
    scheduled_for: str | None = None


class CreateRewrapRequestBody(RewrapPlanBody):
    reason: str
    scheduled_for: str | None = None


class ApproveBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    comment: str | None = None


class ReasonBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str


def _require_cr_service(request: Request) -> SubjectChangeRequestService:
    service: SubjectChangeRequestService | None = request.app.state.change_requests
    if service is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Subject change-request store is not configured",
        )
    return service


def _serialize_request(req: SubjectChangeRequest) -> dict[str, Any]:
    return req.model_dump(mode="json", exclude={"encrypted_new_external_id"})


@router.get("/api/apps/{app_id}/subjects")
async def list_subjects(
    app_id: str,
    request: Request,
    query: str | None = Query(default=None),
    kek_key_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> dict[str, Any]:
    """List subject summaries for app_id without exposing wrapped DEKs."""
    svc: PrivacyOpsService = request.app.state.privacy_ops
    return await svc.list_subjects(
        app_id, query=query, kek_key_id=kek_key_id, limit=limit, offset=offset
    )


@router.get("/api/apps/{app_id}/subjects/{subject_ref}", response_model=SubjectDetailView)
async def get_subject_detail(
    app_id: str,
    subject_ref: str,
    request: Request,
    by: Literal["subject_id", "external_id"] = Query(default="subject_id"),
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> SubjectDetailView:
    """Return cross-ledger epoch, outbox lag, and watermark details for one subject."""
    svc: PrivacyOpsService = request.app.state.privacy_ops
    if by == "external_id":
        return await svc.get_subject_detail(app_id, external_id=subject_ref)
    return await svc.get_subject_detail(app_id, subject_id=subject_ref)


@router.get("/api/apps/{app_id}/kek-inventory", response_model=KekInventoryView)
async def get_kek_inventory(
    app_id: str,
    request: Request,
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> KekInventoryView:
    """Return wrapped-DEK KEK inventory cross-referenced with loaded keys."""
    svc: PrivacyOpsService = request.app.state.privacy_ops
    return await svc.get_kek_inventory(app_id)


@router.post(
    "/api/apps/{app_id}/subjects/rename/plan",
    response_model=PrivacyPlanResponse,
    dependencies=_PRIVACY_WRITE,
)
async def plan_rename(
    app_id: str,
    body: RenamePlanBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_privacy_actor),
) -> PrivacyPlanResponse:
    svc: PrivacyOpsService = request.app.state.privacy_ops
    return await svc.plan_rename(
        app_id, body.old_external_id, body.new_external_id, actor=actor.actor
    )


@router.post(
    "/api/apps/{app_id}/subjects/rename/execute",
    response_model=PrivacyExecuteResponse,
    dependencies=_PRIVACY_WRITE,
)
async def execute_rename(
    app_id: str,
    body: RenameExecuteBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_privacy_actor),
) -> PrivacyExecuteResponse:
    svc: PrivacyOpsService = request.app.state.privacy_ops
    return await svc.execute_rename(
        app_id,
        body.old_external_id,
        body.new_external_id,
        confirm_token=body.confirm_token,
        reason=body.reason,
        actor=actor.actor,
        roles=actor.roles,
    )


@router.post(
    "/api/apps/{app_id}/subjects/erase/plan",
    response_model=PrivacyPlanResponse,
    dependencies=_PRIVACY_WRITE,
)
async def plan_erase(
    app_id: str,
    body: ErasePlanBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_privacy_actor),
) -> PrivacyPlanResponse:
    svc: PrivacyOpsService = request.app.state.privacy_ops
    return await svc.plan_erase(
        app_id, external_id=body.external_id, subject_id=body.subject_id, actor=actor.actor
    )


@router.post(
    "/api/apps/{app_id}/subjects/erase/execute",
    response_model=PrivacyExecuteResponse,
    dependencies=_PRIVACY_WRITE,
)
async def execute_erase(
    app_id: str,
    body: EraseExecuteBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_privacy_actor),
) -> PrivacyExecuteResponse:
    svc: PrivacyOpsService = request.app.state.privacy_ops
    return await svc.execute_erase(
        app_id,
        subject_id=body.subject_id,
        confirm_token=body.confirm_token,
        reason=body.reason,
        actor=actor.actor,
        roles=actor.roles,
    )


@router.post(
    "/api/apps/{app_id}/kek/rewrap/plan",
    response_model=PrivacyPlanResponse,
    dependencies=_PRIVACY_WRITE,
)
async def plan_rewrap(
    app_id: str,
    body: RewrapPlanBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_privacy_actor),
) -> PrivacyPlanResponse:
    svc: PrivacyOpsService = request.app.state.privacy_ops
    return await svc.plan_rewrap(
        app_id, source_key_id=body.source_key_id, batch_size=body.batch_size, actor=actor.actor
    )


@router.post(
    "/api/apps/{app_id}/kek/rewrap/execute",
    response_model=PrivacyExecuteResponse,
    dependencies=_PRIVACY_WRITE,
)
async def execute_rewrap(
    app_id: str,
    body: RewrapExecuteBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_privacy_actor),
) -> PrivacyExecuteResponse:
    svc: PrivacyOpsService = request.app.state.privacy_ops
    return await svc.execute_rewrap(
        app_id,
        source_key_id=body.source_key_id,
        batch_size=body.batch_size,
        confirm_token=body.confirm_token,
        reason=body.reason,
        actor=actor.actor,
        roles=actor.roles,
    )


@router.get("/api/apps/{app_id}/subject-requests")
async def list_subject_requests(
    app_id: str,
    request: Request,
    req_status: Annotated[ChangeRequestStatus | None, Query(alias="status")] = None,
    limit: int = Query(default=100, ge=1, le=500),
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> dict[str, Any]:
    request.app.state.registry.app(app_id)
    cr = _require_cr_service(request)
    items = await cr.list_requests(app_id, status=req_status, limit=limit)
    return {"app_id": app_id, "items": [_serialize_request(item) for item in items]}


@router.get("/api/apps/{app_id}/subject-requests/{request_id}")
async def get_subject_request(
    app_id: str,
    request_id: str,
    request: Request,
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> dict[str, Any]:
    request.app.state.registry.app(app_id)
    cr = _require_cr_service(request)
    return _serialize_request(await cr.get_request(app_id, request_id))


@router.post("/api/apps/{app_id}/subject-requests/rename", dependencies=_PRIVACY_WRITE)
async def create_rename_request(
    app_id: str,
    body: CreateRenameRequestBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_privacy_actor),
) -> dict[str, Any]:
    cr = _require_cr_service(request)
    req = await cr.create_rename_request(
        app_id,
        body.old_external_id,
        body.new_external_id,
        reason=body.reason,
        scheduled_for=body.scheduled_for,
        actor=actor.actor,
        roles=actor.roles,
    )
    return _serialize_request(req)


@router.post("/api/apps/{app_id}/subject-requests/erase", dependencies=_PRIVACY_WRITE)
async def create_erase_request(
    app_id: str,
    body: CreateEraseRequestBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_privacy_actor),
) -> dict[str, Any]:
    cr = _require_cr_service(request)
    req = await cr.create_erase_request(
        app_id,
        external_id=body.external_id,
        subject_id=body.subject_id,
        reason=body.reason,
        scheduled_for=body.scheduled_for,
        actor=actor.actor,
        roles=actor.roles,
    )
    return _serialize_request(req)


@router.post("/api/apps/{app_id}/subject-requests/rewrap", dependencies=_PRIVACY_WRITE)
async def create_rewrap_request(
    app_id: str,
    body: CreateRewrapRequestBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_privacy_actor),
) -> dict[str, Any]:
    cr = _require_cr_service(request)
    req = await cr.create_rewrap_request(
        app_id,
        source_key_id=body.source_key_id,
        batch_size=body.batch_size,
        reason=body.reason,
        scheduled_for=body.scheduled_for,
        actor=actor.actor,
        roles=actor.roles,
    )
    return _serialize_request(req)


@router.post(
    "/api/apps/{app_id}/subject-requests/{request_id}/cancel",
    dependencies=_PRIVACY_WRITE,
)
async def cancel_subject_request(
    app_id: str,
    request_id: str,
    body: ReasonBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_privacy_actor),
) -> dict[str, Any]:
    cr = _require_cr_service(request)
    req = await cr.cancel_request(
        app_id, request_id, actor=actor.actor, roles=actor.roles, reason=body.reason
    )
    return _serialize_request(req)


@router.post(
    "/api/apps/{app_id}/subject-requests/{request_id}/approve",
    dependencies=_PRIVACY_WRITE,
)
async def approve_subject_request(
    app_id: str,
    request_id: str,
    body: ApproveBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_approver_actor),
) -> dict[str, Any]:
    cr = _require_cr_service(request)
    req = await cr.approve_request(
        app_id, request_id, actor=actor.actor, roles=actor.roles, comment=body.comment
    )
    return _serialize_request(req)


@router.post(
    "/api/apps/{app_id}/subject-requests/{request_id}/reject",
    dependencies=_PRIVACY_WRITE,
)
async def reject_subject_request(
    app_id: str,
    request_id: str,
    body: ReasonBody,
    request: Request,
    actor: AuthenticatedActor = Depends(require_approver_actor),
) -> dict[str, Any]:
    cr = _require_cr_service(request)
    req = await cr.reject_request(
        app_id, request_id, actor=actor.actor, roles=actor.roles, reason=body.reason
    )
    return _serialize_request(req)


@router.post(
    "/api/apps/{app_id}/subject-requests/{request_id}/execute",
    dependencies=_PRIVACY_WRITE,
)
async def execute_subject_request(
    app_id: str,
    request_id: str,
    request: Request,
    actor: AuthenticatedActor = Depends(require_approver_actor),
) -> dict[str, Any]:
    cr = _require_cr_service(request)
    req = await cr.execute_request(app_id, request_id, executed_by=actor.actor, roles=actor.roles)
    return _serialize_request(req)
