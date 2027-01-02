from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse

from dapr_ledger.ops._deps import enforce_role, get_config, require_read_actor
from dapr_ledger.ops.audit import OpsAuditTrail
from dapr_ledger.ops.diagnostics import (
    DiagnosticsService,
    FleetOverview,
    LedgerStreamsPage,
    StreamForensicView,
)
from dapr_ledger.ops.governance_ops import ChainResetPolicyView, GovernanceOpsService
from dapr_ledger.ops.scheduler import OpsScheduler, format_ops_prometheus_metrics
from dapr_ledger.ops.worm_browser import WormBrowserService
from dapr_ledger.reconcile_reports import VerificationReportStore
from dapr_ledger.reference.auth import AuthenticatedActor

router = APIRouter()


@router.get("/api/me")
async def get_me(
    request: Request,
    actor: AuthenticatedActor = Depends(require_read_actor),
) -> dict[str, Any]:
    """Return authenticated actor identity, effective RBAC roles, capabilities, and apps."""
    cfg = get_config(request)
    roles = cfg.roles
    return {
        "actor": actor.actor,
        "roles": list(actor.roles),
        "effective_roles": {
            "read_role": roles.read_role,
            "privacy_role": roles.privacy_role,
            "approver_role": roles.effective_approver_role,
            "admin_role": roles.admin_role,
        },
        "capabilities": cfg.capabilities.model_dump(),
        "dual_approval_required": cfg.capabilities.require_dual_approval,
        "change_requests_enabled": request.app.state.change_requests is not None,
        "audit_enabled": request.app.state.audit_trail is not None,
        "apps": [
            {
                "app_id": app_cfg.app_id,
                "display_name": app_cfg.display_name,
                "ledgers": [lcfg.ledger_id for lcfg in app_cfg.ledgers],
                "storage_backend": app_cfg.storage_backend,
                "worm_source": app_cfg.worm_source,
                "privacy_enabled": app_cfg.privacy_enabled,
                "active_kek_id": app_cfg.active_kek_id,
            }
            for app_cfg in cfg.apps
        ],
    }


@router.get("/api/overview", response_model=FleetOverview)
async def get_overview(
    request: Request,
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> FleetOverview:
    """Return fleet health, outbox lag, verification freshness, and audit status."""
    diagnostics: DiagnosticsService = request.app.state.diagnostics
    return await diagnostics.get_fleet_overview()


@router.get("/api/apps/{app_id}/ledgers/{ledger_id}/streams", response_model=LedgerStreamsPage)
async def list_ledger_streams(
    app_id: str,
    ledger_id: str,
    request: Request,
    status_filter: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> LedgerStreamsPage:
    """List diagnostic rows joined with watermarks, snapshots, and subject epochs."""
    diagnostics: DiagnosticsService = request.app.state.diagnostics
    return await diagnostics.get_ledger_streams(
        app_id,
        ledger_id,
        status_filter=status_filter,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/api/apps/{app_id}/ledgers/{ledger_id}/streams/{stream_key}/inspect",
    response_model=StreamForensicView,
)
async def inspect_ledger_stream(
    app_id: str,
    ledger_id: str,
    stream_key: str,
    request: Request,
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> StreamForensicView:
    """Run a read-only forensic inspection and return recommended recovery actions."""
    diagnostics: DiagnosticsService = request.app.state.diagnostics
    return await diagnostics.inspect_stream(app_id, ledger_id, stream_key)


@router.get("/api/apps/{app_id}/worm/browse")
async def browse_worm(
    app_id: str,
    request: Request,
    prefix: str = Query(default=""),
    limit: int = Query(default=200, ge=1, le=1000),
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> dict[str, Any]:
    """Browse virtual folders and WORM blobs strictly scoped under app_id."""
    browser: WormBrowserService = request.app.state.worm_browser
    return await browser.browse_prefix(app_id, prefix=prefix, limit=limit)


@router.get("/api/apps/{app_id}/worm/blob")
async def read_worm_blob(
    app_id: str,
    request: Request,
    path: str = Query(...),
    include_db_compare: bool = Query(default=True),
    decrypt: bool = Query(default=False),
    actor: AuthenticatedActor = Depends(require_read_actor),
) -> dict[str, Any]:
    """Read one WORM blob, optionally comparing with DB and audit-logged decryption."""
    if decrypt:
        cfg = get_config(request)
        if not cfg.capabilities.enable_decrypt_view:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Capability 'enable_decrypt_view' is disabled",
            )
        enforce_role(actor, cfg.roles.privacy_role)
    browser: WormBrowserService = request.app.state.worm_browser
    return await browser.read_blob(
        app_id,
        path,
        include_db_compare=include_db_compare,
        decrypt=decrypt,
        actor=actor.actor,
        roles=actor.roles,
    )


@router.get("/api/apps/{app_id}/runs")
async def list_verification_runs(
    app_id: str,
    request: Request,
    limit: int = Query(default=50, ge=1, le=500),
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> dict[str, Any]:
    """List persisted verification runs for app_id newest-first."""
    request.app.state.registry.app(app_id)
    store: VerificationReportStore | None = request.app.state.report_store
    if store is None:
        return {"app_id": app_id, "enabled": False, "items": []}
    runs = await store.list_runs(app_id, limit=limit)
    return {
        "app_id": app_id,
        "enabled": True,
        "items": [r.model_dump(mode="json") for r in runs],
    }


@router.get("/api/apps/{app_id}/runs/{run_id}")
async def get_verification_run(
    app_id: str,
    run_id: str,
    request: Request,
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> dict[str, Any]:
    """Return one persisted verification run report by run_id."""
    request.app.state.registry.app(app_id)
    store: VerificationReportStore | None = request.app.state.report_store
    if store is None:
        raise FileNotFoundError("Verification report store is not configured")
    run = await store.get_run(app_id, run_id)
    if run is None:
        raise FileNotFoundError(f"Verification run {run_id!r} not found")
    return run.model_dump(mode="json")


@router.get(
    "/api/apps/{app_id}/ledgers/{ledger_id}/chain-reset",
    response_model=ChainResetPolicyView,
)
async def get_chain_reset_policy(
    app_id: str,
    ledger_id: str,
    request: Request,
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> ChainResetPolicyView:
    """Inspect Mode B chain-reset policy state and historical reset hashes."""
    governance: GovernanceOpsService = request.app.state.governance_ops
    return await governance.inspect_chain_reset_policy(app_id, ledger_id)


@router.get("/api/apps/{app_id}/ledgers/{ledger_id}/snapshots")
async def list_ledger_snapshots(
    app_id: str,
    ledger_id: str,
    request: Request,
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> dict[str, Any]:
    """List latest snapshot versions and gaps for each stream in ledger_id."""
    governance: GovernanceOpsService = request.app.state.governance_ops
    rows = await governance.list_snapshots(app_id, ledger_id)
    return {
        "app_id": app_id,
        "ledger_id": ledger_id,
        "items": [r.model_dump(mode="json") for r in rows],
    }


@router.get("/api/audit")
async def list_audit_entries(
    request: Request,
    app_id: str | None = Query(default=None),
    action: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> dict[str, Any]:
    """List GDPR-safe operator audit trail entries newest-first."""
    trail: OpsAuditTrail | None = request.app.state.audit_trail
    if trail is None:
        return {
            "enabled": False,
            "items": [],
            "total": 0,
            "limit": limit,
            "offset": offset,
            "has_more": False,
        }
    page = await trail.list_entries(app_id=app_id, action=action, limit=limit, offset=offset)
    return {"enabled": True, **page}


@router.post("/api/audit/verify")
async def verify_audit_chain(
    request: Request,
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> dict[str, Any]:
    """Verify hash-chain integrity across every stream in the Ops audit ledger."""
    trail: OpsAuditTrail | None = request.app.state.audit_trail
    if trail is None:
        return {"enabled": False, "ok": True, "streams": []}
    streams = await trail.verify_all()
    ok = all(s.get("status") == "valid" for s in streams)
    return {"enabled": True, "ok": ok, "streams": streams}


@router.get("/metrics/prometheus")
async def get_prometheus_metrics(
    request: Request,
    _actor: AuthenticatedActor = Depends(require_read_actor),
) -> PlainTextResponse:
    """Export fleet health and scheduler counters in Prometheus 0.0.4 text format."""
    diagnostics: DiagnosticsService = request.app.state.diagnostics
    scheduler: OpsScheduler | None = request.app.state.scheduler
    overview = await diagnostics.get_fleet_overview()
    stats = scheduler.stats if scheduler is not None else None
    return PlainTextResponse(
        format_ops_prometheus_metrics(overview, stats),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )
