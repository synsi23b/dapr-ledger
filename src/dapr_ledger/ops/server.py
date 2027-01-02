from __future__ import annotations

import base64
import binascii
import logging
import logging.config
import os
from collections.abc import Mapping
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from dapr_ledger.errors import (
    LedgerTamperedError,
    PreconditionFailedError,
    PrivacyError,
    StorageUnavailableError,
)
from dapr_ledger.ops._deps import (
    authenticate_request as authenticate_request,
)
from dapr_ledger.ops._deps import (
    load_ui_template as load_ui_template,
)
from dapr_ledger.ops._deps import (
    render_ui_response as render_ui_response,
)
from dapr_ledger.ops._deps import (
    require_admin_actor as require_admin_actor,
)
from dapr_ledger.ops._deps import (
    require_approver_actor as require_approver_actor,
)
from dapr_ledger.ops._deps import (
    require_capability as require_capability,
)
from dapr_ledger.ops._deps import (
    require_privacy_actor as require_privacy_actor,
)
from dapr_ledger.ops._deps import (
    require_read_actor as require_read_actor,
)
from dapr_ledger.ops._deps import (
    require_verify_actor as require_verify_actor,
)
from dapr_ledger.ops.change_requests import SubjectChangeRequestService
from dapr_ledger.ops.config import CommandCenterConfig, insecure_ops_settings
from dapr_ledger.ops.diagnostics import DiagnosticsService
from dapr_ledger.ops.governance_ops import GovernanceOpsService
from dapr_ledger.ops.privacy_ops import PrivacyOpsService
from dapr_ledger.ops.recovery_ops import RecoveryOpsService
from dapr_ledger.ops.registry import ManagedAppRegistry, OpsTransports
from dapr_ledger.ops.routes_diagnostics import router as diagnostics_router
from dapr_ledger.ops.routes_privacy import router as privacy_router
from dapr_ledger.ops.routes_recovery import router as recovery_router
from dapr_ledger.ops.scheduler import OpsScheduler
from dapr_ledger.ops.tokens import ConfirmationTokenManager, TokenError
from dapr_ledger.ops.worm_browser import WormBrowserService
from dapr_ledger.reference.app import build_log_config
from dapr_ledger.reference.auth import Authenticator
from dapr_ledger.reference.config import INSECURE_DEV_ENV
from dapr_ledger.version import __version__

logger = logging.getLogger(__name__)
_MIN_SECRET_BYTES = 32

__all__ = [
    "authenticate_request",
    "create_ops_app",
    "load_ui_template",
    "main",
    "render_ui_response",
    "require_admin_actor",
    "require_approver_actor",
    "require_capability",
    "require_privacy_actor",
    "require_read_actor",
    "require_verify_actor",
]


def _enforce_insecure_settings(problems: list[str], *, insecure_dev: bool) -> None:
    if problems and not insecure_dev:
        raise ValueError(
            "Refusing to start with insecure settings: "
            + "; ".join(problems)
            + f". Set {INSECURE_DEV_ENV}=1 for local development only."
        )
    for problem in problems:
        logger.warning("INSECURE (dev mode): %s", problem)


def _resolve_token_secret(
    cfg: CommandCenterConfig,
    token_secret: bytes | None,
    environ: Mapping[str, str],
) -> bytes:
    if token_secret is not None:
        if len(token_secret) < _MIN_SECRET_BYTES:
            raise ValueError(
                f"Confirmation token secret must be at least {_MIN_SECRET_BYTES} bytes"
            )
        return bytes(token_secret)
    if not cfg.confirm_token_secret_env:
        logger.warning(
            "confirm_token_secret_env is unset; using ephemeral random HMAC secret "
            "(single-replica only)"
        )
        return os.urandom(_MIN_SECRET_BYTES)
    raw = environ.get(cfg.confirm_token_secret_env, "").strip()
    if not raw:
        raise ValueError(
            f"Missing environment variable {cfg.confirm_token_secret_env!r} "
            "for confirmation token HMAC secret"
        )
    try:
        decoded = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError):
        decoded = b""
    if len(decoded) >= _MIN_SECRET_BYTES:
        return decoded
    utf8 = raw.encode("utf-8")
    if len(utf8) >= _MIN_SECRET_BYTES:
        return utf8
    raise ValueError(
        f"Secret in {cfg.confirm_token_secret_env!r} must be at least {_MIN_SECRET_BYTES} bytes"
    )


def _register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(PermissionError)
    async def _permission_handler(_req: Request, exc: PermissionError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_403_FORBIDDEN, content={"detail": str(exc)})

    @app.exception_handler(FileNotFoundError)
    async def _not_found_handler(_req: Request, exc: FileNotFoundError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={"detail": str(exc)})

    @app.exception_handler(KeyError)
    async def _key_error_handler(_req: Request, exc: KeyError) -> JSONResponse:
        detail = str(exc.args[0]) if exc.args else "Not found"
        return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={"detail": detail})

    @app.exception_handler(PreconditionFailedError)
    async def _precondition_handler(_req: Request, exc: PreconditionFailedError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_409_CONFLICT, content={"detail": str(exc)})

    @app.exception_handler(LedgerTamperedError)
    async def _tampered_handler(_req: Request, exc: LedgerTamperedError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "detail": str(exc),
                "stream_key": exc.stream_key,
                "reasons": list(exc.reasons),
            },
        )

    @app.exception_handler(TokenError)
    async def _token_handler(_req: Request, exc: TokenError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_400_BAD_REQUEST, content={"detail": str(exc)})

    @app.exception_handler(PrivacyError)
    async def _privacy_handler(_req: Request, exc: PrivacyError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    @app.exception_handler(ValueError)
    async def _value_handler(_req: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    @app.exception_handler(StorageUnavailableError)
    async def _unavailable_handler(_req: Request, exc: StorageUnavailableError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content={"detail": str(exc)}
        )


def _register_operational_routes(app: FastAPI) -> None:
    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "dapr-ledger-ops"}

    @app.get("/readyz")
    async def readyz(request: Request) -> JSONResponse:
        diagnostics: DiagnosticsService = request.app.state.diagnostics
        try:
            overview = await diagnostics.get_fleet_overview()
        except Exception:
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={"status": "not_ready", "service": "dapr-ledger-ops"},
            )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "degraded" if overview.degraded_apps > 0 else "ready",
                "service": "dapr-ledger-ops",
                "apps": len(overview.apps),
                "healthy_apps": overview.healthy_apps,
                "degraded_apps": overview.degraded_apps,
            },
        )

    @app.get("/", include_in_schema=False)
    async def root_redirect() -> RedirectResponse:
        return RedirectResponse(url="/ui", status_code=status.HTTP_307_TEMPORARY_REDIRECT)

    @app.get("/ui", include_in_schema=False)
    @app.get("/ui/", include_in_schema=False)
    async def get_ui() -> HTMLResponse:
        return render_ui_response()


def _build_lifespan(
    *,
    cfg: CommandCenterConfig,
    authenticator: Authenticator | None,
    transports: OpsTransports | None,
    resolved_secret: bytes,
    environ: Mapping[str, str],
) -> Any:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async with ManagedAppRegistry(cfg, transports=transports, environ=environ) as registry:
            audit_trail = registry.build_audit_trail()
            report_store = registry.build_report_store()
            cr_store = registry.build_change_request_store()
            tokens = ConfirmationTokenManager(
                resolved_secret, ttl_seconds=cfg.confirm_token_ttl_seconds
            )
            diagnostics = DiagnosticsService(
                registry, report_store=report_store, audit_trail=audit_trail
            )
            worm_browser = WormBrowserService(
                registry, audit_trail=audit_trail, capabilities=cfg.capabilities
            )
            privacy_ops = PrivacyOpsService(
                registry, tokens, audit_trail=audit_trail, capabilities=cfg.capabilities
            )
            change_requests = (
                SubjectChangeRequestService(
                    registry,
                    privacy_ops,
                    cr_store,
                    audit_trail=audit_trail,
                    capabilities=cfg.capabilities,
                    approval_ttl_seconds=cfg.change_requests.approval_ttl_seconds,
                )
                if cr_store is not None
                else None
            )
            recovery_ops = RecoveryOpsService(
                registry,
                tokens,
                audit_trail=audit_trail,
                report_store=report_store,
                capabilities=cfg.capabilities,
            )
            governance_ops = GovernanceOpsService(
                registry, audit_trail=audit_trail, capabilities=cfg.capabilities
            )
            cr_poll_active = cfg.capabilities.enable_privacy_write and change_requests is not None
            scheduler = OpsScheduler(
                registry,
                recovery_ops,
                report_store=report_store,
                change_requests=(
                    change_requests if cfg.capabilities.enable_privacy_write else None
                ),
                poll_interval_seconds=cfg.change_requests.poll_interval_seconds,
                verify_enabled=cfg.capabilities.enable_scheduler,
            )
            app.state.registry = registry
            app.state.authenticator = authenticator or cfg.auth.build()
            app.state.audit_trail = audit_trail
            app.state.report_store = report_store
            app.state.tokens = tokens
            app.state.diagnostics = diagnostics
            app.state.worm_browser = worm_browser
            app.state.privacy_ops = privacy_ops
            app.state.change_requests = change_requests
            app.state.recovery_ops = recovery_ops
            app.state.governance_ops = governance_ops
            app.state.scheduler = scheduler
            if cfg.capabilities.enable_scheduler or cr_poll_active:
                await scheduler.start()
            try:
                yield
            finally:
                await scheduler.stop()

    return lifespan


def create_ops_app(
    *,
    config: CommandCenterConfig | None = None,
    authenticator: Authenticator | None = None,
    transports: OpsTransports | None = None,
    token_secret: bytes | None = None,
    environ: Mapping[str, str] | None = None,
) -> FastAPI:
    """Create the FastAPI Day-2 Command Center application with fail-closed startup checks."""
    env = os.environ if environ is None else environ
    cfg = config or CommandCenterConfig.from_env(env)
    _enforce_insecure_settings(insecure_ops_settings(cfg), insecure_dev=cfg.insecure_dev)
    resolved_secret = _resolve_token_secret(cfg, token_secret, env)
    app = FastAPI(
        title="dapr-ledger-ops",
        description="Day-2 Operations & GDPR Privacy Command Center for dapr-ledger.",
        version=__version__,
        lifespan=_build_lifespan(
            cfg=cfg,
            authenticator=authenticator,
            transports=transports,
            resolved_secret=resolved_secret,
            environ=env,
        ),
    )
    app.state.config = cfg
    _register_exception_handlers(app)
    _register_operational_routes(app)
    app.include_router(diagnostics_router)
    app.include_router(privacy_router)
    app.include_router(recovery_router)
    return app


def main() -> None:
    """Launch the dapr-ledger-ops FastAPI server via uvicorn."""
    import uvicorn

    cfg = CommandCenterConfig.from_env()
    log_config = build_log_config(cfg.log_format)
    if log_config is not None:
        logging.config.dictConfig(log_config)
        uvicorn.run(create_ops_app(config=cfg), host=cfg.host, port=cfg.port, log_config=log_config)
    else:
        uvicorn.run(create_ops_app(config=cfg), host=cfg.host, port=cfg.port)
