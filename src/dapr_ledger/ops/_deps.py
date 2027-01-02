from __future__ import annotations

import functools
import importlib.resources
import secrets
from collections.abc import Callable

from fastapi import Depends, HTTPException, Request, status
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from dapr_ledger.ops.config import CommandCenterConfig
from dapr_ledger.reference.auth import AuthenticatedActor, AuthenticationError, Authenticator

_bearer = HTTPBearer(auto_error=False)
_CSP_NONCE_PLACEHOLDER = "__CSP_NONCE__"


@functools.lru_cache(maxsize=1)
def load_ui_template() -> str:
    """Load the self-contained Command Center SPA HTML template from package resources."""
    return (
        importlib.resources.files("dapr_ledger.ops").joinpath("ui.html").read_text(encoding="utf-8")
    )


def render_ui_response() -> HTMLResponse:
    """Render the Command Center Web UI with a fresh per-request CSP nonce and strict headers."""
    nonce = secrets.token_urlsafe(16)
    html = load_ui_template().replace(_CSP_NONCE_PLACEHOLDER, nonce)
    csp = (
        "default-src 'none'; "
        f"script-src 'nonce-{nonce}'; "
        f"style-src 'nonce-{nonce}'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "base-uri 'none'; "
        "form-action 'none'; "
        "frame-ancestors 'none'"
    )
    return HTMLResponse(
        content=html,
        headers={
            "Cache-Control": "no-store",
            "Content-Security-Policy": csp,
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        },
    )


def get_config(request: Request) -> CommandCenterConfig:
    """Return the CommandCenterConfig attached to app.state."""
    return request.app.state.config


def authenticate_request(
    request: Request,
    _creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> AuthenticatedActor:
    """Authenticate an incoming request via app.state.authenticator or raise HTTP 401."""
    authenticator: Authenticator = request.app.state.authenticator
    try:
        return authenticator.authenticate_headers(request.headers)
    except AuthenticationError as exc:
        headers = {"WWW-Authenticate": exc.www_authenticate} if exc.www_authenticate else None
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=exc.detail,
            headers=headers,
        ) from exc


def enforce_role(actor: AuthenticatedActor, role_name: str | None) -> AuthenticatedActor:
    """Raise HTTP 403 when role_name is configured and absent from actor.roles."""
    if role_name and role_name not in actor.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role {role_name!r} required",
        )
    return actor


def _require_role(role_attr: str) -> Callable[..., AuthenticatedActor]:
    def _dep(
        request: Request,
        actor: AuthenticatedActor = Depends(authenticate_request),
    ) -> AuthenticatedActor:
        cfg = get_config(request)
        role_name = (
            cfg.roles.effective_approver_role
            if role_attr == "approver_role"
            else getattr(cfg.roles, role_attr)
        )
        return enforce_role(actor, role_name)

    return _dep


require_read_actor = _require_role("read_role")
require_privacy_actor = _require_role("privacy_role")
require_approver_actor = _require_role("approver_role")
require_admin_actor = _require_role("admin_role")


def require_capability(name: str) -> Callable[[Request], None]:
    """Return a FastAPI dependency that enforces CapabilityConfig.<name> is True."""

    def _dep(request: Request) -> None:
        cfg = get_config(request)
        if not bool(getattr(cfg.capabilities, name)):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Capability {name!r} is disabled",
            )

    return _dep


def require_verify_actor(
    request: Request,
    actor: AuthenticatedActor = Depends(authenticate_request),
) -> AuthenticatedActor:
    """Allow verification for admin_role+recovery_write or read_role+on_demand_verify."""
    cfg = get_config(request)
    caps = cfg.capabilities
    roles = cfg.roles
    admin_ok = caps.enable_recovery_write and (
        not roles.admin_role or roles.admin_role in actor.roles
    )
    read_ok = caps.enable_on_demand_verify and (
        not roles.read_role or roles.read_role in actor.roles
    )
    if admin_ok or read_ok:
        return actor
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=(
            "Verification requires enable_on_demand_verify (read_role) "
            "or enable_recovery_write (admin_role)"
        ),
    )
