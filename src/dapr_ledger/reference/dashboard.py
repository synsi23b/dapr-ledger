from __future__ import annotations

import functools
import importlib.resources
import secrets

from fastapi.responses import HTMLResponse

_CSP_NONCE_PLACEHOLDER = "__CSP_NONCE__"


@functools.lru_cache(maxsize=1)
def load_dashboard_template() -> str:
    """Load the self-contained dashboard SPA HTML template from package resources."""
    return (
        importlib.resources.files("dapr_ledger.reference")
        .joinpath("dashboard.html")
        .read_text(encoding="utf-8")
    )


def render_dashboard_response() -> HTMLResponse:
    """Render the read-only dashboard HTML with a fresh per-request CSP nonce."""
    nonce = secrets.token_urlsafe(16)
    html = load_dashboard_template().replace(_CSP_NONCE_PLACEHOLDER, nonce)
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
