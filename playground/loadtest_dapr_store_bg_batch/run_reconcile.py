"""Wait for the Dapr state sidecar to become ready, then run dapr_ledger.reconcile."""

from __future__ import annotations

import contextlib
import os
import sys
import time

import httpx2

from dapr_ledger.dapr_http import resolve_dapr_http_url
from dapr_ledger.reconcile import main as reconcile_main


def wait_for_dapr(timeout_seconds: float = 30.0) -> None:
    base_url = resolve_dapr_http_url(os.getenv("DAPR_HTTP_URL"))
    health_url = f"{base_url}/v1.0/healthz/outbound"
    deadline = time.monotonic() + timeout_seconds
    with httpx2.Client(timeout=2.0) as client:
        while time.monotonic() < deadline:
            with contextlib.suppress(httpx2.HTTPError):
                resp = client.get(health_url)
                if 200 <= resp.status_code < 300:
                    return
            time.sleep(0.5)
    raise RuntimeError(f"Dapr sidecar at {base_url} not ready within {timeout_seconds}s")


def main() -> None:
    wait_for_dapr()
    sys.exit(reconcile_main())


if __name__ == "__main__":
    main()
