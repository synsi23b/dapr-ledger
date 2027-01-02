from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import secrets
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from dapr_ledger._internal import validate_pos_int
from dapr_ledger.jcs import canonicalize

_MIN_SECRET_BYTES = 32
_REQUIRED_FIELDS = (
    "actor",
    "action",
    "app_id",
    "target",
    "plan_digest",
    "nonce",
    "issued_at",
    "expires_at",
)


class TokenError(ValueError):
    """Raised when a confirmation token is malformed, invalid, expired, mismatched, or replayed."""


@dataclass(frozen=True, slots=True)
class IssuedConfirmationToken:
    """Confirmation token issued during a dry-run plan step."""

    token: str
    expires_at: str
    plan_digest: str


@dataclass(frozen=True, slots=True)
class VerifiedPlanToken:
    """Validated and consumed single-use plan confirmation token payload."""

    actor: str
    action: str
    app_id: str
    target: str
    plan_digest: str
    nonce: str
    issued_at: float
    expires_at: float


def compute_plan_digest(plan_data: Mapping[str, Any]) -> str:
    """Return the SHA-256 hex digest of the RFC 8785 canonical representation of plan_data."""
    return hashlib.sha256(canonicalize(dict(plan_data))).hexdigest()


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    try:
        return base64.b64decode(encoded + padding, altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise TokenError("Malformed confirmation token encoding") from exc


def _parse_token_payload(body_b64: str) -> dict[str, Any]:
    raw = _b64url_decode(body_b64)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise TokenError("Malformed confirmation token payload") from exc
    if not isinstance(data, dict):
        raise TokenError("Confirmation token payload must be a JSON object")
    for field_name in _REQUIRED_FIELDS:
        if field_name not in data:
            raise TokenError(f"Confirmation token missing field {field_name!r}")
    for field_name in ("actor", "action", "app_id", "target", "plan_digest", "nonce"):
        if not isinstance(data[field_name], str) or not data[field_name]:
            raise TokenError(f"Confirmation token field {field_name!r} must be a non-empty string")
    for field_name in ("issued_at", "expires_at"):
        val = data[field_name]
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
            raise TokenError(f"Confirmation token field {field_name!r} must be a finite number")
    return data


class ConfirmationTokenManager:
    """HMAC-SHA256 single-use confirmation tokens bound to actor, action, app, target, and plan."""

    def __init__(
        self,
        secret: bytes,
        *,
        ttl_seconds: float = 300.0,
        max_spent: int = 10_000,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(secret, (bytes, bytearray)) or len(secret) < _MIN_SECRET_BYTES:
            raise ValueError(
                f"Confirmation token secret must be at least {_MIN_SECRET_BYTES} bytes"
            )
        if isinstance(ttl_seconds, bool) or not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be finite and > 0")
        validate_pos_int("max_spent", max_spent)
        self._secret = bytes(secret)
        self._ttl_seconds = float(ttl_seconds)
        self._max_spent = max_spent
        self._clock = clock
        self._spent: OrderedDict[str, float] = OrderedDict()

    def _sign(self, body_b64: str) -> str:
        digest = hmac.new(self._secret, body_b64.encode("ascii"), hashlib.sha256).digest()
        return _b64url_encode(digest)

    def issue(
        self,
        *,
        actor: str,
        action: str,
        app_id: str,
        target: str,
        plan_digest: str,
    ) -> IssuedConfirmationToken:
        """Issue a signed confirmation token for the given operation binding."""
        now = float(self._clock())
        exp = now + self._ttl_seconds
        payload = {
            "actor": actor,
            "action": action,
            "app_id": app_id,
            "target": target,
            "plan_digest": plan_digest,
            "nonce": secrets.token_hex(16),
            "issued_at": now,
            "expires_at": exp,
        }
        body_b64 = _b64url_encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        sig_b64 = self._sign(body_b64)
        expires_at_iso = datetime.fromtimestamp(exp, tz=UTC).isoformat()
        return IssuedConfirmationToken(
            token=f"{body_b64}.{sig_b64}",
            expires_at=expires_at_iso,
            plan_digest=plan_digest,
        )

    def consume(
        self,
        token: str,
        *,
        actor: str,
        action: str,
        app_id: str,
        target: str,
    ) -> VerifiedPlanToken:
        """Verify signature, expiry, binding, and single-use nonce, then mark nonce spent."""
        if not isinstance(token, str) or "." not in token:
            raise TokenError("Malformed confirmation token format")
        parts = token.split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise TokenError("Malformed confirmation token format")
        body_b64, sig_b64 = parts
        expected_sig = self._sign(body_b64)
        if not hmac.compare_digest(sig_b64, expected_sig):
            raise TokenError("Invalid confirmation token signature")
        data = _parse_token_payload(body_b64)
        now = float(self._clock())
        expires_at = float(data["expires_at"])
        if now >= expires_at:
            raise TokenError("Confirmation token expired")
        if (data["actor"], data["action"], data["app_id"], data["target"]) != (
            actor,
            action,
            app_id,
            target,
        ):
            raise TokenError("Confirmation token binding mismatch")
        nonce = str(data["nonce"])
        if nonce in self._spent:
            raise TokenError("Confirmation token has already been used")
        self._spent[nonce] = expires_at
        self._spent.move_to_end(nonce)
        while len(self._spent) > self._max_spent:
            self._spent.popitem(last=False)
        return VerifiedPlanToken(
            actor=str(data["actor"]),
            action=str(data["action"]),
            app_id=str(data["app_id"]),
            target=str(data["target"]),
            plan_digest=str(data["plan_digest"]),
            nonce=nonce,
            issued_at=float(data["issued_at"]),
            expires_at=expires_at,
        )
