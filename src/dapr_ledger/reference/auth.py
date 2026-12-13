from __future__ import annotations

import base64
import binascii
import json
import os
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

_bearer = HTTPBearer(auto_error=False)
_DEFAULT_DEV_AUDIENCE = "dapr-ledger-checkpoint"
_DEFAULT_DEV_ISSUER = "https://dev-local-issuer"
_MIN_DEV_SECRET_BYTES = 32


class AuthenticationError(Exception):
    """Domain authentication failure raised by Authenticator before HTTP translation."""

    def __init__(self, detail: str, *, www_authenticate: str | None = None) -> None:
        super().__init__(detail)
        self.detail = detail
        self.www_authenticate = www_authenticate


@dataclass(frozen=True)
class AuthenticatedActor:
    actor: str
    roles: tuple[str, ...] = ()


class Authenticator:
    """Verifies Bearer JWTs or ACA Easy Auth headers and resolves AuthenticatedActor.

    Modes:
    - `entra`: RS256 Bearer tokens from Microsoft Entra ID (production).
    - `easyauth`: X-MS-CLIENT-PRINCIPAL injected by Azure Container Apps Easy Auth
      (production, only if the app is reachable exclusively through Easy Auth).
    - `local`: HS256 Bearer tokens signed with an explicit DEV_JWT_SECRET (development).
    - `insecure-headers`: trusts raw X-Actor / X-MS-CLIENT-PRINCIPAL headers (development).
    """

    def __init__(
        self,
        *,
        mode: str,
        dev_secret: str | None = None,
        audience: str = _DEFAULT_DEV_AUDIENCE,
        issuer: str = _DEFAULT_DEV_ISSUER,
        tenant_id: str | None = None,
        trust_easy_auth: bool = False,
        jwks_client: Any = None,
    ) -> None:
        self.mode = mode.strip().lower()
        self.dev_secret = dev_secret
        self.audience = audience
        self.issuer = issuer
        self.trust_easy_auth = trust_easy_auth
        self._jwks_client: Any = None
        self._jwks_lock = threading.Lock()

        if self.mode == "local":
            if not dev_secret or len(dev_secret.encode("utf-8")) < _MIN_DEV_SECRET_BYTES:
                raise ValueError(
                    f"AUTH_MODE=local requires DEV_JWT_SECRET of >= {_MIN_DEV_SECRET_BYTES} bytes"
                )
        elif self.mode == "entra":
            if jwks_client is not None:
                self._jwks_client = jwks_client
            else:
                if not tenant_id:
                    raise ValueError("ENTRA_TENANT_ID is required when AUTH_MODE=entra")
                jwks_url = f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"
                self._jwks_client = jwt.PyJWKClient(
                    jwks_url,
                    cache_keys=True,
                    cache_jwk_set=True,
                    lifespan=300,
                    timeout=10,
                )
            if tenant_id and issuer == _DEFAULT_DEV_ISSUER:
                self.issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"
        elif self.mode not in ("easyauth", "insecure-headers"):
            raise ValueError(
                f"Unsupported AUTH_MODE: {mode!r} "
                "(expected 'entra', 'easyauth', 'local', or 'insecure-headers')"
            )

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Authenticator:
        env = os.environ if environ is None else environ
        mode = env.get("AUTH_MODE", "local").strip().lower()
        trust_easy_auth = env.get("TRUST_EASY_AUTH", "false").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        if mode == "entra":
            tenant_id = env.get("ENTRA_TENANT_ID", "").strip()
            if not tenant_id:
                raise ValueError("ENTRA_TENANT_ID is required when AUTH_MODE=entra")
            audience = env.get("ENTRA_CLIENT_ID", "").strip()
            if not audience:
                raise ValueError("ENTRA_CLIENT_ID is required when AUTH_MODE=entra")
            return cls(
                mode="entra",
                tenant_id=tenant_id,
                audience=audience,
                issuer=env.get(
                    "ENTRA_ISSUER",
                    f"https://login.microsoftonline.com/{tenant_id}/v2.0",
                ),
                trust_easy_auth=trust_easy_auth,
            )
        if mode == "easyauth":
            return cls(mode="easyauth", trust_easy_auth=True)
        if mode == "insecure-headers":
            return cls(mode="insecure-headers")
        return cls(
            mode=mode,
            dev_secret=env.get("DEV_JWT_SECRET", "").strip() or None,
            audience=env.get("DEV_JWT_AUDIENCE", _DEFAULT_DEV_AUDIENCE),
            issuer=env.get("DEV_JWT_ISSUER", _DEFAULT_DEV_ISSUER),
            trust_easy_auth=trust_easy_auth,
        )

    def authenticate(self, token: str) -> AuthenticatedActor:
        try:
            if self.mode == "local":
                if self.dev_secret is None:
                    raise AuthenticationError("DEV_JWT_SECRET is not configured")
                claims: dict[str, Any] = jwt.decode(
                    token,
                    self.dev_secret,
                    algorithms=["HS256"],
                    audience=self.audience,
                    issuer=self.issuer,
                )
            else:
                if self._jwks_client is None:
                    raise AuthenticationError("Entra JWKS client is not configured")
                with self._jwks_lock:
                    signing_key = self._jwks_client.get_signing_key_from_jwt(token)
                claims = jwt.decode(
                    token,
                    signing_key.key,
                    algorithms=["RS256"],
                    audience=self.audience,
                    issuer=self.issuer,
                )
        except jwt.PyJWTError as exc:
            raise AuthenticationError(
                f"Invalid bearer token: {exc}",
                www_authenticate="Bearer",
            ) from exc

        actor: str | None = None
        for field in ("preferred_username", "upn", "email", "name", "sub"):
            val = claims.get(field)
            if isinstance(val, str) and val.strip():
                actor = val.strip()
                break
        if actor is None:
            raise AuthenticationError("Token missing actor identity claim")

        raw_roles = claims.get("roles")
        if isinstance(raw_roles, list):
            roles = tuple(r.strip() for r in raw_roles if isinstance(r, str) and r.strip())
        elif isinstance(raw_roles, str):
            roles = tuple(r.strip() for r in raw_roles.split() if r.strip())
        else:
            roles = ()

        return AuthenticatedActor(actor=actor, roles=roles)

    @staticmethod
    def _parse_easy_auth_principal(encoded: str) -> AuthenticatedActor:
        try:
            padded = encoded.strip() + "=" * (-len(encoded.strip()) % 4)
            payload = json.loads(base64.b64decode(padded).decode("utf-8"))
        except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuthenticationError(f"Invalid X-MS-CLIENT-PRINCIPAL header: {exc}") from exc

        claims_list = payload.get("claims") if isinstance(payload, dict) else None
        if not isinstance(claims_list, list):
            raise AuthenticationError("X-MS-CLIENT-PRINCIPAL missing claims list")

        name_typ = payload.get("name_typ")
        role_typ = payload.get("role_typ")
        actor_keys = [
            k
            for k in (
                "preferred_username",
                "upn",
                "email",
                "name",
                name_typ,
                "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
                "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
                "sub",
                "http://schemas.microsoft.com/identity/claims/objectidentifier",
            )
            if isinstance(k, str) and k
        ]
        role_keys = {
            k
            for k in (
                "roles",
                "role",
                role_typ,
                "http://schemas.microsoft.com/ws/2008/06/identity/claims/role",
            )
            if isinstance(k, str) and k
        }

        claims_by_typ: dict[str, list[str]] = {}
        for item in claims_list:
            if not isinstance(item, dict):
                continue
            typ = item.get("typ")
            val = item.get("val")
            if isinstance(typ, str) and isinstance(val, str) and val.strip():
                claims_by_typ.setdefault(typ, []).append(val.strip())

        actor: str | None = None
        for key in actor_keys:
            vals = claims_by_typ.get(key)
            if vals:
                actor = vals[0]
                break
        if actor is None:
            raise AuthenticationError("X-MS-CLIENT-PRINCIPAL missing actor identity claim")

        roles: list[str] = []
        for rkey in role_keys:
            roles.extend(claims_by_typ.get(rkey, ()))
        return AuthenticatedActor(actor=actor, roles=tuple(roles))

    def authenticate_headers(self, headers: Mapping[str, str]) -> AuthenticatedActor:
        lower = {k.lower(): v for k, v in headers.items()}
        principal = lower.get("x-ms-client-principal")
        auth_header = lower.get("authorization", "")
        bearer_token = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""

        if self.mode == "easyauth":
            if not principal:
                raise AuthenticationError("Missing X-MS-CLIENT-PRINCIPAL header")
            return self._parse_easy_auth_principal(principal)

        if self.mode == "entra":
            if bearer_token:
                return self.authenticate(bearer_token)
            if self.trust_easy_auth and principal:
                return self._parse_easy_auth_principal(principal)
            raise AuthenticationError(
                "Missing Authorization: Bearer <token>",
                www_authenticate="Bearer",
            )

        if self.mode == "local":
            if bearer_token:
                return self.authenticate(bearer_token)
            raise AuthenticationError(
                "Missing Authorization: Bearer <token>",
                www_authenticate="Bearer",
            )

        # insecure-headers: development only, trusts whatever the caller sends.
        if principal:
            return self._parse_easy_auth_principal(principal)
        x_actor = lower.get("x-actor", "").strip()
        if x_actor:
            raw_roles = lower.get("x-roles", "")
            roles = tuple(r.strip() for r in raw_roles.split(",") if r.strip())
            return AuthenticatedActor(actor=x_actor, roles=roles)
        raise AuthenticationError(
            "Missing insecure-headers dev auth header (X-MS-CLIENT-PRINCIPAL or X-Actor)"
        )


def get_current_actor(
    request: Request,
    _creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> AuthenticatedActor:
    authenticator: Authenticator = request.app.state.authenticator
    try:
        actor = authenticator.authenticate_headers(request.headers)
    except AuthenticationError as exc:
        headers = {"WWW-Authenticate": exc.www_authenticate} if exc.www_authenticate else None
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=exc.detail,
            headers=headers,
        ) from exc
    read_role: str | None = getattr(request.app.state, "read_role", None)
    if read_role and read_role not in actor.roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role {read_role!r} required",
        )
    return actor
