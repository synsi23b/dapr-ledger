from __future__ import annotations

import base64
import binascii
import json
import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthenticatedActor:
    actor: str
    roles: tuple[str, ...] = ()


class Authenticator:
    """Verifies Bearer JWTs (AKS/local) or ACA Easy Auth headers and resolves AuthenticatedActor."""

    def __init__(
        self,
        *,
        mode: str,
        dev_secret: str = "dev-local-secret-change-me-32-bytes!",
        audience: str = "hello-dapr-backend",
        issuer: str = "https://dev-local-issuer",
        tenant_id: str | None = None,
        trust_easy_auth: bool = False,
    ) -> None:
        self.mode = mode.strip().lower()
        self.dev_secret = dev_secret
        self.audience = audience
        self.issuer = issuer
        self.trust_easy_auth = trust_easy_auth
        self._jwks_client: jwt.PyJWKClient | None = None

        if self.mode == "entra":
            if not tenant_id:
                raise ValueError("ENTRA_TENANT_ID is required when AUTH_MODE=entra")
            jwks_url = f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"
            self._jwks_client = jwt.PyJWKClient(jwks_url, cache_keys=True)
            if issuer == "https://dev-local-issuer":
                self.issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"
        elif self.mode not in ("local", "easyauth"):
            raise ValueError(
                f"Unsupported AUTH_MODE: {mode!r} (expected 'local', 'entra', or 'easyauth')"
            )

    @classmethod
    def from_env(cls) -> Authenticator:
        mode = os.getenv("AUTH_MODE", "local").strip().lower()
        trust_easy_auth = os.getenv("TRUST_EASY_AUTH", "false").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        if mode == "entra":
            tenant_id = os.environ["ENTRA_TENANT_ID"]
            return cls(
                mode="entra",
                tenant_id=tenant_id,
                audience=os.environ["ENTRA_CLIENT_ID"],
                issuer=os.getenv(
                    "ENTRA_ISSUER",
                    f"https://login.microsoftonline.com/{tenant_id}/v2.0",
                ),
                trust_easy_auth=trust_easy_auth,
            )
        if mode == "easyauth":
            return cls(mode="easyauth", trust_easy_auth=True)
        return cls(
            mode="local",
            dev_secret=os.getenv("DEV_JWT_SECRET", "dev-local-secret-change-me-32-bytes!"),
            audience=os.getenv("DEV_JWT_AUDIENCE", "hello-dapr-backend"),
            issuer=os.getenv("DEV_JWT_ISSUER", "https://dev-local-issuer"),
            trust_easy_auth=trust_easy_auth,
        )

    def authenticate(self, token: str) -> AuthenticatedActor:
        try:
            if self.mode == "local":
                claims: dict[str, Any] = jwt.decode(
                    token,
                    self.dev_secret,
                    algorithms=["HS256"],
                    audience=self.audience,
                    issuer=self.issuer,
                )
            else:
                assert self._jwks_client is not None
                signing_key = self._jwks_client.get_signing_key_from_jwt(token)
                claims = jwt.decode(
                    token,
                    signing_key.key,
                    algorithms=["RS256"],
                    audience=self.audience,
                    issuer=self.issuer,
                )
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid bearer token: {exc}",
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        actor: str | None = None
        for field in ("preferred_username", "upn", "email", "name", "sub"):
            val = claims.get(field)
            if isinstance(val, str) and val.strip():
                actor = val.strip()
                break
        if actor is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token missing actor identity claim",
            )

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
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid X-MS-CLIENT-PRINCIPAL header: {exc}",
            ) from exc

        claims_list = payload.get("claims") if isinstance(payload, dict) else None
        if not isinstance(claims_list, list):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="X-MS-CLIENT-PRINCIPAL missing claims list",
            )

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
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="X-MS-CLIENT-PRINCIPAL missing actor identity claim",
            )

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
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Missing X-MS-CLIENT-PRINCIPAL header",
                )
            return self._parse_easy_auth_principal(principal)

        if self.mode == "entra":
            if bearer_token:
                return self.authenticate(bearer_token)
            if self.trust_easy_auth and principal:
                return self._parse_easy_auth_principal(principal)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Authorization: Bearer <token>",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if principal:
            return self._parse_easy_auth_principal(principal)
        x_actor = lower.get("x-actor", "").strip()
        if x_actor:
            raw_roles = lower.get("x-roles", "")
            roles = tuple(r.strip() for r in raw_roles.split(",") if r.strip())
            return AuthenticatedActor(actor=x_actor, roles=roles)
        if bearer_token:
            return self.authenticate(bearer_token)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=(
                "Missing local dev auth header (X-MS-CLIENT-PRINCIPAL, X-Actor, or Bearer token)"
            ),
        )


def get_current_actor(
    request: Request,
    _creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> AuthenticatedActor:
    authenticator: Authenticator = request.app.state.authenticator
    return authenticator.authenticate_headers(request.headers)


def require_roles(*allowed_roles: str) -> Callable[[AuthenticatedActor], AuthenticatedActor]:
    def _check(current: AuthenticatedActor = Depends(get_current_actor)) -> AuthenticatedActor:
        if not any(role in current.roles for role in allowed_roles):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required role (expected one of: {', '.join(allowed_roles)})",
            )
        return current

    return _check
