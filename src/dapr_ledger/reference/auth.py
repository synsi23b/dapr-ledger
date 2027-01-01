from __future__ import annotations

import base64
import binascii
import json
import math
import os
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from dapr_ledger.config import parse_env_bool

_bearer = HTTPBearer(auto_error=False)
_DEFAULT_DEV_AUDIENCE = "dapr-ledger-checkpoint"
_DEFAULT_DEV_ISSUER = "https://dev-local-issuer"
_MIN_DEV_SECRET_BYTES = 32
_TENANT_ID_RE = re.compile(r"\A[A-Za-z0-9._-]{1,128}\Z")
_ENTRA_ALLOWED_ALGORITHMS = frozenset({"RS256"})
_OIDC_ALLOWED_ALGORITHMS = frozenset(
    {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"}
)


def _validate_oidc_jwks_url(url: str) -> str:
    cleaned = url.strip()
    if (
        not cleaned
        or len(cleaned) > 2048
        or any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() or c in "#\\" for c in cleaned)
    ):
        raise ValueError(f"Invalid OIDC_JWKS_URL: {url!r}")
    try:
        parsed = urlparse(cleaned)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid OIDC_JWKS_URL: {cleaned!r}") from exc
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise ValueError("OIDC_JWKS_URL must be an https:// URL without credentials or fragments")
    return cleaned


def _validate_jwt_key_algorithm(alg: str, key: Any) -> None:
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

    expected: type[Any] | tuple[type[Any], ...] | None = None
    if alg.startswith(("RS", "PS")):
        expected = rsa.RSAPublicKey
    elif alg.startswith("ES"):
        expected = ec.EllipticCurvePublicKey
    elif alg == "EdDSA":
        expected = (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)
    if expected is not None and not isinstance(key, expected):
        raise AuthenticationError(
            "JWT algorithm does not match signing key type",
            www_authenticate="Bearer",
        )


def _extract_roles(claims: Mapping[str, Any], roles_claim: str) -> tuple[str, ...]:
    raw_roles: Any
    if roles_claim in claims:
        raw_roles = claims[roles_claim]
    elif "." in roles_claim:
        cur: Any = claims
        for segment in roles_claim.split("."):
            if isinstance(cur, Mapping) and segment in cur:
                cur = cur[segment]
            else:
                cur = None
                break
        raw_roles = cur
    else:
        raw_roles = None

    if isinstance(raw_roles, list):
        return tuple(r.strip() for r in raw_roles if isinstance(r, str) and r.strip())
    if isinstance(raw_roles, str):
        return tuple(r.strip() for r in raw_roles.split() if r.strip())
    return ()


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


@dataclass(frozen=True)
class AuthConfig:
    """Typed authentication settings for building an Authenticator without raw env dicts."""

    mode: str = "local"
    trust_easy_auth: bool = False
    entra_tenant_id: str | None = None
    entra_client_id: str | None = None
    entra_issuer: str | None = None
    oidc_jwks_url: str | None = None
    oidc_issuer: str | None = None
    oidc_audience: str | None = None
    oidc_roles_claim: str = "roles"
    dev_jwt_secret: str | None = field(default=None, repr=False)
    dev_jwt_audience: str = _DEFAULT_DEV_AUDIENCE
    dev_jwt_issuer: str = _DEFAULT_DEV_ISSUER

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> AuthConfig:
        env = os.environ if environ is None else environ
        return cls(
            mode=env.get("AUTH_MODE", "local").strip().lower() or "local",
            trust_easy_auth=parse_env_bool(env.get("TRUST_EASY_AUTH"), default=False),
            entra_tenant_id=env.get("ENTRA_TENANT_ID", "").strip() or None,
            entra_client_id=env.get("ENTRA_CLIENT_ID", "").strip() or None,
            entra_issuer=env.get("ENTRA_ISSUER", "").strip() or None,
            oidc_jwks_url=env.get("OIDC_JWKS_URL", "").strip() or None,
            oidc_issuer=env.get("OIDC_ISSUER", "").strip() or None,
            oidc_audience=env.get("OIDC_AUDIENCE", "").strip() or None,
            oidc_roles_claim=env.get("OIDC_ROLES_CLAIM", "").strip() or "roles",
            dev_jwt_secret=env.get("DEV_JWT_SECRET", "").strip() or None,
            dev_jwt_audience=env.get("DEV_JWT_AUDIENCE", "").strip() or _DEFAULT_DEV_AUDIENCE,
            dev_jwt_issuer=env.get("DEV_JWT_ISSUER", "").strip() or _DEFAULT_DEV_ISSUER,
        )

    def build(self) -> Authenticator:
        mode = self.mode.strip().lower()
        if mode == "entra":
            tenant_id = (self.entra_tenant_id or "").strip()
            if not tenant_id:
                raise ValueError("ENTRA_TENANT_ID is required when AUTH_MODE=entra")
            audience = (self.entra_client_id or "").strip()
            if not audience:
                raise ValueError("ENTRA_CLIENT_ID is required when AUTH_MODE=entra")
            default_iss = f"https://login.microsoftonline.com/{tenant_id}/v2.0"
            return Authenticator(
                mode="entra",
                tenant_id=tenant_id,
                audience=audience,
                issuer=(self.entra_issuer or "").strip() or default_iss,
                trust_easy_auth=self.trust_easy_auth,
            )
        if mode == "oidc":
            jwks_url = (self.oidc_jwks_url or "").strip()
            if not jwks_url:
                raise ValueError("OIDC_JWKS_URL is required when AUTH_MODE=oidc")
            issuer = (self.oidc_issuer or "").strip()
            if not issuer:
                raise ValueError("OIDC_ISSUER is required when AUTH_MODE=oidc")
            audience = (self.oidc_audience or "").strip()
            if not audience:
                raise ValueError("OIDC_AUDIENCE is required when AUTH_MODE=oidc")
            return Authenticator(
                mode="oidc",
                jwks_url=jwks_url,
                issuer=issuer,
                audience=audience,
                roles_claim=self.oidc_roles_claim,
            )
        if mode == "easyauth":
            return Authenticator(mode="easyauth", trust_easy_auth=True)
        if mode == "insecure-headers":
            return Authenticator(mode="insecure-headers")
        return Authenticator(
            mode=mode,
            dev_secret=(self.dev_jwt_secret or "").strip() or None,
            audience=(self.dev_jwt_audience or "").strip() or _DEFAULT_DEV_AUDIENCE,
            issuer=(self.dev_jwt_issuer or "").strip() or _DEFAULT_DEV_ISSUER,
            trust_easy_auth=self.trust_easy_auth,
        )


class _CooldownJWKClient(jwt.PyJWKClient):
    """PyJWKClient that rate-limits forced JWKS refreshes on unknown kids."""

    def __init__(
        self,
        uri: str,
        *,
        refresh_cooldown_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        **kwargs: Any,
    ) -> None:
        super().__init__(uri, **kwargs)
        self._refresh_cooldown = refresh_cooldown_seconds
        self._clock = clock
        self._last_fetch_at: float | None = None

    def get_signing_key(self, kid: str) -> jwt.PyJWK:
        if not isinstance(kid, str) or not kid.strip() or len(kid) > 256:
            raise jwt.PyJWKClientError("Invalid or missing JWT kid")
        return super().get_signing_key(kid)

    def get_jwk_set(self, refresh: bool = False) -> jwt.PyJWKSet:
        if not refresh and self.jwk_set_cache is not None:
            cached = self.jwk_set_cache.get()
            if cached is not None:
                return cached
        now = self._clock()
        if self._last_fetch_at is not None and (now - self._last_fetch_at) < self._refresh_cooldown:
            if refresh and self.jwk_set_cache is not None:
                cached = self.jwk_set_cache.get()
                if cached is not None:
                    return cached
            raise jwt.PyJWKClientError("JWKS refresh cooldown active")
        result = super().get_jwk_set(refresh=refresh)
        self._last_fetch_at = now
        return result


class Authenticator:
    """Verifies Bearer JWTs or ACA Easy Auth headers and resolves AuthenticatedActor.

    Modes:
    - `entra`: RS256 Bearer tokens from Microsoft Entra ID (production).
    - `oidc`: asymmetric Bearer tokens from any OIDC IdP via OIDC_JWKS_URL (production).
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
        audience: str | None = None,
        issuer: str | None = None,
        tenant_id: str | None = None,
        jwks_url: str | None = None,
        roles_claim: str = "roles",
        trust_easy_auth: bool = False,
        jwks_client: Any = None,
        jwks_refresh_cooldown_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if (
            isinstance(jwks_refresh_cooldown_seconds, bool)
            or not isinstance(jwks_refresh_cooldown_seconds, (int, float))
            or not math.isfinite(jwks_refresh_cooldown_seconds)
            or jwks_refresh_cooldown_seconds < 0
        ):
            raise ValueError("jwks_refresh_cooldown_seconds must be finite and >= 0")
        self.mode = mode.strip().lower()
        self.dev_secret = dev_secret
        self.audience = (audience.strip() if audience else "") or _DEFAULT_DEV_AUDIENCE
        self.issuer = _DEFAULT_DEV_ISSUER if issuer is None else issuer
        cleaned_roles_claim = roles_claim.strip() if isinstance(roles_claim, str) else ""
        if not cleaned_roles_claim:
            raise ValueError("OIDC_ROLES_CLAIM / roles_claim must be a non-empty string")
        self.roles_claim = cleaned_roles_claim
        self.trust_easy_auth = trust_easy_auth
        self._jwks_client: Any = None
        self._jwks_lock = threading.Lock()
        self._allowed_algorithms: frozenset[str] = _ENTRA_ALLOWED_ALGORITHMS

        if self.mode == "local":
            if not dev_secret or len(dev_secret.encode("utf-8")) < _MIN_DEV_SECRET_BYTES:
                raise ValueError(
                    f"AUTH_MODE=local requires DEV_JWT_SECRET of >= {_MIN_DEV_SECRET_BYTES} bytes"
                )
        elif self.mode == "entra":
            self._init_entra(
                audience=audience,
                issuer=issuer,
                tenant_id=tenant_id,
                jwks_client=jwks_client,
                jwks_refresh_cooldown_seconds=jwks_refresh_cooldown_seconds,
                clock=clock,
            )
        elif self.mode == "oidc":
            self._init_oidc(
                audience=audience,
                issuer=issuer,
                jwks_url=jwks_url,
                jwks_client=jwks_client,
                jwks_refresh_cooldown_seconds=jwks_refresh_cooldown_seconds,
                clock=clock,
            )
        elif self.mode not in ("easyauth", "insecure-headers"):
            raise ValueError(
                f"Unsupported AUTH_MODE: {mode!r} "
                "(expected 'entra', 'oidc', 'easyauth', 'local', or 'insecure-headers')"
            )

    @staticmethod
    def _build_jwks_client(
        jwks_url: str,
        *,
        jwks_refresh_cooldown_seconds: float,
        clock: Callable[[], float],
    ) -> _CooldownJWKClient:
        return _CooldownJWKClient(
            jwks_url,
            refresh_cooldown_seconds=jwks_refresh_cooldown_seconds,
            clock=clock,
            cache_keys=False,
            cache_jwk_set=True,
            lifespan=300,
            timeout=10,
        )

    def _init_entra(
        self,
        *,
        audience: str | None,
        issuer: str | None,
        tenant_id: str | None,
        jwks_client: Any,
        jwks_refresh_cooldown_seconds: float,
        clock: Callable[[], float],
    ) -> None:
        if not audience or not audience.strip():
            raise ValueError("ENTRA_CLIENT_ID / audience is required when AUTH_MODE=entra")
        self.audience = audience.strip()
        if tenant_id is not None:
            tenant_id = tenant_id.strip()
            if (
                tenant_id in (".", "..")
                or ".." in tenant_id
                or not _TENANT_ID_RE.fullmatch(tenant_id)
            ):
                raise ValueError(f"Invalid ENTRA_TENANT_ID: {tenant_id!r}")
        if jwks_client is not None:
            self._jwks_client = jwks_client
        else:
            if not tenant_id:
                raise ValueError("ENTRA_TENANT_ID is required when AUTH_MODE=entra")
            entra_jwks_url = f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"
            self._jwks_client = self._build_jwks_client(
                entra_jwks_url,
                jwks_refresh_cooldown_seconds=jwks_refresh_cooldown_seconds,
                clock=clock,
            )
        if tenant_id and (issuer is None or issuer == _DEFAULT_DEV_ISSUER):
            self.issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"
        self._allowed_algorithms = _ENTRA_ALLOWED_ALGORITHMS

    def _init_oidc(
        self,
        *,
        audience: str | None,
        issuer: str | None,
        jwks_url: str | None,
        jwks_client: Any,
        jwks_refresh_cooldown_seconds: float,
        clock: Callable[[], float],
    ) -> None:
        if not audience or not audience.strip():
            raise ValueError("OIDC_AUDIENCE / audience is required when AUTH_MODE=oidc")
        self.audience = audience.strip()
        cleaned_issuer = (issuer or "").strip()
        if not cleaned_issuer:
            raise ValueError("OIDC_ISSUER / issuer is required when AUTH_MODE=oidc")
        self.issuer = cleaned_issuer
        if jwks_client is not None:
            self._jwks_client = jwks_client
        else:
            if not jwks_url or not jwks_url.strip():
                raise ValueError("OIDC_JWKS_URL / jwks_url is required when AUTH_MODE=oidc")
            validated_url = _validate_oidc_jwks_url(jwks_url)
            self._jwks_client = self._build_jwks_client(
                validated_url,
                jwks_refresh_cooldown_seconds=jwks_refresh_cooldown_seconds,
                clock=clock,
            )
        self._allowed_algorithms = _OIDC_ALLOWED_ALGORITHMS

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> Authenticator:
        return AuthConfig.from_env(environ).build()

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
                    options={"require": ["exp"]},
                )
            else:
                if self._jwks_client is None:
                    label = "OIDC" if self.mode == "oidc" else "Entra"
                    raise AuthenticationError(f"{label} JWKS client is not configured")
                header = jwt.get_unverified_header(token)
                alg = header.get("alg")
                if not isinstance(alg, str) or alg not in self._allowed_algorithms:
                    raise AuthenticationError(
                        "Unsupported JWT algorithm", www_authenticate="Bearer"
                    )
                raw_kid = header.get("kid")
                if raw_kid is not None and (
                    not isinstance(raw_kid, str) or not raw_kid.strip() or len(raw_kid) > 256
                ):
                    raise AuthenticationError("Invalid JWT kid header", www_authenticate="Bearer")
                with self._jwks_lock:
                    signing_key = self._jwks_client.get_signing_key_from_jwt(token)
                _validate_jwt_key_algorithm(alg, signing_key.key)
                claims = jwt.decode(
                    token,
                    signing_key.key,
                    algorithms=[alg],
                    audience=self.audience,
                    issuer=self.issuer,
                    options={"require": ["exp"]},
                )
        except (jwt.PyJWTError, TypeError, ValueError) as exc:
            raise AuthenticationError(
                f"Invalid bearer token: {exc}",
                www_authenticate="Bearer",
            ) from exc

        actor: str | None = None
        for claim_name in ("preferred_username", "upn", "email", "name", "sub"):
            val = claims.get(claim_name)
            if isinstance(val, str) and val.strip():
                actor = val.strip()
                break
        if actor is None:
            raise AuthenticationError("Token missing actor identity claim")

        roles = _extract_roles(claims, self.roles_claim)
        return AuthenticatedActor(actor=actor, roles=roles)

    @staticmethod
    def _parse_easy_auth_principal(encoded: str) -> AuthenticatedActor:
        cleaned = encoded.strip()
        if not cleaned or len(cleaned) > 65536:
            raise AuthenticationError("Invalid X-MS-CLIENT-PRINCIPAL header")
        try:
            b64 = cleaned.replace("-", "+").replace("_", "/")
            padded = b64 + "=" * (-len(b64) % 4)
            payload = json.loads(base64.b64decode(padded, validate=True).decode("utf-8"))
        except (
            binascii.Error,
            ValueError,
            UnicodeDecodeError,
            json.JSONDecodeError,
            RecursionError,
        ) as exc:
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

        if self.mode in ("local", "oidc"):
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
