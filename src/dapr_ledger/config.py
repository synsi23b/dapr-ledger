from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from dapr_ledger._internal import parse_env_bool as parse_env_bool
from dapr_ledger._internal import parse_reload_interval as parse_reload_interval
from dapr_ledger._internal import resolve_app_id as resolve_app_id
from dapr_ledger._internal import split_env_csv as split_env_csv
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.dapr_http import ENV_API_TOKEN as ENV_API_TOKEN
from dapr_ledger.dapr_http import resolve_dapr_api_token as resolve_dapr_api_token
from dapr_ledger.dapr_http import resolve_dapr_http_url as resolve_dapr_http_url
from dapr_ledger.dapr_http import validate_dapr_url as validate_dapr_url
from dapr_ledger.signing import KeyResolver, LocalPemKeyResolver, LocalSigner, NoopKeyResolver


@dataclass(frozen=True)
class ReceiverClientConfig:
    """Resolved HTTP URL and auth settings for CheckpointReceiverClient."""

    receiver_url: str
    bearer_token: str | None = None
    entra_scope: str | None = None
    actor: str = "dapr-ledger-reconcile"
    roles: str | None = None


def resolve_receiver_client_config(
    environ: Mapping[str, str] | None = None,
    *,
    receiver_url: str | None = None,
    bearer_token: str | None = None,
    entra_scope: str | None = None,
    actor: str | None = None,
    roles: str | None = None,
    default_url: str = "http://localhost:8000",
    default_actor: str = "dapr-ledger-reconcile",
) -> ReceiverClientConfig:
    """Resolve CheckpointReceiverClient URL and auth settings from overrides or env."""
    env = os.environ if environ is None else environ
    raw_url = (
        receiver_url
        if receiver_url is not None
        else (env.get("RECEIVER_URL", "").strip() or default_url)
    )
    raw_token = (
        bearer_token if bearer_token is not None else env.get("RECEIVER_BEARER_TOKEN", "")
    ).strip()
    raw_scope = (
        entra_scope if entra_scope is not None else env.get("RECEIVER_ENTRA_SCOPE", "")
    ).strip()
    raw_actor = (actor if actor is not None else env.get("RECEIVER_ACTOR", "")).strip()
    raw_roles = (roles if roles is not None else env.get("RECEIVER_ROLES", "")).strip()
    return ReceiverClientConfig(
        receiver_url=validate_dapr_url(raw_url.rstrip("/")),
        bearer_token=raw_token or None,
        entra_scope=raw_scope or None,
        actor=raw_actor or default_actor,
        roles=raw_roles or None,
    )


def resolve_key_resolver_backend(
    backend: str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    allowed_vault_hosts: Sequence[str] = (),
    auto_detect_azure: bool = False,
) -> Literal["local", "azure", "none"]:
    """Resolve and validate the KeyResolver backend ('local', 'azure', or 'none')."""
    env = os.environ if environ is None else environ
    raw = (
        (backend.strip().lower() if backend is not None else "")
        or env.get("KEY_RESOLVER_BACKEND", "").strip().lower()
        or ("azure" if auto_detect_azure and allowed_vault_hosts else "local")
    )
    if raw not in ("local", "azure", "none"):
        raise ValueError(f"Unsupported KEY_RESOLVER_BACKEND: {raw!r}")
    return raw  # type: ignore[return-value]


def build_key_resolver(
    *,
    backend: str = "local",
    public_key_path: Path | None = None,
    signing_key_path: Path | None = None,
    allowed_vault_hosts: Sequence[str] = (),
    allowed_key_names: Sequence[str] = (),
    reload_interval_seconds: float | None = None,
    allow_unsafe_azure: bool = False,
) -> KeyResolver:
    """Construct the configured KeyResolver adapter for local PEM, Key Vault, or unsigned mode."""
    if backend == "none":
        return NoopKeyResolver()
    if backend == "azure":
        from dapr_ledger.azure import AzureKeyVaultKeyResolver

        key_names = tuple(allowed_key_names) or None
        if allow_unsafe_azure and not allowed_vault_hosts:
            return AzureKeyVaultKeyResolver.create_unsafe(allowed_key_names=key_names)
        return AzureKeyVaultKeyResolver(
            allowed_vault_hosts=tuple(allowed_vault_hosts),
            allowed_key_names=key_names,
        )
    if public_key_path is not None:
        return LocalPemKeyResolver(
            key_path=public_key_path,
            reload_interval_seconds=reload_interval_seconds,
        )
    if signing_key_path is not None:
        signer = LocalSigner(signing_key_path)
        return LocalPemKeyResolver(inline_pems={signer.key_id: signer.public_pem})
    raise ValueError(
        "KeyResolver requires --public-key-path / LOCAL_PUBLIC_KEY_PATH, "
        "--signing-key-path / SIGNING_KEY_PATH, or KEY_RESOLVER_BACKEND=azure|none"
    )


def build_allowlist_policy(
    environ: Mapping[str, str] | None = None,
    *,
    allowlist_path: Path | None = None,
    insecure_dev: bool = False,
    optional: bool = False,
    reload_interval_seconds: float | None = None,
    forbid_unsigned: bool = False,
) -> AllowlistPolicy | None:
    """Construct an AllowlistPolicy from an explicit path or environment mapping."""
    if allowlist_path is not None:
        return AllowlistPolicy.from_env(
            {"ALLOWLIST_PATH": str(allowlist_path)},
            reload_interval_seconds=reload_interval_seconds,
            forbid_unsigned=forbid_unsigned,
        )
    env = os.environ if environ is None else environ
    if optional and not (
        env.get("ALLOWLIST_PATH", "").strip() or env.get("ALLOWLIST_JSON", "").strip()
    ):
        return None
    if insecure_dev:
        return AllowlistPolicy.from_env_insecure_dev(
            env,
            reload_interval_seconds=reload_interval_seconds,
        )
    return AllowlistPolicy.from_env(
        env,
        reload_interval_seconds=reload_interval_seconds,
        forbid_unsigned=forbid_unsigned,
    )
