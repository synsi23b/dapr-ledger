from __future__ import annotations

import asyncio
import base64
import os
from collections.abc import Mapping
from dataclasses import dataclass

from pydantic import BaseModel

from dapr_ledger.azure_blob import AzureBlobClient
from dapr_ledger.ledger import Ledger
from dapr_ledger.mongo import MongoLedgerStorage, open_async_mongo_client
from dapr_ledger.privacy import LocalAesKeyWrapper, PrivacyManager, PrivacyPolicy
from dapr_ledger.privacy_cache import CachingSubjectStore
from dapr_ledger.privacy_stores import MongoSubjectStore
from dapr_ledger.signing import NoopSigner
from dapr_ledger.worm_publisher import AzureBlobWormPublisher

CONTAINERS: tuple[str, ...] = (
    "checkpoints-app-alpha",
    "checkpoints-app-beta",
    "ops-audit",
    "reconcile-state",
)


class UserProfile(BaseModel):
    user_id: str
    email: str
    full_name: str
    tier: str


class AppEvent(BaseModel):
    id: str
    kind: str
    detail: str


@dataclass(frozen=True, slots=True)
class PlaygroundSeedConfig:
    alpha_mongo_uri: str
    beta_mongo_uri: str
    azure_connection_string: str
    alpha_keks: dict[str, bytes]
    beta_keks: dict[str, bytes]
    cache_epoch_poll_seconds: float = 2.0


def _decode_kek(env: Mapping[str, str], name: str) -> bytes:
    raw = env.get(name, "").strip()
    if not raw:
        raise ValueError(f"Missing required KEK environment variable: {name}")
    decoded = base64.b64decode(raw, validate=True)
    if len(decoded) != 32:
        raise ValueError(f"{name} must decode to 32 bytes, got {len(decoded)}")
    return decoded


def seed_config_from_env(environ: Mapping[str, str] | None = None) -> PlaygroundSeedConfig:
    env = os.environ if environ is None else environ
    conn = env.get("AZURE_STORAGE_CONNECTION_STRING", "").strip()
    if not conn:
        raise ValueError("AZURE_STORAGE_CONNECTION_STRING is required")
    return PlaygroundSeedConfig(
        alpha_mongo_uri=env.get("APP_ALPHA_MONGO_URI", "mongodb://mongo:27017").strip(),
        beta_mongo_uri=env.get("APP_BETA_MONGO_URI", "mongodb://mongo:27017").strip(),
        azure_connection_string=conn,
        alpha_keks={
            "v1": _decode_kek(env, "APP_ALPHA_KEK_V1"),
            "v2": _decode_kek(env, "APP_ALPHA_KEK_V2"),
        },
        beta_keks={
            "v1": _decode_kek(env, "APP_BETA_KEK_V1"),
            "v2": _decode_kek(env, "APP_BETA_KEK_V2"),
        },
    )


def build_kek_wrapper(keys: Mapping[str, bytes], *, active_key_id: str) -> LocalAesKeyWrapper:
    return LocalAesKeyWrapper(keys=dict(keys), active_key_id=active_key_id)


def build_user_privacy_policy() -> PrivacyPolicy:
    return PrivacyPolicy.user_ledger(encrypt_notes=True, encrypt_fields=("email", "full_name"))


async def _seed_app_alpha(cfg: PlaygroundSeedConfig, blobs: AzureBlobClient) -> None:
    client, close_mongo = open_async_mongo_client(cfg.alpha_mongo_uri)
    publisher = AzureBlobWormPublisher(blobs=blobs, container_name="checkpoints-app-alpha")
    try:
        storage = MongoLedgerStorage(client["app_alpha_db"])
        await storage.ensure_indexes("user_profiles")
        await storage.ensure_indexes("app_events")
        raw_subjects = MongoSubjectStore(storage, collection="dapr_ledger_subjects")
        await raw_subjects.ensure_indexes()
        cached_subjects = CachingSubjectStore(
            raw_subjects,
            ttl_seconds=300.0,
            epoch_poll_interval_seconds=cfg.cache_epoch_poll_seconds,
        )

        # Seed alice & carol wrapped under v1 so KEK inventory & batch re-wrap demo has v1 rows.
        privacy_v1 = PrivacyManager(
            cached_subjects,
            key_wrapper=build_kek_wrapper(cfg.alpha_keks, active_key_id="v1"),
        )
        profiles_v1 = Ledger(
            app_id="app-alpha",
            ledger_id="user_profiles",
            stream_key="user_id",
            storage=storage,
            signer=NoopSigner(),
            publisher=publisher,
            schema=UserProfile,
            privacy=privacy_v1,
            privacy_policy=build_user_privacy_policy(),
        )
        if await profiles_v1.get_latest_unverified("alice@example.com") is None:
            await profiles_v1.append(
                UserProfile(
                    user_id="alice@example.com",
                    email="alice@example.com",
                    full_name="Alice Tanaka",
                    tier="enterprise",
                ),
                actor="alice@example.com",
                notes="Initial enterprise profile",
            )
        if await profiles_v1.get_latest_unverified("carol@example.com") is None:
            await profiles_v1.append(
                UserProfile(
                    user_id="carol@example.com",
                    email="carol@example.com",
                    full_name="Carol Watanabe",
                    tier="standard",
                ),
                actor="carol@example.com",
                notes="Initial standard profile",
            )

        # Seed bob wrapped under active v2.
        privacy_v2 = PrivacyManager(
            cached_subjects,
            key_wrapper=build_kek_wrapper(cfg.alpha_keks, active_key_id="v2"),
        )
        profiles_v2 = Ledger(
            app_id="app-alpha",
            ledger_id="user_profiles",
            stream_key="user_id",
            storage=storage,
            signer=NoopSigner(),
            publisher=publisher,
            schema=UserProfile,
            privacy=privacy_v2,
            privacy_policy=build_user_privacy_policy(),
        )
        if await profiles_v2.get_latest_unverified("bob@example.com") is None:
            await profiles_v2.append(
                UserProfile(
                    user_id="bob@example.com",
                    email="bob@example.com",
                    full_name="Bob Sato",
                    tier="pro",
                ),
                actor="bob@example.com",
                notes="Initial pro profile",
            )

        events = Ledger(
            app_id="app-alpha",
            ledger_id="app_events",
            stream_key="id",
            storage=storage,
            signer=NoopSigner(),
            publisher=publisher,
            schema=AppEvent,
        )
        if await events.get_latest_unverified("evt-bootstrap") is None:
            await events.append(
                AppEvent(id="evt-bootstrap", kind="startup", detail="Mode B seed initialized"),
                actor="system",
                notes="Seed event",
            )

        await profiles_v2.flush()
        await events.flush()
        print("Seeded app-alpha (user_profiles: alice[v1], carol[v1], bob[v2]; app_events: 1)")
    finally:
        await close_mongo()


async def _seed_app_beta(cfg: PlaygroundSeedConfig, blobs: AzureBlobClient) -> None:
    client, close_mongo = open_async_mongo_client(cfg.beta_mongo_uri)
    publisher = AzureBlobWormPublisher(blobs=blobs, container_name="checkpoints-app-beta")
    try:
        storage = MongoLedgerStorage(client["app_beta_db"])
        await storage.ensure_indexes("user_profiles")
        raw_subjects = MongoSubjectStore(storage, collection="dapr_ledger_subjects")
        await raw_subjects.ensure_indexes()
        cached_subjects = CachingSubjectStore(
            raw_subjects,
            ttl_seconds=300.0,
            epoch_poll_interval_seconds=cfg.cache_epoch_poll_seconds,
        )
        privacy = PrivacyManager(
            cached_subjects,
            key_wrapper=build_kek_wrapper(cfg.beta_keks, active_key_id="v1"),
        )
        profiles = Ledger(
            app_id="app-beta",
            ledger_id="user_profiles",
            stream_key="user_id",
            storage=storage,
            signer=NoopSigner(),
            publisher=publisher,
            schema=UserProfile,
            privacy=privacy,
            privacy_policy=build_user_privacy_policy(),
        )
        existing = await profiles.get_history_unverified("dave@example.com")
        if not existing:
            await profiles.append(
                UserProfile(
                    user_id="dave@example.com",
                    email="dave@example.com",
                    full_name="Dave Suzuki",
                    tier="trial",
                ),
                actor="dave@example.com",
                notes="Created trial account",
            )
            await profiles.append(
                UserProfile(
                    user_id="dave@example.com",
                    email="dave@example.com",
                    full_name="Dave Suzuki",
                    tier="pro",
                ),
                actor="dave@example.com",
                notes="Upgraded to pro",
            )
        await profiles.flush()
        print("Seeded app-beta (user_profiles: dave[v1], 2 versions)")
    finally:
        await close_mongo()


async def seed_all(cfg: PlaygroundSeedConfig) -> None:
    blobs = AzureBlobClient(
        connection_string=cfg.azure_connection_string,
        caller_name="command-center-producer",
    )
    try:
        for container in CONTAINERS:
            await blobs.ensure_container(container)
        await _seed_app_alpha(cfg, blobs)
        await _seed_app_beta(cfg, blobs)
    finally:
        await blobs.close()


def main() -> None:
    asyncio.run(seed_all(seed_config_from_env()))


if __name__ == "__main__":
    main()
