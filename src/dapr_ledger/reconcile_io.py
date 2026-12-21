from __future__ import annotations

import argparse
import logging
import math
import os
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from dapr_ledger._internal import close_resource
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.config import (
    ENV_API_TOKEN,
    build_allowlist_policy,
    build_key_resolver,
    parse_env_bool,
    resolve_app_id,
    resolve_dapr_api_token,
    resolve_key_resolver_backend,
    split_env_csv,
)
from dapr_ledger.dapr_http import (
    DaprHttpClient,
    resolve_dapr_http_url,
    validate_dapr_url,
    validate_path_segment,
)
from dapr_ledger.dapr_state import DaprStateLedgerStorage
from dapr_ledger.models import validate_identifier
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.postgres import PostgresLedgerStorage
from dapr_ledger.publisher import DaprEventPublisher, EventPublisher
from dapr_ledger.receiver_client import CheckpointReceiverClient
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import LedgerStorage
from dapr_ledger.storage import WormLedgerReader as WormLedgerReader
from dapr_ledger.storage import WormStreamReader as WormStreamReader
from dapr_ledger.worm import OfflineWormReader

logger = logging.getLogger(__name__)


def _require_async_mongo_client() -> type[Any]:
    try:
        from pymongo import AsyncMongoClient
    except ImportError as exc:
        raise ImportError(
            'MongoLedgerStorage requires the "mongo" extra: pip install "dapr-ledger[mongo]"'
        ) from exc
    return AsyncMongoClient


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the CLI parser for the dapr-ledger-reconcile pre-start gate."""
    parser = argparse.ArgumentParser(
        prog="dapr-ledger-reconcile",
        description="Pre-start ledger verification and WORM disaster-recovery gate.",
    )
    parser.add_argument("--app-id", help="Producer app_id (default: DAPR_APP_ID / APP_ID)")
    parser.add_argument(
        "--ledger-id",
        action="append",
        dest="ledger_ids",
        help="Target ledger_id (repeatable; default: LEDGER_IDS or LEDGER_ID)",
    )
    parser.add_argument(
        "--stream",
        action="append",
        dest="streams",
        help="Optional stream_key filter (repeatable; default: RECONCILE_STREAMS)",
    )
    mode_grp = parser.add_mutually_exclusive_group()
    mode_grp.add_argument(
        "--mode",
        choices=("verify", "restore"),
        help="Gate mode: 'verify' (fail-closed default) or 'restore' (hydrate DB from WORM)",
    )
    mode_grp.add_argument(
        "--restore",
        action="store_true",
        help="Shortcut for --mode restore (run only with live producer replicas at 0)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview restore or ahead-replay actions without writing to storage or Pub/Sub",
    )
    parser.add_argument(
        "--no-replay-ahead",
        action="store_true",
        help="Skip re-publishing verified producer_ahead entries to Dapr Pub/Sub",
    )
    parser.add_argument(
        "--storage-backend",
        choices=("dapr", "postgres", "mongo"),
        help="Producer LedgerStorage backend (default: LEDGER_STORAGE_BACKEND or auto-detect)",
    )
    parser.add_argument("--dapr-url", help="Dapr sidecar HTTP URL (default: DAPR_HTTP_URL/PORT)")
    parser.add_argument("--dapr-api-token", help="Optional Dapr sidecar API token")
    parser.add_argument("--statestore", help="Dapr state store name (default: statestore)")
    parser.add_argument("--pubsub", help="Dapr pubsub component name (default: pubsub)")
    parser.add_argument("--topic", help="Dapr pubsub topic (default: ledger-entries)")
    parser.add_argument("--ordering-metadata-key", help="Optional Dapr ordering metadata key")
    parser.add_argument(
        "--dapr-wait-timeout",
        type=float,
        help="Seconds to wait for daprd outbound health (default: 30.0)",
    )
    parser.add_argument(
        "--shutdown-dapr-sidecar",
        action="store_true",
        default=None,
        help="POST /v1.0/shutdown to daprd when exiting (for one-shot Jobs)",
    )
    parser.add_argument("--postgres-dsn", help="PostgreSQL connection string")
    parser.add_argument("--postgres-schema", help="PostgreSQL schema (default: public)")
    parser.add_argument("--postgres-table-prefix", help="PostgreSQL table prefix")
    parser.add_argument(
        "--postgres-auto-create-tables",
        action="store_true",
        default=None,
        help="Allow PostgresLedgerStorage DDL creation (disabled by default)",
    )
    parser.add_argument("--mongo-uri", help="MongoDB connection URI")
    parser.add_argument("--mongo-db", help="MongoDB database name")
    parser.add_argument("--mongo-heads-collection", help="MongoDB stream heads collection name")
    parser.add_argument("--mongo-cursors-collection", help="MongoDB pub cursors collection name")
    parser.add_argument(
        "--mongo-auto-create-indexes",
        action="store_true",
        default=None,
        help="Allow MongoLedgerStorage index creation (disabled by default)",
    )
    parser.add_argument(
        "--worm-source",
        choices=("receiver", "azure", "jsonl"),
        help="Authoritative WORM source (default: WORM_SOURCE or receiver)",
    )
    parser.add_argument(
        "--receiver-url", help="CheckpointReceiver HTTP URL (default: RECEIVER_URL)"
    )
    parser.add_argument("--receiver-bearer-token", help="Static Bearer JWT for CheckpointReceiver")
    parser.add_argument("--receiver-entra-scope", help="Entra scope for DefaultAzureCredential")
    parser.add_argument("--receiver-actor", help="Dev X-Actor header when no token/scope is set")
    parser.add_argument("--receiver-roles", help="Dev X-Roles header when no token/scope is set")
    parser.add_argument("--http-timeout", type=float, help="Receiver HTTP timeout seconds")
    parser.add_argument("--http-retries", type=int, help="Receiver HTTP transient retries")
    parser.add_argument("--worm-jsonl", type=Path, help="Path to WORM checkpoints.jsonl")
    parser.add_argument("--incidents-jsonl", type=Path, help="Optional WORM incidents.jsonl")
    parser.add_argument("--azure-account-url", help="Azure Blob Storage account URL")
    parser.add_argument("--azure-connection-string", help="Azure Blob Storage connection string")
    parser.add_argument("--checkpoints-container", help="Azure WORM checkpoints container")
    parser.add_argument("--incidents-container", help="Azure WORM incidents container")
    parser.add_argument(
        "--key-resolver-backend",
        choices=("local", "azure"),
        help="KeyResolver backend (default: KEY_RESOLVER_BACKEND or auto-detect)",
    )
    parser.add_argument("--public-key-path", type=Path, help="Local public PEM file or directory")
    parser.add_argument("--signing-key-path", type=Path, help="Optional signing key PEM fallback")
    parser.add_argument("--key-vault-allowed-hosts", help="Comma-separated Key Vault hosts")
    parser.add_argument("--key-vault-allowed-key-names", help="Comma-separated Key Vault key names")
    parser.add_argument(
        "--allowed-key-id",
        action="append",
        dest="allowed_key_ids",
        help="Optional allowlisted key_id (repeatable)",
    )
    parser.add_argument("--allowlist-path", type=Path, help="Optional allowlist JSON file path")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    return parser


@dataclass(frozen=True)
class ReconcileGateConfig:
    """Resolved runtime configuration for the pre-start reconciliation gate."""

    app_id: str
    ledger_ids: tuple[str, ...]
    streams: tuple[str, ...]
    mode: Literal["verify", "restore"]
    dry_run: bool
    replay_ahead: bool
    storage_backend: Literal["dapr", "postgres", "mongo"]
    has_dapr_sidecar: bool
    dapr_http_url: str | None
    dapr_api_token: str | None
    statestore: str
    pubsub: str
    topic: str
    ordering_metadata_key: str | None
    dapr_wait_timeout: float
    shutdown_dapr_sidecar: bool
    postgres_dsn: str | None
    postgres_schema: str
    postgres_table_prefix: str
    postgres_auto_create_tables: bool
    mongo_uri: str | None
    mongo_db: str | None
    mongo_heads_collection: str
    mongo_cursors_collection: str
    mongo_auto_create_indexes: bool
    worm_source: Literal["receiver", "azure", "jsonl"]
    receiver_url: str | None
    receiver_bearer_token: str | None
    receiver_entra_scope: str | None
    receiver_actor: str
    receiver_roles: str | None
    http_timeout: float
    http_retries: int
    worm_jsonl: Path | None
    incidents_jsonl: Path | None
    azure_account_url: str | None
    azure_connection_string: str | None
    checkpoints_container: str
    incidents_container: str
    key_resolver_backend: Literal["local", "azure"]
    public_key_path: Path | None
    signing_key_path: Path | None
    key_vault_allowed_hosts: tuple[str, ...]
    key_vault_allowed_key_names: tuple[str, ...]
    allowed_key_ids: tuple[str, ...] | None
    allowlist_path: Path | None
    json_output: bool
    _environ: dict[str, str]

    @classmethod
    def from_env_and_args(
        cls,
        argv: Sequence[str] | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> ReconcileGateConfig:
        env = dict(os.environ if environ is None else environ)
        args = build_arg_parser().parse_args(list(argv) if argv is not None else None)

        app_id = resolve_app_id(
            args.app_id,
            environ=env,
            missing_message="app_id is required (--app-id, DAPR_APP_ID, or APP_ID)",
        )

        raw_ledgers = (
            tuple(args.ledger_ids)
            if args.ledger_ids
            else split_env_csv(env.get("LEDGER_IDS") or env.get("LEDGER_ID"))
        )
        if not raw_ledgers:
            raise ValueError(
                "At least one ledger_id is required (--ledger-id, LEDGER_IDS, or LEDGER_ID)"
            )
        ledger_ids = tuple(
            validate_identifier(lid, field_name="ledger_id", is_ledger_id=True)
            for lid in raw_ledgers
        )

        raw_streams = (
            tuple(args.streams) if args.streams else split_env_csv(env.get("RECONCILE_STREAMS"))
        )
        streams = tuple(validate_identifier(s, field_name="stream_key") for s in raw_streams)

        if args.restore:
            mode_raw = "restore"
        elif args.mode is not None:
            mode_raw = args.mode
        else:
            mode_raw = env.get("RECONCILE_MODE", "verify").strip().lower() or "verify"
        if mode_raw not in ("verify", "restore"):
            raise ValueError(f"Unsupported RECONCILE_MODE: {mode_raw!r} (expected verify/restore)")
        mode: Literal["verify", "restore"] = mode_raw  # type: ignore[assignment]

        dry_run = bool(args.dry_run or parse_env_bool(env.get("RECONCILE_DRY_RUN"), default=False))
        replay_ahead = (
            False
            if args.no_replay_ahead
            else parse_env_bool(env.get("RECONCILE_REPLAY_AHEAD"), default=True)
        )

        postgres_dsn = (
            args.postgres_dsn
            or env.get("POSTGRES_DSN", "").strip()
            or env.get("POSTGRES_URL", "").strip()
            or env.get("DATABASE_URL", "").strip()
            or None
        )
        mongo_uri = (
            args.mongo_uri
            or env.get("MONGO_URI", "").strip()
            or env.get("MONGO_URL", "").strip()
            or None
        )
        mongo_db = (
            args.mongo_db
            or env.get("MONGO_DB", "").strip()
            or env.get("MONGO_DATABASE", "").strip()
            or None
        )

        backend_raw = args.storage_backend or env.get("LEDGER_STORAGE_BACKEND", "").strip().lower()
        if not backend_raw:
            if postgres_dsn:
                backend_raw = "postgres"
            elif mongo_uri:
                backend_raw = "mongo"
            else:
                backend_raw = "dapr"
        if backend_raw not in ("dapr", "postgres", "mongo"):
            raise ValueError(f"Unsupported storage backend: {backend_raw!r}")
        storage_backend: Literal["dapr", "postgres", "mongo"] = backend_raw  # type: ignore[assignment]

        shutdown_dapr = (
            args.shutdown_dapr_sidecar
            if args.shutdown_dapr_sidecar is not None
            else parse_env_bool(env.get("DAPR_SHUTDOWN_ON_EXIT"), default=False)
        )
        dapr_env_present = bool(
            args.dapr_url
            or env.get("DAPR_HTTP_URL", "").strip()
            or env.get("DAPR_HTTP_PORT", "").strip()
            or shutdown_dapr
        )
        has_dapr_sidecar = storage_backend == "dapr" or dapr_env_present
        dapr_http_url = (
            resolve_dapr_http_url(args.dapr_url, environ=env) if has_dapr_sidecar else None
        )
        dapr_api_token = resolve_dapr_api_token(
            args.dapr_api_token if args.dapr_api_token is not None else ENV_API_TOKEN,
            environ=env,
        )

        wait_timeout_raw = (
            args.dapr_wait_timeout
            if args.dapr_wait_timeout is not None
            else float(env.get("DAPR_WAIT_TIMEOUT_SECONDS", "30.0").strip() or "30.0")
        )
        if not math.isfinite(wait_timeout_raw) or wait_timeout_raw < 0:
            raise ValueError("dapr_wait_timeout must be finite and >= 0")

        worm_raw = args.worm_source or env.get("WORM_SOURCE", "receiver").strip().lower()
        if worm_raw not in ("receiver", "azure", "jsonl"):
            raise ValueError(f"Unsupported WORM_SOURCE: {worm_raw!r}")
        worm_source: Literal["receiver", "azure", "jsonl"] = worm_raw  # type: ignore[assignment]

        receiver_url = (
            validate_dapr_url(args.receiver_url)
            if args.receiver_url
            else (
                validate_dapr_url(env.get("RECEIVER_URL", "").strip() or "http://localhost:8000")
                if worm_source == "receiver"
                else None
            )
        )
        http_timeout = (
            args.http_timeout
            if args.http_timeout is not None
            else float(env.get("RECEIVER_HTTP_TIMEOUT_SECONDS", "10.0").strip() or "10.0")
        )
        if not math.isfinite(http_timeout) or http_timeout <= 0:
            raise ValueError("http_timeout must be finite and > 0")
        http_retries = (
            args.http_retries
            if args.http_retries is not None
            else int(env.get("RECEIVER_HTTP_RETRIES", "4").strip() or "4")
        )
        if http_retries < 1:
            raise ValueError("http_retries must be >= 1")

        worm_jsonl = args.worm_jsonl or (
            Path(raw) if (raw := env.get("CHECKPOINT_WORM_FILE", "").strip()) else None
        )
        incidents_jsonl = args.incidents_jsonl or (
            Path(raw) if (raw := env.get("CHECKPOINT_INCIDENTS_FILE", "").strip()) else None
        )
        azure_account_url = (
            args.azure_account_url or env.get("AZURE_STORAGE_ACCOUNT_URL", "").strip() or None
        )
        azure_conn_str = (
            args.azure_connection_string
            or env.get("AZURE_STORAGE_CONNECTION_STRING", "").strip()
            or None
        )

        kv_hosts = split_env_csv(args.key_vault_allowed_hosts or env.get("KEY_VAULT_ALLOWED_HOSTS"))
        kv_names = split_env_csv(
            args.key_vault_allowed_key_names or env.get("KEY_VAULT_ALLOWED_KEY_NAMES")
        )
        key_resolver_backend = resolve_key_resolver_backend(
            args.key_resolver_backend,
            environ=env,
            allowed_vault_hosts=kv_hosts,
            auto_detect_azure=True,
        )

        pub_key_path = args.public_key_path or (
            Path(raw) if (raw := env.get("LOCAL_PUBLIC_KEY_PATH", "").strip()) else None
        )
        sig_key_path = args.signing_key_path or (
            Path(raw) if (raw := env.get("SIGNING_KEY_PATH", "").strip()) else None
        )
        allowed_kids = (
            tuple(args.allowed_key_ids)
            if args.allowed_key_ids
            else (split_env_csv(env.get("ALLOWED_KEY_IDS")) or None)
        )
        allowlist_path = args.allowlist_path or (
            Path(raw) if (raw := env.get("ALLOWLIST_PATH", "").strip()) else None
        )

        json_output = bool(args.json or env.get("LOG_FORMAT", "").strip().lower() == "json")

        return cls(
            app_id=app_id,
            ledger_ids=ledger_ids,
            streams=streams,
            mode=mode,
            dry_run=dry_run,
            replay_ahead=replay_ahead,
            storage_backend=storage_backend,
            has_dapr_sidecar=has_dapr_sidecar,
            dapr_http_url=dapr_http_url,
            dapr_api_token=dapr_api_token,
            statestore=validate_path_segment(
                args.statestore or env.get("DAPR_STATESTORE_NAME", "").strip() or "statestore",
                "statestore",
            ),
            pubsub=validate_path_segment(
                args.pubsub or env.get("DAPR_PUBSUB_NAME", "").strip() or "pubsub",
                "pubsub",
            ),
            topic=validate_path_segment(
                args.topic or env.get("LEDGER_TOPIC", "").strip() or "ledger-entries",
                "topic",
            ),
            ordering_metadata_key=(
                args.ordering_metadata_key
                or env.get("DAPR_ORDERING_METADATA_KEY", "").strip()
                or None
            ),
            dapr_wait_timeout=wait_timeout_raw,
            shutdown_dapr_sidecar=shutdown_dapr,
            postgres_dsn=postgres_dsn,
            postgres_schema=(
                args.postgres_schema or env.get("POSTGRES_SCHEMA", "").strip() or "public"
            ),
            postgres_table_prefix=(
                args.postgres_table_prefix
                or env.get("POSTGRES_TABLE_PREFIX", "").strip()
                or "dapr_ledger"
            ),
            postgres_auto_create_tables=(
                args.postgres_auto_create_tables
                if args.postgres_auto_create_tables is not None
                else parse_env_bool(env.get("POSTGRES_AUTO_CREATE_TABLES"), default=False)
            ),
            mongo_uri=mongo_uri,
            mongo_db=mongo_db,
            mongo_heads_collection=(
                args.mongo_heads_collection
                or env.get("MONGO_HEADS_COLLECTION", "").strip()
                or "dapr_ledger_stream_heads"
            ),
            mongo_cursors_collection=(
                args.mongo_cursors_collection
                or env.get("MONGO_CURSORS_COLLECTION", "").strip()
                or "dapr_ledger_pub_cursors"
            ),
            mongo_auto_create_indexes=(
                args.mongo_auto_create_indexes
                if args.mongo_auto_create_indexes is not None
                else parse_env_bool(env.get("MONGO_AUTO_CREATE_INDEXES"), default=False)
            ),
            worm_source=worm_source,
            receiver_url=receiver_url,
            receiver_bearer_token=(
                args.receiver_bearer_token or env.get("RECEIVER_BEARER_TOKEN", "").strip() or None
            ),
            receiver_entra_scope=(
                args.receiver_entra_scope or env.get("RECEIVER_ENTRA_SCOPE", "").strip() or None
            ),
            receiver_actor=(
                args.receiver_actor
                or env.get("RECEIVER_ACTOR", "").strip()
                or "dapr-ledger-reconcile"
            ),
            receiver_roles=(args.receiver_roles or env.get("RECEIVER_ROLES", "").strip() or None),
            http_timeout=http_timeout,
            http_retries=http_retries,
            worm_jsonl=worm_jsonl,
            incidents_jsonl=incidents_jsonl,
            azure_account_url=azure_account_url,
            azure_connection_string=azure_conn_str,
            checkpoints_container=(
                args.checkpoints_container
                or env.get("CHECKPOINTS_CONTAINER", "").strip()
                or "checkpoints"
            ),
            incidents_container=(
                args.incidents_container
                or env.get("INCIDENTS_CONTAINER", "").strip()
                or "incidents"
            ),
            key_resolver_backend=key_resolver_backend,
            public_key_path=pub_key_path,
            signing_key_path=sig_key_path,
            key_vault_allowed_hosts=kv_hosts,
            key_vault_allowed_key_names=kv_names,
            allowed_key_ids=allowed_kids,
            allowlist_path=allowlist_path,
            json_output=json_output,
            _environ=env,
        )


@asynccontextmanager
async def open_gate_resources(
    cfg: ReconcileGateConfig,
) -> AsyncIterator[
    tuple[
        LedgerStorage,
        EventPublisher | None,
        WormLedgerReader,
        KeyResolver,
        AllowlistPolicy | None,
    ]
]:
    """Open configured storage, publisher, WORM reader, and key resolver, closing cleanly."""
    async with AsyncExitStack() as stack:
        dapr_http: DaprHttpClient | None = None
        if cfg.has_dapr_sidecar and cfg.dapr_http_url is not None:
            dapr_http = DaprHttpClient(
                dapr_http_url=cfg.dapr_http_url,
                api_token=cfg.dapr_api_token,
            )
            stack.push_async_callback(dapr_http.close)

        try:
            if dapr_http is not None:
                await dapr_http.wait_for_healthz(timeout_seconds=cfg.dapr_wait_timeout)
            storage: LedgerStorage
            if cfg.storage_backend == "postgres":
                if not cfg.postgres_dsn:
                    raise ValueError(
                        "Postgres DSN is required (--postgres-dsn, POSTGRES_DSN, or DATABASE_URL)"
                    )
                pg_storage = PostgresLedgerStorage(
                    cfg.postgres_dsn,
                    schema=cfg.postgres_schema,
                    table_prefix=cfg.postgres_table_prefix,
                    auto_create_tables=cfg.postgres_auto_create_tables,
                )
                stack.push_async_callback(close_resource, pg_storage)
                storage = pg_storage
            elif cfg.storage_backend == "mongo":
                if not cfg.mongo_uri or not cfg.mongo_db:
                    raise ValueError(
                        "MongoDB requires --mongo-uri (MONGO_URI) and --mongo-db (MONGO_DB)"
                    )
                client_cls = _require_async_mongo_client()
                mongo_client = client_cls(cfg.mongo_uri)
                stack.push_async_callback(close_resource, mongo_client)
                storage = MongoLedgerStorage(
                    mongo_client[cfg.mongo_db],
                    heads_collection=cfg.mongo_heads_collection,
                    cursors_collection=cfg.mongo_cursors_collection,
                    auto_create_indexes=cfg.mongo_auto_create_indexes,
                )
            else:
                dapr_storage = DaprStateLedgerStorage(
                    store_name=cfg.statestore,
                    dapr_http_url=cfg.dapr_http_url,
                    api_token=cfg.dapr_api_token,
                    http=dapr_http,
                )
                stack.push_async_callback(close_resource, dapr_storage)
                storage = dapr_storage

            publisher: EventPublisher | None = None
            if dapr_http is not None:
                dapr_pub = DaprEventPublisher(
                    pubsub_name=cfg.pubsub,
                    ordering_metadata_key=cfg.ordering_metadata_key,
                    http=dapr_http,
                )
                stack.push_async_callback(close_resource, dapr_pub)
                publisher = dapr_pub

            worm_reader: WormLedgerReader
            if cfg.worm_source == "jsonl":
                if cfg.worm_jsonl is None:
                    raise ValueError(
                        "WORM_SOURCE=jsonl requires --worm-jsonl or CHECKPOINT_WORM_FILE"
                    )
                worm_reader = OfflineWormReader.from_jsonl(
                    cfg.worm_jsonl, incidents_path=cfg.incidents_jsonl
                )
            elif cfg.worm_source == "azure":
                if not cfg.azure_account_url and not cfg.azure_connection_string:
                    raise ValueError(
                        "WORM_SOURCE=azure requires AZURE_STORAGE_ACCOUNT_URL or "
                        "AZURE_STORAGE_CONNECTION_STRING"
                    )
                worm_reader = OfflineWormReader.from_azure_blob(
                    connection_string=cfg.azure_connection_string,
                    account_url=cfg.azure_account_url,
                    checkpoints_container=cfg.checkpoints_container,
                    incidents_container=cfg.incidents_container,
                )
            else:
                if not cfg.receiver_url:
                    raise ValueError("WORM_SOURCE=receiver requires RECEIVER_URL")
                worm_reader = CheckpointReceiverClient(
                    cfg.receiver_url,
                    bearer_token=cfg.receiver_bearer_token,
                    entra_scope=cfg.receiver_entra_scope,
                    actor=cfg.receiver_actor,
                    roles=cfg.receiver_roles,
                    timeout_seconds=cfg.http_timeout,
                    max_retries=cfg.http_retries,
                )
            stack.push_async_callback(close_resource, worm_reader)

            key_resolver = build_key_resolver(
                backend=cfg.key_resolver_backend,
                public_key_path=cfg.public_key_path,
                signing_key_path=cfg.signing_key_path,
                allowed_vault_hosts=cfg.key_vault_allowed_hosts,
                allowed_key_names=cfg.key_vault_allowed_key_names,
            )
            stack.push_async_callback(close_resource, key_resolver)
            policy = build_allowlist_policy(
                cfg._environ,
                allowlist_path=cfg.allowlist_path,
                optional=True,
            )

            yield storage, publisher, worm_reader, key_resolver, policy
        finally:
            if cfg.shutdown_dapr_sidecar and dapr_http is not None:
                await dapr_http.shutdown()
