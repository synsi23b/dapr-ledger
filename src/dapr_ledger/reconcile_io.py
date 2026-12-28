from __future__ import annotations

import argparse
import logging
import math
import os
from collections.abc import AsyncIterator, Callable, Mapping, Sequence
from contextlib import AbstractAsyncContextManager, AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar, Literal, cast

import httpx2

from dapr_ledger._internal import close_resource
from dapr_ledger.allowlist import AllowlistPolicy
from dapr_ledger.azure import AzureBlobClient
from dapr_ledger.config import (
    ENV_API_TOKEN,
    AllowlistSource,
    KeyResolverSpec,
    NoopKeyResolverSpec,
    ReceiverClientConfig,
    parse_env_bool,
    resolve_app_id,
    resolve_dapr_api_token,
    resolve_key_resolver_spec,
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
from dapr_ledger.signing import KeyResolver
from dapr_ledger.storage import LedgerStorage
from dapr_ledger.storage import WormStreamReader as WormStreamReader
from dapr_ledger.watermark import (
    DEFAULT_WATERMARK_KEY_PREFIX,
    AzureBlobWatermarkStore,
    DaprStateWatermarkStore,
    FileWatermarkStore,
    WatermarkStore,
)
from dapr_ledger.worm import DEFAULT_WORM_KEY_PREFIX, WormReader
from dapr_ledger.worm_publisher import (
    AzureBlobWormPublisher,
    DaprStateWormPublisher,
    FileWormPublisher,
)
from dapr_ledger.worm_readers import (
    AzureBlobWormReader,
    DaprStateWormReader,
    FileWormReader,
)

logger = logging.getLogger(__name__)


def _require_async_mongo_client() -> type[Any]:
    try:
        from pymongo import AsyncMongoClient
    except ImportError as exc:
        raise ImportError(
            'MongoLedgerStorage requires the "mongo" extra: pip install "dapr-ledger[mongo]"'
        ) from exc
    return AsyncMongoClient


def _require_non_blank(value: str, message: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(message)
    return cleaned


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
        choices=("receiver", "azure", "jsonl", "dapr"),
        help="Authoritative WORM source (default: WORM_SOURCE or receiver)",
    )
    parser.add_argument(
        "--worm-statestore",
        help="Dapr state store name for direct-WORM events (default: worm-statestore)",
    )
    parser.add_argument(
        "--worm-key-prefix",
        help=f"Dapr state key prefix for direct-WORM events (default: {DEFAULT_WORM_KEY_PREFIX})",
    )
    parser.add_argument(
        "--publisher-backend",
        choices=("auto", "pubsub", "azure-blob", "dapr-state", "file", "none"),
        help="Publisher backend for producer_ahead replay (default: auto)",
    )
    parser.add_argument(
        "--fail-on-ahead",
        action="store_true",
        default=None,
        help="Exit non-zero when producer is ahead of WORM and entries are not replayed",
    )
    parser.add_argument(
        "--max-ahead-age",
        type=float,
        help="Fail when oldest un-checkpointed producer entry exceeds this age in seconds",
    )
    parser.add_argument(
        "--full-verify",
        action="store_true",
        default=None,
        help="Verify all WORM records instead of fast cursor-tip checks",
    )
    parser.add_argument(
        "--watermark-backend",
        choices=("none", "azure", "file", "dapr"),
        help="Incremental verification watermark backend (default: auto-detect or none)",
    )
    parser.add_argument(
        "--watermark-container",
        help="Azure Blob container for verification watermarks (default: reconcile-state)",
    )
    parser.add_argument(
        "--watermark-file",
        type=Path,
        help="Local JSON file path for verification watermarks",
    )
    parser.add_argument(
        "--watermark-statestore",
        help="Dapr state store name for verification watermarks (default: statestore)",
    )
    parser.add_argument(
        "--watermark-key-prefix",
        help=f"Dapr state key prefix for watermarks (default: {DEFAULT_WATERMARK_KEY_PREFIX})",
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
        choices=("local", "azure", "none"),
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


@dataclass(frozen=True, slots=True)
class GateTransports:
    """Narrow external transport and client seam injected into open_gate_resources()."""

    dapr: httpx2.AsyncBaseTransport | None = None
    receiver: httpx2.AsyncBaseTransport | None = None
    blob_service_client: Any = None
    key_vault_client_factory: Callable[[str], Any] | None = None
    postgres_pool: Any = None
    mongo_client_factory: Callable[[str], Any] | None = None


@dataclass(frozen=True, slots=True)
class GateRuntime:
    """Per-run shared external clients and transports passed to backend specs' open() methods."""

    transports: GateTransports = field(default_factory=GateTransports)
    dapr_http: DaprHttpClient | None = None
    azure_blobs: AzureBlobClient | None = None


@dataclass(frozen=True, slots=True)
class DaprSidecarSpec:
    """Shared Dapr sidecar connection spec with guaranteed LIFO shutdown ordering."""

    http_url: str
    api_token: str | None = None
    wait_timeout_seconds: float = 30.0
    shutdown_on_exit: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "http_url", validate_dapr_url(self.http_url))
        if (
            isinstance(self.wait_timeout_seconds, bool)
            or not math.isfinite(self.wait_timeout_seconds)
            or self.wait_timeout_seconds < 0
        ):
            raise ValueError("dapr_wait_timeout must be finite and >= 0")

    async def open(self, stack: AsyncExitStack, transports: GateTransports) -> DaprHttpClient:
        client = DaprHttpClient(
            dapr_http_url=self.http_url,
            api_token=self.api_token,
            transport=transports.dapr,
        )
        stack.push_async_callback(client.close)
        if self.shutdown_on_exit:
            stack.push_async_callback(client.shutdown)
        await client.wait_for_healthz(timeout_seconds=self.wait_timeout_seconds)
        return client


@dataclass(frozen=True, slots=True)
class AzureBlobSpec:
    """Shared Azure Blob Storage connection spec."""

    account_url: str | None = None
    connection_string: str | None = None

    def __post_init__(self) -> None:
        account_url = (self.account_url or "").strip() or None
        connection_string = (self.connection_string or "").strip() or None
        if account_url is None and connection_string is None:
            raise ValueError(
                "Azure backend requires AZURE_STORAGE_ACCOUNT_URL or "
                "AZURE_STORAGE_CONNECTION_STRING"
            )
        object.__setattr__(self, "account_url", account_url)
        object.__setattr__(self, "connection_string", connection_string)

    def open(self, stack: AsyncExitStack, transports: GateTransports) -> AzureBlobClient:
        blobs = AzureBlobClient(
            connection_string=self.connection_string,
            account_url=self.account_url,
            blob_service_client=transports.blob_service_client,
            caller_name="open_gate_resources",
        )
        stack.push_async_callback(blobs.close)
        return blobs


# --- Producer LedgerStorage specs ---


@dataclass(frozen=True, slots=True)
class DaprStorageSpec:
    requires_dapr: ClassVar[bool] = True
    requires_azure: ClassVar[bool] = False
    statestore: str = "statestore"

    def __post_init__(self) -> None:
        object.__setattr__(self, "statestore", validate_path_segment(self.statestore, "statestore"))

    def open(self, stack: AsyncExitStack, runtime: GateRuntime) -> LedgerStorage:
        dapr_http = cast(DaprHttpClient, runtime.dapr_http)
        storage = DaprStateLedgerStorage(
            store_name=self.statestore,
            dapr_http_url=dapr_http.dapr_http_url,
            api_token=dapr_http.api_token,
            http=dapr_http,
        )
        stack.push_async_callback(close_resource, storage)
        return storage


@dataclass(frozen=True, slots=True)
class PostgresStorageSpec:
    requires_dapr: ClassVar[bool] = False
    requires_azure: ClassVar[bool] = False
    dsn: str
    schema: str = "public"
    table_prefix: str = "dapr_ledger"
    auto_create_tables: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "dsn",
            _require_non_blank(
                self.dsn,
                "Postgres DSN is required (--postgres-dsn, POSTGRES_DSN, or DATABASE_URL)",
            ),
        )

    def open(self, stack: AsyncExitStack, runtime: GateRuntime) -> LedgerStorage:
        storage = PostgresLedgerStorage(
            self.dsn,
            pool=runtime.transports.postgres_pool,
            schema=self.schema,
            table_prefix=self.table_prefix,
            auto_create_tables=self.auto_create_tables,
        )
        stack.push_async_callback(close_resource, storage)
        return storage


@dataclass(frozen=True, slots=True)
class MongoStorageSpec:
    requires_dapr: ClassVar[bool] = False
    requires_azure: ClassVar[bool] = False
    uri: str
    database: str
    heads_collection: str = "dapr_ledger_stream_heads"
    cursors_collection: str = "dapr_ledger_pub_cursors"
    auto_create_indexes: bool = False

    def __post_init__(self) -> None:
        uri = (self.uri or "").strip()
        database = (self.database or "").strip()
        if not uri or not database:
            raise ValueError("MongoDB requires --mongo-uri (MONGO_URI) and --mongo-db (MONGO_DB)")
        object.__setattr__(self, "uri", uri)
        object.__setattr__(self, "database", database)

    def open(self, stack: AsyncExitStack, runtime: GateRuntime) -> LedgerStorage:
        client_factory = runtime.transports.mongo_client_factory or _require_async_mongo_client()
        mongo_client = client_factory(self.uri)
        stack.push_async_callback(close_resource, mongo_client)
        return MongoLedgerStorage(
            mongo_client[self.database],
            heads_collection=self.heads_collection,
            cursors_collection=self.cursors_collection,
            auto_create_indexes=self.auto_create_indexes,
        )


StorageSpec = DaprStorageSpec | PostgresStorageSpec | MongoStorageSpec


# --- Ahead-replay EventPublisher specs ---


@dataclass(frozen=True, slots=True)
class PubSubPublisherSpec:
    requires_dapr: ClassVar[bool] = True
    requires_azure: ClassVar[bool] = False
    pubsub: str = "pubsub"
    topic: str = "ledger-entries"
    ordering_metadata_key: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "pubsub", validate_path_segment(self.pubsub, "pubsub"))
        object.__setattr__(self, "topic", validate_path_segment(self.topic, "topic"))

    def open(self, stack: AsyncExitStack, runtime: GateRuntime) -> EventPublisher:
        publisher = DaprEventPublisher(
            pubsub_name=self.pubsub,
            ordering_metadata_key=self.ordering_metadata_key,
            http=cast(DaprHttpClient, runtime.dapr_http),
        )
        stack.push_async_callback(close_resource, publisher)
        return publisher


@dataclass(frozen=True, slots=True)
class AzureBlobPublisherSpec:
    requires_dapr: ClassVar[bool] = False
    requires_azure: ClassVar[bool] = True
    checkpoints_container: str = "checkpoints"

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "checkpoints_container",
            _require_non_blank(self.checkpoints_container, "checkpoints_container is required"),
        )

    def open(self, stack: AsyncExitStack, runtime: GateRuntime) -> EventPublisher:
        publisher = AzureBlobWormPublisher(
            blobs=cast(AzureBlobClient, runtime.azure_blobs),
            container_name=self.checkpoints_container,
        )
        stack.push_async_callback(close_resource, publisher)
        return publisher


@dataclass(frozen=True, slots=True)
class DaprStatePublisherSpec:
    requires_dapr: ClassVar[bool] = True
    requires_azure: ClassVar[bool] = False
    worm_statestore: str = "worm-statestore"
    worm_key_prefix: str = DEFAULT_WORM_KEY_PREFIX

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "worm_statestore",
            validate_path_segment(self.worm_statestore, "worm_statestore"),
        )

    def open(self, stack: AsyncExitStack, runtime: GateRuntime) -> EventPublisher:
        publisher = DaprStateWormPublisher(
            store_name=self.worm_statestore,
            key_prefix=self.worm_key_prefix,
            http=cast(DaprHttpClient, runtime.dapr_http),
        )
        stack.push_async_callback(close_resource, publisher)
        return publisher


@dataclass(frozen=True, slots=True)
class FilePublisherSpec:
    requires_dapr: ClassVar[bool] = False
    requires_azure: ClassVar[bool] = False
    worm_jsonl: Path

    def open(self, stack: AsyncExitStack, _runtime: GateRuntime) -> EventPublisher:
        publisher = FileWormPublisher(self.worm_jsonl)
        stack.push_async_callback(close_resource, publisher)
        return publisher


PublisherSpec = (
    PubSubPublisherSpec | AzureBlobPublisherSpec | DaprStatePublisherSpec | FilePublisherSpec
)


# --- Authoritative WORM Stream source specs ---


@dataclass(frozen=True, slots=True)
class ReceiverWormSpec:
    requires_dapr: ClassVar[bool] = False
    requires_azure: ClassVar[bool] = False
    warns_on_noop_key_resolver: ClassVar[bool] = True
    client: ReceiverClientConfig

    def open(self, stack: AsyncExitStack, runtime: GateRuntime) -> WormReader:
        reader = self.client.build(transport=runtime.transports.receiver)
        stack.push_async_callback(close_resource, reader)
        return reader


@dataclass(frozen=True, slots=True)
class AzureBlobWormSpec:
    requires_dapr: ClassVar[bool] = False
    requires_azure: ClassVar[bool] = True
    warns_on_noop_key_resolver: ClassVar[bool] = False
    checkpoints_container: str = "checkpoints"
    incidents_container: str = "incidents"

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "checkpoints_container",
            _require_non_blank(self.checkpoints_container, "checkpoints_container is required"),
        )
        object.__setattr__(
            self,
            "incidents_container",
            _require_non_blank(self.incidents_container, "incidents_container is required"),
        )

    def open(self, stack: AsyncExitStack, runtime: GateRuntime) -> WormReader:
        reader = AzureBlobWormReader(
            blobs=cast(AzureBlobClient, runtime.azure_blobs),
            checkpoints_container=self.checkpoints_container,
            incidents_container=self.incidents_container,
        )
        stack.push_async_callback(close_resource, reader)
        return reader


@dataclass(frozen=True, slots=True)
class JsonlWormSpec:
    requires_dapr: ClassVar[bool] = False
    requires_azure: ClassVar[bool] = False
    warns_on_noop_key_resolver: ClassVar[bool] = False
    worm_jsonl: Path
    incidents_jsonl: Path | None = None

    def open(self, stack: AsyncExitStack, _runtime: GateRuntime) -> WormReader:
        reader = FileWormReader(self.worm_jsonl, incidents_path=self.incidents_jsonl)
        stack.push_async_callback(close_resource, reader)
        return reader


@dataclass(frozen=True, slots=True)
class DaprStateWormSpec:
    requires_dapr: ClassVar[bool] = True
    requires_azure: ClassVar[bool] = False
    warns_on_noop_key_resolver: ClassVar[bool] = False
    worm_statestore: str = "worm-statestore"
    worm_key_prefix: str = DEFAULT_WORM_KEY_PREFIX

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "worm_statestore",
            validate_path_segment(self.worm_statestore, "worm_statestore"),
        )

    def open(self, stack: AsyncExitStack, runtime: GateRuntime) -> WormReader:
        reader = DaprStateWormReader(
            store_name=self.worm_statestore,
            key_prefix=self.worm_key_prefix,
            http=cast(DaprHttpClient, runtime.dapr_http),
        )
        stack.push_async_callback(close_resource, reader)
        return reader


WormSourceSpec = ReceiverWormSpec | AzureBlobWormSpec | JsonlWormSpec | DaprStateWormSpec


# --- Incremental Verification Watermark store specs ---


@dataclass(frozen=True, slots=True)
class AzureBlobWatermarkSpec:
    requires_dapr: ClassVar[bool] = False
    requires_azure: ClassVar[bool] = True
    container: str = "reconcile-state"

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "container",
            _require_non_blank(self.container, "watermark_container is required"),
        )

    def open(self, stack: AsyncExitStack, runtime: GateRuntime) -> WatermarkStore:
        store = AzureBlobWatermarkStore(
            blobs=cast(AzureBlobClient, runtime.azure_blobs),
            container_name=self.container,
        )
        stack.push_async_callback(close_resource, store)
        return store


@dataclass(frozen=True, slots=True)
class FileWatermarkSpec:
    requires_dapr: ClassVar[bool] = False
    requires_azure: ClassVar[bool] = False
    path: Path

    def open(self, stack: AsyncExitStack, _runtime: GateRuntime) -> WatermarkStore:
        store = FileWatermarkStore(self.path)
        stack.push_async_callback(close_resource, store)
        return store


@dataclass(frozen=True, slots=True)
class DaprWatermarkSpec:
    requires_dapr: ClassVar[bool] = True
    requires_azure: ClassVar[bool] = False
    statestore: str = "statestore"
    key_prefix: str = DEFAULT_WATERMARK_KEY_PREFIX

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "statestore",
            validate_path_segment(self.statestore, "watermark_statestore"),
        )

    def open(self, stack: AsyncExitStack, runtime: GateRuntime) -> WatermarkStore:
        store = DaprStateWatermarkStore(
            store_name=self.statestore,
            dapr_http_url=cast(DaprHttpClient, runtime.dapr_http).dapr_http_url,
            api_token=cast(DaprHttpClient, runtime.dapr_http).api_token,
            key_prefix=self.key_prefix,
            http=cast(DaprHttpClient, runtime.dapr_http),
        )
        stack.push_async_callback(close_resource, store)
        return store


WatermarkSpec = AzureBlobWatermarkSpec | FileWatermarkSpec | DaprWatermarkSpec


@dataclass(frozen=True, slots=True)
class ReconcileGateConfig:
    """Resolved, self-validating configuration for the pre-start Reconciliation gate."""

    app_id: str
    ledger_ids: tuple[str, ...]
    storage: StorageSpec
    worm: WormSourceSpec
    key_resolver: KeyResolverSpec
    publisher: PublisherSpec | None = None
    watermark: WatermarkSpec | None = None
    dapr: DaprSidecarSpec | None = None
    azure: AzureBlobSpec | None = None
    allowlist: AllowlistSource | None = None
    allowed_key_ids: tuple[str, ...] | None = None
    streams: tuple[str, ...] = ()
    mode: Literal["verify", "restore"] = "verify"
    dry_run: bool = False
    replay_ahead: bool = True
    fail_on_ahead: bool = False
    max_ahead_age_seconds: float | None = None
    full_verify: bool = False
    json_output: bool = False

    def __post_init__(self) -> None:
        if self.requires_dapr and self.dapr is None:
            raise ValueError("Selected Dapr backend requires ReconcileGateConfig.dapr")
        if self.requires_azure and self.azure is None:
            raise ValueError("Selected Azure backend requires ReconcileGateConfig.azure")

    @property
    def requires_dapr(self) -> bool:
        return any(
            spec.requires_dapr
            for spec in (self.storage, self.publisher, self.worm, self.watermark)
            if spec is not None
        )

    @property
    def requires_azure(self) -> bool:
        return any(
            spec.requires_azure
            for spec in (self.storage, self.publisher, self.worm, self.watermark)
            if spec is not None
        )

    @property
    def topic_name(self) -> str:
        return (
            self.publisher.topic
            if isinstance(self.publisher, PubSubPublisherSpec)
            else "ledger-entries"
        )

    @classmethod
    def from_env_and_args(
        cls,
        argv: Sequence[str] | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> ReconcileGateConfig:
        env = os.environ if environ is None else environ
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
        mode = cast(Literal["verify", "restore"], mode_raw)

        dry_run = bool(args.dry_run or parse_env_bool(env.get("RECONCILE_DRY_RUN"), default=False))
        replay_ahead = (
            False
            if args.no_replay_ahead
            else parse_env_bool(env.get("RECONCILE_REPLAY_AHEAD"), default=True)
        )
        fail_on_ahead = (
            args.fail_on_ahead
            if args.fail_on_ahead is not None
            else parse_env_bool(env.get("RECONCILE_FAIL_ON_AHEAD"), default=False)
        )
        raw_max_age = (
            args.max_ahead_age
            if args.max_ahead_age is not None
            else (
                float(val)
                if (val := env.get("RECONCILE_MAX_AHEAD_AGE_SECONDS", "").strip())
                else None
            )
        )
        if raw_max_age is not None and (
            isinstance(raw_max_age, bool) or not math.isfinite(raw_max_age) or raw_max_age < 0
        ):
            raise ValueError("max_ahead_age must be finite and >= 0")
        full_verify = (
            args.full_verify
            if args.full_verify is not None
            else parse_env_bool(env.get("RECONCILE_FULL_VERIFY"), default=False)
        )

        # --- Active StorageSpec ---
        postgres_dsn = (
            args.postgres_dsn
            or env.get("POSTGRES_DSN", "").strip()
            or env.get("POSTGRES_URL", "").strip()
            or env.get("DATABASE_URL", "").strip()
            or ""
        )
        mongo_uri = (
            args.mongo_uri
            or env.get("MONGO_URI", "").strip()
            or env.get("MONGO_URL", "").strip()
            or ""
        )
        backend_raw = args.storage_backend or env.get("LEDGER_STORAGE_BACKEND", "").strip().lower()
        if not backend_raw:
            if postgres_dsn:
                backend_raw = "postgres"
            elif mongo_uri:
                backend_raw = "mongo"
            else:
                backend_raw = "dapr"
        storage: StorageSpec
        if backend_raw == "postgres":
            storage = PostgresStorageSpec(
                dsn=postgres_dsn,
                schema=args.postgres_schema or env.get("POSTGRES_SCHEMA", "").strip() or "public",
                table_prefix=(
                    args.postgres_table_prefix
                    or env.get("POSTGRES_TABLE_PREFIX", "").strip()
                    or "dapr_ledger"
                ),
                auto_create_tables=(
                    args.postgres_auto_create_tables
                    if args.postgres_auto_create_tables is not None
                    else parse_env_bool(env.get("POSTGRES_AUTO_CREATE_TABLES"), default=False)
                ),
            )
        elif backend_raw == "mongo":
            storage = MongoStorageSpec(
                uri=mongo_uri,
                database=(
                    args.mongo_db
                    or env.get("MONGO_DB", "").strip()
                    or env.get("MONGO_DATABASE", "").strip()
                    or ""
                ),
                heads_collection=(
                    args.mongo_heads_collection
                    or env.get("MONGO_HEADS_COLLECTION", "").strip()
                    or "dapr_ledger_stream_heads"
                ),
                cursors_collection=(
                    args.mongo_cursors_collection
                    or env.get("MONGO_CURSORS_COLLECTION", "").strip()
                    or "dapr_ledger_pub_cursors"
                ),
                auto_create_indexes=(
                    args.mongo_auto_create_indexes
                    if args.mongo_auto_create_indexes is not None
                    else parse_env_bool(env.get("MONGO_AUTO_CREATE_INDEXES"), default=False)
                ),
            )
        elif backend_raw == "dapr":
            storage = DaprStorageSpec(
                statestore=(
                    args.statestore or env.get("DAPR_STATESTORE_NAME", "").strip() or "statestore"
                )
            )
        else:
            raise ValueError(f"Unsupported storage backend: {backend_raw!r}")

        # --- Shared worm_jsonl / worm_statestore / worm_key_prefix / Azure containers ---
        worm_jsonl = args.worm_jsonl or (
            Path(raw) if (raw := env.get("CHECKPOINT_WORM_FILE", "").strip()) else None
        )
        worm_statestore = (
            args.worm_statestore or env.get("WORM_STATESTORE_NAME", "").strip() or "worm-statestore"
        )
        if args.worm_key_prefix is not None:
            worm_key_prefix = args.worm_key_prefix
        elif "WORM_KEY_PREFIX" in env:
            worm_key_prefix = env["WORM_KEY_PREFIX"].strip()
        else:
            worm_key_prefix = DEFAULT_WORM_KEY_PREFIX
        checkpoints_container = (
            args.checkpoints_container
            or env.get("CHECKPOINTS_CONTAINER", "").strip()
            or "checkpoints"
        )
        incidents_container = (
            args.incidents_container or env.get("INCIDENTS_CONTAINER", "").strip() or "incidents"
        )

        # --- Active WormSourceSpec ---
        worm_raw = args.worm_source or env.get("WORM_SOURCE", "").strip().lower() or "receiver"
        worm: WormSourceSpec
        if worm_raw == "jsonl":
            if worm_jsonl is None:
                raise ValueError("WORM_SOURCE=jsonl requires --worm-jsonl or CHECKPOINT_WORM_FILE")
            incidents_jsonl = args.incidents_jsonl or (
                Path(raw) if (raw := env.get("CHECKPOINT_INCIDENTS_FILE", "").strip()) else None
            )
            worm = JsonlWormSpec(worm_jsonl=worm_jsonl, incidents_jsonl=incidents_jsonl)
        elif worm_raw == "azure":
            worm = AzureBlobWormSpec(
                checkpoints_container=checkpoints_container,
                incidents_container=incidents_container,
            )
        elif worm_raw == "dapr":
            worm = DaprStateWormSpec(
                worm_statestore=worm_statestore,
                worm_key_prefix=worm_key_prefix,
            )
        elif worm_raw == "receiver":
            rx_cfg = ReceiverClientConfig.from_env(
                env,
                receiver_url=args.receiver_url,
                bearer_token=args.receiver_bearer_token,
                entra_scope=args.receiver_entra_scope,
                actor=args.receiver_actor,
                roles=args.receiver_roles,
                timeout_seconds=args.http_timeout,
                max_retries=args.http_retries,
            )
            worm = ReceiverWormSpec(client=rx_cfg)
        else:
            raise ValueError(f"Unsupported WORM_SOURCE: {worm_raw!r}")

        # --- Active WatermarkSpec ---
        watermark_file = args.watermark_file or (
            Path(raw) if (raw := env.get("RECONCILE_WATERMARK_FILE", "").strip()) else None
        )
        env_wm_container = env.get("WATERMARK_CONTAINER", "").strip()
        env_wm_statestore = env.get("WATERMARK_STATESTORE_NAME", "").strip()
        wm_raw = (
            args.watermark_backend or env.get("RECONCILE_WATERMARK_BACKEND", "").strip().lower()
        )
        if not wm_raw:
            if watermark_file is not None:
                wm_raw = "file"
            elif args.watermark_container is not None or env_wm_container:
                wm_raw = "azure"
            elif args.watermark_statestore is not None or env_wm_statestore:
                wm_raw = "dapr"
            else:
                wm_raw = "none"
        watermark: WatermarkSpec | None
        if wm_raw == "none":
            watermark = None
        elif wm_raw == "azure":
            watermark = AzureBlobWatermarkSpec(
                container=(
                    args.watermark_container
                    if args.watermark_container is not None
                    else (env_wm_container or "reconcile-state")
                )
            )
        elif wm_raw == "file":
            if watermark_file is None:
                raise ValueError(
                    "watermark_backend=file requires --watermark-file or RECONCILE_WATERMARK_FILE"
                )
            watermark = FileWatermarkSpec(path=watermark_file)
        elif wm_raw == "dapr":
            if args.watermark_key_prefix is not None:
                wm_prefix = args.watermark_key_prefix
            elif "WATERMARK_KEY_PREFIX" in env:
                wm_prefix = env["WATERMARK_KEY_PREFIX"].strip()
            else:
                wm_prefix = DEFAULT_WATERMARK_KEY_PREFIX
            watermark = DaprWatermarkSpec(
                statestore=args.watermark_statestore or env_wm_statestore or "statestore",
                key_prefix=wm_prefix,
            )
        else:
            raise ValueError(f"Unsupported RECONCILE_WATERMARK_BACKEND: {wm_raw!r}")

        # --- Shared Dapr sidecar presence (needed before resolving "auto" publisher) ---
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
        base_needs_dapr = (
            storage.requires_dapr
            or worm.requires_dapr
            or (watermark is not None and watermark.requires_dapr)
            or dapr_env_present
        )

        # --- Active PublisherSpec ("auto" resolved eagerly here) ---
        pub_raw = (
            args.publisher_backend
            or env.get("RECONCILE_PUBLISHER_BACKEND", "").strip().lower()
            or "auto"
        )
        if pub_raw == "auto":
            if isinstance(worm, DaprStateWormSpec):
                pub_raw = "dapr-state"
            elif base_needs_dapr:
                pub_raw = "pubsub"
            else:
                pub_raw = "none"
        publisher: PublisherSpec | None
        if pub_raw == "none":
            publisher = None
        elif pub_raw == "pubsub":
            publisher = PubSubPublisherSpec(
                pubsub=args.pubsub or env.get("DAPR_PUBSUB_NAME", "").strip() or "pubsub",
                topic=args.topic or env.get("LEDGER_TOPIC", "").strip() or "ledger-entries",
                ordering_metadata_key=(
                    args.ordering_metadata_key
                    or env.get("DAPR_ORDERING_METADATA_KEY", "").strip()
                    or None
                ),
            )
        elif pub_raw == "azure-blob":
            publisher = AzureBlobPublisherSpec(checkpoints_container=checkpoints_container)
        elif pub_raw == "dapr-state":
            publisher = DaprStatePublisherSpec(
                worm_statestore=worm_statestore,
                worm_key_prefix=worm_key_prefix,
            )
        elif pub_raw == "file":
            if worm_jsonl is None:
                raise ValueError(
                    "publisher_backend=file requires --worm-jsonl or CHECKPOINT_WORM_FILE"
                )
            publisher = FilePublisherSpec(worm_jsonl=worm_jsonl)
        else:
            raise ValueError(f"Unsupported RECONCILE_PUBLISHER_BACKEND: {pub_raw!r}")

        # --- Shared DaprSidecarSpec & AzureBlobSpec ---
        needs_dapr = base_needs_dapr or (publisher is not None and publisher.requires_dapr)
        dapr: DaprSidecarSpec | None = None
        if needs_dapr:
            wait_timeout = (
                args.dapr_wait_timeout
                if args.dapr_wait_timeout is not None
                else float(env.get("DAPR_WAIT_TIMEOUT_SECONDS", "30.0").strip() or "30.0")
            )
            dapr = DaprSidecarSpec(
                http_url=resolve_dapr_http_url(args.dapr_url, environ=env),
                api_token=resolve_dapr_api_token(
                    args.dapr_api_token if args.dapr_api_token is not None else ENV_API_TOKEN,
                    environ=env,
                ),
                wait_timeout_seconds=wait_timeout,
                shutdown_on_exit=shutdown_dapr,
            )

        needs_azure = any(
            spec.requires_azure
            for spec in (storage, publisher, worm, watermark)
            if spec is not None
        )
        azure: AzureBlobSpec | None = None
        if needs_azure:
            azure = AzureBlobSpec(
                account_url=(
                    args.azure_account_url
                    or env.get("AZURE_STORAGE_ACCOUNT_URL", "").strip()
                    or None
                ),
                connection_string=(
                    args.azure_connection_string
                    or env.get("AZURE_STORAGE_CONNECTION_STRING", "").strip()
                    or None
                ),
            )

        # --- KeyResolverSpec & AllowlistSource ---
        if args.key_vault_allowed_hosts is not None:
            if not args.key_vault_allowed_hosts.strip():
                raise ValueError("--key-vault-allowed-hosts must not be blank")
            kv_hosts = split_env_csv(args.key_vault_allowed_hosts)
        else:
            kv_hosts = split_env_csv(env.get("KEY_VAULT_ALLOWED_HOSTS"))
        kv_names = split_env_csv(
            args.key_vault_allowed_key_names or env.get("KEY_VAULT_ALLOWED_KEY_NAMES")
        )
        pub_key_path = args.public_key_path or (
            Path(raw) if (raw := env.get("LOCAL_PUBLIC_KEY_PATH", "").strip()) else None
        )
        sig_key_path = args.signing_key_path or (
            Path(raw) if (raw := env.get("SIGNING_KEY_PATH", "").strip()) else None
        )
        key_resolver = resolve_key_resolver_spec(
            backend=args.key_resolver_backend,
            environ=env,
            public_key_path=pub_key_path,
            signing_key_path=sig_key_path,
            allowed_vault_hosts=kv_hosts,
            allowed_key_names=kv_names,
            auto_detect_azure=True,
        )
        if args.allowed_key_ids:
            cleaned_kids = tuple(k.strip() for k in args.allowed_key_ids)
            if any(not k for k in cleaned_kids):
                raise ValueError("--allowed-key-id entries must not be blank")
            allowed_kids: tuple[str, ...] | None = cleaned_kids
        else:
            allowed_kids = split_env_csv(env.get("ALLOWED_KEY_IDS")) or None
        allowlist = AllowlistSource.from_env(env, allowlist_path=args.allowlist_path)
        json_output = bool(args.json or env.get("LOG_FORMAT", "").strip().lower() == "json")

        return cls(
            app_id=app_id,
            ledger_ids=ledger_ids,
            storage=storage,
            worm=worm,
            key_resolver=key_resolver,
            publisher=publisher,
            watermark=watermark,
            dapr=dapr,
            azure=azure,
            allowlist=allowlist,
            allowed_key_ids=allowed_kids,
            streams=streams,
            mode=mode,
            dry_run=dry_run,
            replay_ahead=replay_ahead,
            fail_on_ahead=fail_on_ahead,
            max_ahead_age_seconds=raw_max_age,
            full_verify=full_verify,
            json_output=json_output,
        )


@dataclass(frozen=True, slots=True)
class GateResources:
    """Opened resources for one pre-start Reconciliation gate run."""

    storage: LedgerStorage
    publisher: EventPublisher | None
    worm_reader: WormReader
    key_resolver: KeyResolver
    policy: AllowlistPolicy | None
    watermark_store: WatermarkStore | None


GateResourceOpener = Callable[[ReconcileGateConfig], AbstractAsyncContextManager[GateResources]]


@asynccontextmanager
async def open_gate_resources(
    cfg: ReconcileGateConfig,
    *,
    transports: GateTransports | None = None,
) -> AsyncIterator[GateResources]:
    """Open configured storage, publisher, WORM reader, key resolver, and watermark store."""
    active_transports = transports or GateTransports()
    async with AsyncExitStack() as stack:
        dapr_http = await cfg.dapr.open(stack, active_transports) if cfg.dapr is not None else None
        azure_blobs = cfg.azure.open(stack, active_transports) if cfg.azure is not None else None
        runtime = GateRuntime(
            transports=active_transports,
            dapr_http=dapr_http,
            azure_blobs=azure_blobs,
        )

        storage = cfg.storage.open(stack, runtime)
        publisher = cfg.publisher.open(stack, runtime) if cfg.publisher is not None else None
        worm_reader = cfg.worm.open(stack, runtime)
        watermark_store = cfg.watermark.open(stack, runtime) if cfg.watermark is not None else None
        if (
            isinstance(cfg.key_resolver, NoopKeyResolverSpec)
            and cfg.worm.warns_on_noop_key_resolver
        ):
            logger.warning(
                "KEY_RESOLVER_BACKEND=none disables signature verification; "
                "use only with RBAC-protected Direct-to-WORM"
            )
        key_resolver = await stack.enter_async_context(
            cfg.key_resolver.open(key_client_factory=active_transports.key_vault_client_factory)
        )
        policy = cfg.allowlist.load() if cfg.allowlist is not None else None

        yield GateResources(
            storage=storage,
            publisher=publisher,
            worm_reader=worm_reader,
            key_resolver=key_resolver,
            policy=policy,
            watermark_store=watermark_store,
        )
