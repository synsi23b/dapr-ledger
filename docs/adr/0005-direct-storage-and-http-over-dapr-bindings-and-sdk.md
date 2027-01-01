# Keep direct WORM storage adapters and HTTP client instead of Dapr bindings and Python SDK

- Date: 2026-12-22
- Compared against: `dapr-ledger` `0.4.0`, Dapr `v1.19` documentation (`bindings.azure.blobstorage`, `bindings.localstorage`, `state.azure.blobstorage` v2), and the Dapr Python SDK (`protobuf>=6.33.5`, `grpcio>=1.81.1`, `grpcio-status>=1.81.1`, and `dapr-ext-fastapi` `1.18.3`).

`CheckpointReceiver` keeps direct `AzureBlobCheckpointStorage` and `FileCheckpointStorage` adapters alongside `DaprStateCheckpointStorage`. It does not adopt Dapr output bindings (connectors that send data to external stores through the Dapr sidecar). The reference server (`dapr-ledger-checkpoint`) keeps `httpx2` and `mount_dapr_pubsub` (`src/dapr_ledger/fastapi.py`). It does not add `dapr` or `dapr-ext-fastapi`.

## Considered alternatives

- Dapr output bindings (`bindings.azure.blobstorage` and `bindings.localstorage`): In Dapr `v1.19`, `bindings.azure.blobstorage` exposes only `create`, `get`, `delete`, `list`, `presign`, and `bulk*` operations. It lacks `If-None-Match: *` and `overwrite=False` first-write rules, and it lacks `ETag` (`IfNotModified`) compare-and-swap (CAS, an update that succeeds only if the value did not change). `bindings.localstorage` exposes only `create`, `get`, `list`, and `delete`. It lacks `O_APPEND`, `flock`, `fsync`, Linux `chattr +a` append-only JSONL support, and atomic cursor updates. Switching drops the immutability and fork or halt race guarantees of `AzureBlobCheckpointStorage` and `FileCheckpointStorage`.
- Migrating Azure WORM deployments to `DaprStateCheckpointStorage` with `state.azure.blobstorage` v2: Dapr `state.azure.blobstorage` v2 supports `ETag` concurrency and works with `DaprStateCheckpointStorage`, so Dapr-only deployments need no new adapter. However, one state store component mixes immutable checkpoints and incidents with mutable stream cursors in one container. That layout loses separate container RBAC and locked time-based WORM immutability policies, and it adds one sidecar hop per operation.
- Dapr Python SDK (`dapr` and `dapr-ext-fastapi`) for `dapr-ledger-checkpoint`: The SDK requires `protobuf>=6.33.5`, `grpcio>=1.81.1`, and `grpcio-status>=1.81.1`. It does not replace the constant-time `dapr-api-token` HMAC inspection or the streaming 1 MiB body limit (`413`) in `mount_dapr_pubsub`. It also does not remove `DaprHttpClient` (`src/dapr_ledger/dapr_http.py`) unless producers and `DaprStateCheckpointStorage` also move to gRPC.

## Consequences

- Revisit this decision only if a future Dapr release adds conditional first-write and ETag support to storage bindings.
- Revisit this decision also if the reference receiver needs gRPC-only Dapr building blocks that HTTP does not expose cleanly.
