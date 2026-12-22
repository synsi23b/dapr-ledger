# Keep direct WORM storage adapters and HTTP client instead of Dapr bindings and Python SDK

- **Date:** 2026-12-22
- **Compared against:** `dapr-ledger` `0.4.0`, Dapr `v1.19` documentation (`bindings.azure.blobstorage`, `bindings.localstorage`, `state.azure.blobstorage` v2), and the Dapr Python SDK (`protobuf>=6.33.5`, `grpcio>=1.81.1`, `grpcio-status>=1.81.1`; `dapr-ext-fastapi` `1.18.3`).

`CheckpointReceiver` keeps direct `AzureBlobCheckpointStorage` and `FileCheckpointStorage` adapters alongside the existing `DaprStateCheckpointStorage` instead of adopting Dapr output bindings, and the reference server (`dapr-ledger-checkpoint`) keeps `httpx2` + `mount_dapr_pubsub` (`src/dapr_ledger/fastapi.py`) instead of adding `dapr` / `dapr-ext-fastapi`.

## Considered alternatives

- **Dapr output bindings (`bindings.azure.blobstorage` and `bindings.localstorage`)**: As of Dapr `v1.19`, `bindings.azure.blobstorage` exposes only `create`, `get`, `delete`, `list`, `presign`, and `bulk*` operations—no `If-None-Match: *` / `overwrite=False` first-write semantics and no `ETag` (`IfNotModified`) CAS. `bindings.localstorage` exposes only `create`, `get`, `list`, and `delete`—no `O_APPEND` / `flock` / `fsync`, no Linux `chattr +a` append-only JSONL compatibility, and no atomic cursor update. Switching would drop the immutability and fork/halt race guarantees enforced by `AzureBlobCheckpointStorage` and `FileCheckpointStorage`.
- **Migrating Azure WORM deployments to `DaprStateCheckpointStorage` + `state.azure.blobstorage` v2**: Dapr's `state.azure.blobstorage` v2 supports `ETag` concurrency and already works through `DaprStateCheckpointStorage`, so no new adapter is needed for Dapr-only deployments. However, a single state store component mixes immutable checkpoints and incidents with mutable stream cursors in one container, losing separate container RBAC and locked time-based WORM immutability policies while adding a sidecar hop per operation.
- **Dapr Python SDK (`dapr` / `dapr-ext-fastapi`) for `dapr-ledger-checkpoint`**: The SDK requires `protobuf>=6.33.5`, `grpcio>=1.81.1`, and `grpcio-status>=1.81.1`. It does not replace `mount_dapr_pubsub`'s constant-time `dapr-api-token` HMAC check or streaming 1 MiB body limit (`413`), and it would not remove `DaprHttpClient` (`src/dapr_ledger/dapr_http.py`) unless producers and `DaprStateCheckpointStorage` were also rewritten onto gRPC.

## Consequences

- Revisit this decision only if a future Dapr release adds conditional first-write / ETag support to storage bindings, or if the reference receiver needs gRPC-only Dapr building blocks not exposed cleanly over HTTP.
