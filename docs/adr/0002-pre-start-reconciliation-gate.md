# Run database reconciliation in a pre-start container gate instead of client initialization

Hands-off deployments without shell access need a declarative container step to compare producer storage against WORM before producer pods start. We will ship `dapr-ledger-reconcile` (`python -m dapr_ledger.reconcile`) inside `dapr-ledger` and run it as a pre-start gate using the producer service image. `dapr_ledger.configure()` and `get_ledger()` remain decoupled from `CheckpointReceiver` and never query WORM during client initialization.

## Considered alternatives

We rejected four alternatives after evaluating multi-replica startup races, availability coupling, and trust boundaries:

- Reconciling inside `configure()` or `get_ledger()` lets concurrent pods accept live writes before restoration finishes, which forks and permanently halts WORM streams. In-client queries also stampede WORM and Key Vault during autoscaling and turn `CheckpointReceiver` into a startup single point of failure.
- Publishing a second standalone GHCR recovery image introduces version skew against the producer wheel and bundles unused database drivers into one image.
- Restoring missing database rows automatically on every startup silently overwrites real database rollback attacks without recording a `SecurityIncident`.
- Authenticating WORM read requests with the Key Vault ES256 signing key turns a write-only signing key into a historical WORM read credential.

## Consequences

The pre-start gate enforces asymmetric startup safety across all production storage, messaging, and authentication backends:

- Pipelines and Docker Compose (`service_completed_successfully`) run `python -m dapr_ledger.reconcile` (or `dapr-ledger-reconcile`) in the producer image, which works even in distroless containers.
- Default `RECONCILE_MODE=verify` compares paginated receiver cursors (probing `last_version + 1` for cursor lag) against producer storage across one or more `LEDGER_IDS`. It re-publishes valid `producer_ahead` entries from producer storage to Dapr Pub/Sub to heal post-outbox broker loss. It exits non-zero on any rollback, fork, tamper failure, or halted stream before `BackgroundWorker(run_on_start=True)` can emit a mass-halting `HeadAttestation`.
- Writing missing entries from WORM into producer storage requires explicit `RECONCILE_MODE=restore` (`--restore`) while live producer pods are scaled to `0`. `restore_stream_from_worm` must treat identical `ConcurrentWriteError` rows as idempotent and complete `mark_published` on retried runs after an interrupted restore.
- The command supports `postgres`, `mongo`, and `dapr` storage under non-admin runtime roles (`auto_create_tables=False` and `auto_create_indexes=False`). For one-shot Dapr Jobs, it waits for `daprd` outbound health and supports `POST /v1.0/shutdown` on exit.
- Default `WORM_SOURCE=receiver` authenticates to `RECEIVER_URL` with Entra Managed Identity (`RECEIVER_ENTRA_SCOPE`), static Bearer JWTs (`RECEIVER_BEARER_TOKEN`), transient HTTP retries, or development `X-Actor` headers. Optional read-only `WORM_SOURCE=azure` and `WORM_SOURCE=jsonl` sources handle catastrophic recovery when both producer storage and mutable `receiver-state` cursors are lost.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:2ea8c74170bb75bb14806479c5811b4f2edabf1304926335c11af0ee4f147c79 -->

## Full history reconciliation

Inspection and restore allow up to 10,000 version-specific checkpoint reads per stream with a point reader. If the budget cannot cover the history, the operation fails with a storage error. Use Azure or JSONL offline evidence for longer histories. Offline evidence reports the first missing version of each gap; inspection also reports the expected and observed versions for gaps between records.

<!-- /coderabbit-ai-generated:v1 -->
