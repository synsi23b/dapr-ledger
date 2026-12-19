# Tools

This directory holds operational utilities and developer CLIs for `dapr-ledger`. The [`ledger-cli`](ledger-cli/README.md) tool (`dapr-ledger-cli`) runs ledger commands and simulates attacks against a live Dapr sidecar. It also inspects the checkpoint receiver, where a checkpoint is an immutable receipt of one ledger entry. A sidecar is a helper process that runs beside your app.

Normal commands append entries, read streams, and run `verify`. A head attestation is a signed summary of the newest entry per stream. An outbox is a local record of entries waiting to publish. A cursor is the receiver record of the newest accepted version.

You can publish head attestations, drain the outbox, and list cursors with `receiver checkpoints`. WORM means storage that prevents edits or deletes after a write. Run `verify-worm` to audit WORM logs offline. Run `reconcile` to restore rolled-back entries or cut over halted streams.

## How a CLI attaches to Dapr

A `dapr-ledger` producer only sends outbound Dapr HTTP v1.0 requests to `/v1.0/state/...` and `/v1.0/publish/...`. It never hosts an HTTP server for Dapr to call back into. Because of this design, a short-lived CLI process can attach to Dapr in one of three ways:

1. From any directory, connect to a running Dapr sidecar such as `producer-dapr` in the playground or a `kubectl port-forward` tunnel:

   ```bash
   dapr-ledger-cli --dapr-url http://127.0.0.1:3500 append --stream demo --payload '{"ok":true}'
   ```

2. From the repository root, launch a dedicated sidecar around the CLI with the `dapr` CLI:

   ```bash
   dapr run \
     --app-id playground-producer \
     --dapr-http-port 3500 \
     --resources-path ./playground/dapr/components \
     -- dapr-ledger-cli loop --stream heartbeat --interval 2 --count 5
   ```

3. From the repository root, run the CLI inside the playground Docker Compose stack after you start the playground:

   ```bash
   docker compose -f playground/basic/docker-compose.yml run --rm cli append --stream cli-demo --payload '{"hello":"dapr"}'
   ```

Note: A `CheckpointReceiver` receives Pub/Sub messages from `daprd` over HTTP on `POST /events/ledger-entries`. Because it accepts inbound requests, the receiver must run as a long-lived HTTP server instead of a one-shot CLI.
