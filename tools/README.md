# Tools

Operational utilities and developer CLIs for `dapr-ledger`.

## Available tools

- [`ledger-cli`](ledger-cli/README.md) (`dapr-ledger-cli`): CLI client for running normal ledger operations (append, timer-based repeated appends, read, verify, head attestations, outbox drain), inspecting the checkpoint receiver, and simulating bad-actor / tampering scenarios against a live Dapr sidecar.

## Can a CLI attach to Dapr?

Yes. A `dapr-ledger` **producer** only makes outbound Dapr HTTP v1.0 requests (`/v1.0/state/...` and `/v1.0/publish/...`) — it never needs to host an HTTP server for Dapr to call back into. That means a short-lived CLI process can attach to Dapr in any of three ways:

1. **Attach to an already-running Dapr sidecar** (for example the playground's `producer-dapr` sidecar or a `kubectl port-forward` to a sidecar's HTTP port):

   ```bash
   dapr-ledger-cli --dapr-url http://127.0.0.1:3500 append --stream demo --payload '{"ok":true}'
   ```

2. **Launch a dedicated sidecar around the CLI with the Dapr CLI**:

   ```bash
   dapr run \
     --app-id playground-producer \
     --dapr-http-port 3500 \
     --resources-path ./playground/dapr/components \
     -- dapr-ledger-cli loop --stream heartbeat --interval 2 --count 5
   ```

3. **Run inside the playground Docker Compose network**:

   ```bash
   docker compose -f playground/docker-compose.yml run --rm cli append --stream cli-demo --payload '{"hello":"dapr"}'
   ```

> **Note:** By contrast, a `CheckpointReceiver` receives Pub/Sub deliveries from `daprd` over HTTP (`POST /events/ledger-entries`), so the receiver must be a long-running HTTP server rather than a one-shot CLI.
