# Failure Modes Interactive Lab

This playground provides an isolated Compose stack, fault-injection script (`create_fault.sh`), and remediation script (`fix_fault.sh`) for each of the nine failure modes in [Operations and failure modes](../../docs/operations-and-failure-modes.md#failure-modes), plus an interactive wizard ([`wizard.sh`](wizard.sh)).

Do not use these playground values in production. Every stack uses `AUTH_MODE=insecure-headers` and `DAPR_LEDGER_INSECURE_DEV=1` for local testing.

## Interactive Wizard

```bash
cd playground/failure-modes
./wizard.sh
```

The wizard lets you:
1. Pick any failure mode (`1`–`9`), or list them with `./wizard.sh --list`.
2. Start the isolated Docker/Podman Compose stack and wait for `checkpoint-receiver` `/readyz`.
3. Inject the fault (`create_fault.sh`).
4. View inspection hints and optionally run live inspection commands in place.
5. Review the numbered remediation steps and execute `fix_fault.sh` after confirmation.
6. Optionally tear down the stack (`compose down -v`).

## Running a Failure Mode Standalone

Each subfolder is self-contained with its own Compose project name and host ports:

```bash
cd playground/failure-modes/fm1-unauthenticated-message
docker compose up --build -d
./create_fault.sh
./fix_fault.sh
docker compose down -v
```

For FM9, you can pass either variant to `create_fault.sh`:
- `./create_fault.sh cursor-loss` (default): wipes mutable cursor cache and producer DB while `gen1/checkpoints.jsonl` remains intact.
- `./create_fault.sh worm-altered`: mutates `gen1/checkpoints.jsonl` in place so `verify-worm` fails and `fix_fault.sh` rotates `CheckpointReceiver` to `gen2`.

## Failure Mode Reference

| # | Directory | Host ports (receiver / Dapr) | Fault simulated | Remediation (`fix_fault.sh`) |
| --- | --- | --- | --- | --- |
| 1 | [`fm1-unauthenticated-message`](fm1-unauthenticated-message) | `8201` / `3601` | Forged Pub/Sub messages + rotated key before allowlist update | Add rotated key to `allowlist.json`, wait for hot-reload, run `reconcile-gate` (`verify`) |
| 2 | [`fm2-message-bus-gap`](fm2-message-bus-gap) | `8202` / `3602` | Lost middle versions (`v3..v4`) with empty outbox + out-of-order `v5` (`version_gap_timeout`) | Verify `/readyz`, check outbox, run `reconcile-gate` (`verify`) to replay `v3..v5` |
| 3 | [`fm3-unhalted-rollback`](fm3-unhalted-rollback) | `8203` / `3603` | Producer DB rolled back before WORM halts; `reconcile-gate` blocks startup | Stop producer, run `reconcile-gate` (`restore` then `verify`), restart producer |
| 4 | [`fm4-halted-rollback`](fm4-halted-rollback) | `8204` / `3604` | Producer DB rolled back + Head Attestation -> permanent `rollback_detected` halt | Forensic diff + `reconcile --cutover-to` new epoch stream |
| 5 | [`fm5-fork-detected`](fm5-fork-detected) | `8205` / `3605` | Conflicting signed `v3` -> permanent `fork_detected` halt | Forensic diff + `reconcile --cutover-to` new epoch stream + compensating entry |
| 6 | [`fm6-edited-row`](fm6-edited-row) | `8206` / `3606` | Direct state store mutation on `v2` (`LedgerTamperedError`) | Forensic diff, stop producer, flush `redis-state`, restore from WORM, restart |
| 7 | [`fm7-false-positive-config`](fm7-false-positive-config) | `8207` / `3607` | Single-key resolver + strict `OrderV2Strict` after key/model rollout | Switch to `LocalPemKeyResolver` + `OrderV2Compat` (optional field), restart producer |
| 8 | [`fm8-receiver-offline`](fm8-receiver-offline) | `8208` / `3608` | WORM directory `chmod 000` -> `/readyz` 503 while producer keeps writing | Restore WORM permissions (`chmod 700`), wait `/readyz` 200, drain backlog |
| 9 | [`fm9-cursors-vs-worm`](fm9-cursors-vs-worm) | `8209` / `3609` | `cursor-loss` (cursors + DB wiped) or `worm-altered` (JSONL mutated) | Run `verify-worm`: restore from JSONL if valid, or rotate receiver to `gen2` if altered |
