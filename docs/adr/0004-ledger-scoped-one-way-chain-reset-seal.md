# Scope in-place Chain Reset to new ledgers with a one-way seal

In-place `Chain Reset` continuation (`on_tamper="continue"`) is restricted to brand-new **Ledgers** and scoped per ledger via `AppAllowlistEntry.chain_reset_ledgers` in `AllowlistConfig`. Both the producer and `CheckpointReceiver` enforce a monotonic one-way ratchet: once a ledger runs in strict mode (`on_tamper="halt"` or omitted from `chain_reset_ledgers`), an immutable **Chain Reset Seal** permanently prevents future resets on that ledger, while historical pre-seal resets stay verifiable via signed `allow_chain_reset` and `CheckpointRecord.chain_reset` flags.

## Considered alternatives

We superseded [ADR 0003](0003-opt-in-in-place-chain-continuation.md) and rejected three alternatives:

- **Global receiver `ALLOW_CHAIN_RESET` flag (ADR 0003)**: a single receiver-wide boolean let one operational ledger disable stream halting across strict audit ledgers on the same `CheckpointReceiver` and required passing `--allow-chain-reset` manually to offline WORM verification and reconciliation tools.
- **Allowing mid-stream `v > 1, prev_hash=null` genesis on empty streams**: letting an empty stream start above `v1` with `prev_hash=null` for legacy collection adoption hid truncated streams (`v1..vN` deleted before checkpointing) from `CheckpointReceiver`.
- **Reversible `allowed -> disallowed` toggle**: allowing an operator or compromised config to re-enable `Chain Reset` after a ledger ran in strict mode would let a config edit downgrade an established strict ledger back to in-place continuation.

## Consequences

- Enabling `on_tamper="continue"` on an existing strict ledger or a sealed ledger raises `LedgerPolicyError` (including through `best_effort_append`).
- Enabling `chain_reset_ledgers` on an existing or WORM-sealed ledger on `CheckpointReceiver` logs an error, seals the WORM policy, and halts any `prev_hash=null` reset while keeping intact entries flowing for other ledgers.
- Every **Stream** starts at `v1` (`prev_hash=null` at `v > 1` on an empty stream halts with `invalid_non_genesis_prev_hash`).
- Switching `allowed -> disallowed` is a forward seal: previously accepted resets remain valid on reads, appends onto intact post-reset tips, `verify_worm_*`, and `reconcile`, while any future reset is permanently rejected. In Mode B (Direct-to-WORM, which has no receiver seal record), pin each accepted reset's `entry_hash` in `AppAllowlistEntry.historical_reset_hashes` before removing the ledger from `chain_reset_ledgers` so those exact pre-seal resets remain verifiable while future resets are blocked.
