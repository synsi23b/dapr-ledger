# Scope in-place Chain Reset to new ledgers with a one-way seal

In-place Chain Reset continuation (`on_tamper="continue"`) applies only to new ledgers. You enable it per ledger with `AppAllowlistEntry.chain_reset_ledgers` in `AllowlistConfig`. A chain reset restarts a damaged hash chain at the next version with `prev_hash=null`.

Both the producer and `CheckpointReceiver` enforce a one-way seal (a permanent lock that blocks later changes). When a ledger runs in strict mode (`on_tamper="halt"` or omitted from `chain_reset_ledgers`), an immutable Chain Reset Seal blocks all future resets on that ledger. Earlier pre-seal resets stay readable and pass audit rules through the signed `allow_chain_reset` and `CheckpointRecord.chain_reset` flags.

## Considered alternatives

We superseded [ADR 0003](0003-opt-in-in-place-chain-continuation.md) and rejected three alternatives:

- Global receiver `ALLOW_CHAIN_RESET` flag (ADR 0003): One receiver-wide boolean let one operational ledger disable stream halting across strict audit ledgers on the same `CheckpointReceiver`. Operators also had to pass `--allow-chain-reset` manually to offline WORM audit and reconciliation tools.
- Mid-stream `v > 1, prev_hash=null` genesis on empty streams: Letting an empty stream start above `v1` with `prev_hash=null` hid truncated streams (`v1..vN` deleted before checkpointing) from `CheckpointReceiver`.
- Reversible toggle from allowed to disallowed: Letting an operator or modified configuration re-enable Chain Reset after strict mode ran let one edit downgrade an established strict ledger.

## Consequences

- Enabling `on_tamper="continue"` on an existing strict ledger or a sealed ledger raises `LedgerPolicyError` (including through `best_effort_append`).
- Enabling `chain_reset_ledgers` on an existing or WORM-sealed ledger on `CheckpointReceiver` logs an error and seals the WORM policy. The receiver halts any `prev_hash=null` reset while intact entries continue on other ledgers.
- Every stream starts at `v1`. A `prev_hash=null` entry at `v > 1` on an empty stream halts with `invalid_non_genesis_prev_hash`.
- Switching from allowed to disallowed writes a forward seal. Previously accepted resets stay valid on reads, appends onto intact post-reset tips, `verify_worm_*`, and `reconcile`. Any future reset fails permanently.
- Mode B (Direct-to-WORM) has no receiver seal record. Before you remove a ledger from `chain_reset_ledgers` in Mode B, pin each accepted reset `entry_hash` in `AppAllowlistEntry.historical_reset_hashes`. Those exact pre-seal resets remain accepted while future resets are blocked.
