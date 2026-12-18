# Support opt-in in-place Chain Reset continuation for operational collections

Services that run live queries and aggregation pipelines directly on one ledger collection cannot move writes to a second collection or a renamed `stream_key`. Teams that want zero-disruption adoption on existing collections can opt in with `on_tamper="continue"` on the producer and `ALLOW_CHAIN_RESET=true` on `CheckpointReceiver` and reconciliation tools. When a producer detects storage tampering, rollback, or un-signed legacy rows on a `Stream`, it appends the next version in place with `prev_hash=null` and continues signing and checkpointing new writes to WORM.

## Considered alternatives

We kept strict fail-closed behavior as the default and evaluated three ways to keep writes available in place:

- Signing a broken `prev_hash` onto altered history hides where tampering occurred and fails `CheckpointReceiver` verification.
- Silently setting `prev_hash=null` in default mode would hide accidental storage rollbacks or split-brain writes from strict audit deployments.
- Rewriting application queries to merge a quarantine collection adds query and index maintenance across every microservice.

## Consequences

Opting in keeps database queries working without interruption while still preserving WORM evidence and alerting security:

- When tampering or rollback occurs on a `Stream`, the producer logs an error and writes the next highest version under the same `stream_key` with `prev_hash=null` plus a signed `StreamSnapshot`.
- `CheckpointReceiver` records a non-halting `chain_reset_detected` `SecurityIncident` in WORM, keeps the `Stream` active, and chains the new `Checkpoint` into WORM.
- Existing pre-reset `Checkpoints` remain intact in WORM, so `dapr-ledger-reconcile --restore --allow-chain-reset` can restore a clean full history later.
- To adopt an existing legacy collection in place, set `expected_start_versions` to `"any"` alongside `ALLOW_CHAIN_RESET=true` and `on_tamper="continue"`.
- Keep `dapr-ledger-reconcile` in startup pipelines because deleting the newest database rows while all pods are down still loses the highest version counter.
