# dapr-ledger-cli (`tools/ledger-cli/`)

Separate Python package (`dapr-ledger-cli`, entrypoint `ledger_cli.cli:main`) depending on `dapr-ledger>=0.2.0`.

## Layout
- `tools/ledger-cli/ledger_cli/cli.py`: argument parser (`build_parser`), config resolution, JSON/text output (`_emit`), command dispatch, loop runner, WORM verification runner.
- `tools/ledger-cli/ledger_cli/client.py`: Dapr HTTP sidecar client (`DAPR_HTTP_URL`) and receiver Read API queries.
- `tools/ledger-cli/ledger_cli/attacks.py`: bad-actor / tamper / rollback / untrusted-key simulations.
- `tools/ledger-cli/tests/test_cli.py`: `unittest` suite.

## Invariants
- Communicates with Dapr strictly via outbound HTTP to a sidecar (`POST /v1.0/state/...`, `POST /v1.0/publish/...`).
- `verify` exits with status code `2` on detected tampering or rollback.
- Has its own coverage ratchet suite (`cli` in `scripts/coverage_ratchet.json`, total min `74.2%`).
- Built and checked independently in CI (`python -m build tools/ledger-cli --outdir dist-cli` + `twine check --strict`).