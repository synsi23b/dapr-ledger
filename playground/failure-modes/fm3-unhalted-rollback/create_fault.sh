#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm3}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_step "Seeding baseline entries on stream '${STREAM}' (v1..v4)"
for i in 1 2 3 4; do
  fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload "{\"v\":${i}}" >/dev/null
done
fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" active 4 30 >/dev/null

fm_step "Deleting recent rows v3 & v4 from producer DB WITHOUT publishing a head attestation"
fm_run_cli "${COMPOSE_FILE}" attack rollback-storage --stream "${STREAM}" --to-version 2

fm_step "Running pre-start reconcile-gate (verify mode) — expected to block startup with rollback_detected"
set +e
fm_compose "${COMPOSE_FILE}" run --rm -e RECONCILE_MODE=verify reconcile-gate
gate_rc=$?
set -e
fm_info "reconcile-gate exited with status ${gate_rc} (expected non-zero)."

fm_run_cli "${COMPOSE_FILE}" receiver cursor --stream "${STREAM}"
fm_ok "FM3 fault created: producer DB rolled back to v2 while WORM stream '${STREAM}' is still active at v4."
