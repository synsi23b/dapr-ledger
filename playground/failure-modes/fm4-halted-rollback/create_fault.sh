#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm4}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_step "Seeding baseline entries on stream '${STREAM}' (v1..v3)"
for i in 1 2 3; do
  fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload "{\"v\":${i}}" >/dev/null
done
fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" active 3 30 >/dev/null

fm_step "Waiting 4s so missing entries exceed ATTESTATION_CLOCK_SKEW_SECONDS=3"
sleep 4

fm_step "Rolling back producer DB to v1 AND sending a signed Head Attestation"
fm_run_cli "${COMPOSE_FILE}" attack rollback-storage --stream "${STREAM}" --to-version 1 --attest

fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" halted 3 30

fm_step "Reconcile report (shows halted stream & recommends cutover_new_epoch)"
set +e
fm_run_cli "${COMPOSE_FILE}" reconcile --stream "${STREAM}"
set -e
fm_ok "FM4 fault created: stream '${STREAM}' is permanently halted in WORM (rollback_detected)."
