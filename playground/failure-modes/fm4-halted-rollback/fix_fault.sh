#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm4}"
NEW_STREAM="${FM_NEW_STREAM:-${STREAM}-v2}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_step "Step 1: Inspecting forensic diff & halt reason for '${STREAM}'"
set +e
fm_run_cli "${COMPOSE_FILE}" reconcile --stream "${STREAM}"
set -e

fm_step "Step 2: Cutting over halted stream '${STREAM}' -> '${NEW_STREAM}' anchored to WORM"
fm_run_cli "${COMPOSE_FILE}" reconcile \
  --stream "${STREAM}" \
  --cutover-to "${NEW_STREAM}" \
  --actor "ops@example.com" \
  --notes "FM4 rollback halt epoch cutover"

fm_wait_cursor "${COMPOSE_FILE}" "${NEW_STREAM}" active 1 30 >/dev/null

fm_step "Step 3: Appending a new entry on '${NEW_STREAM}' to verify writes work normally"
fm_run_cli "${COMPOSE_FILE}" append --stream "${NEW_STREAM}" --payload '{"resumed":true,"v":2}'
fm_wait_cursor "${COMPOSE_FILE}" "${NEW_STREAM}" active 2 30

fm_ok "FM4 resolved: '${STREAM}' stays permanently sealed, and '${NEW_STREAM}' is active at v2."
fm_info "Note: If an entire database backup was intentionally restored, rotate CheckpointReceiver to new WORM containers with expected_start_versions='any'."
