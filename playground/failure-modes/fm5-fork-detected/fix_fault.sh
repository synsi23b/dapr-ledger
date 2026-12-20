#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-alice-fm5}"
NEW_STREAM="${FM_NEW_STREAM:-${STREAM}-v2}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_info "Step 1 reminder: If a duplicate deployment shares your signing key, stop it immediately."

fm_step "Step 2: Running forensic reconcile diff to compare producer DB vs WORM at forked v3"
set +e
fm_run_cli "${COMPOSE_FILE}" reconcile --stream "${STREAM}"
set -e

fm_step "Step 3: Cutting over forked stream '${STREAM}' -> '${NEW_STREAM}' anchored to WORM v3"
fm_run_cli "${COMPOSE_FILE}" reconcile \
  --stream "${STREAM}" \
  --cutover-to "${NEW_STREAM}" \
  --actor "ops@example.com" \
  --notes "FM5 fork epoch cutover"

fm_wait_cursor "${COMPOSE_FILE}" "${NEW_STREAM}" active 1 30 >/dev/null

fm_step "Step 4 & 5: Appending compensating entry onto '${NEW_STREAM}' and verifying chain"
fm_run_cli "${COMPOSE_FILE}" append --stream "${NEW_STREAM}" \
  --payload '{"compensating_entry":true,"resolved_fork_from_v3":true,"amount":200}'
fm_wait_cursor "${COMPOSE_FILE}" "${NEW_STREAM}" active 2 30
fm_run_cli "${COMPOSE_FILE}" verify --stream "${NEW_STREAM}"
fm_ok "FM5 resolved: '${STREAM}' evidence preserved as halted; '${NEW_STREAM}' is active at v2."
