#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm3}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_step "Step 1: Scaling producer pods to zero before restoring"
fm_compose "${COMPOSE_FILE}" stop producer

fm_step "Step 2: Verifying primary database reachability"
fm_compose "${COMPOSE_FILE}" exec -T redis redis-cli ping

fm_step "Step 3: Restoring missing signed entries from WORM (RECONCILE_MODE=restore)"
fm_compose "${COMPOSE_FILE}" run --rm -e RECONCILE_MODE=restore reconcile-gate

fm_step "Step 4: Switching back to RECONCILE_MODE=verify to confirm clean state"
fm_compose "${COMPOSE_FILE}" run --rm -e RECONCILE_MODE=verify reconcile-gate

fm_step "Step 5: Starting producer pods"
fm_compose "${COMPOSE_FILE}" start producer

fm_step "Verifying restored stream '${STREAM}'"
fm_run_cli "${COMPOSE_FILE}" read --stream "${STREAM}"
fm_run_cli "${COMPOSE_FILE}" verify --stream "${STREAM}"
fm_ok "FM3 resolved: '${STREAM}' restored to v4 under the same stream name."
fm_info "Step 6 reminder: Audit database administrator logs to find why rows v3 & v4 disappeared."
