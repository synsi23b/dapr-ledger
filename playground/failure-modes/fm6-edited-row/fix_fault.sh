#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm6}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_info "Step 1 reminder: Revoke all UPDATE and DELETE permissions on ledger tables so runtime holds only SELECT and INSERT."

fm_step "Step 2: Comparing producer DB vs WORM to identify exact tampered version & payload fields"
fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py fm6-diff \
  --dapr-url http://producer-dapr:3500 \
  --receiver-url http://checkpoint-receiver:8000 \
  --app-id "${PRODUCER_APP_ID:-playground-producer}" \
  --ledger-id "${PRODUCER_LEDGER_ID:-demo_ledger}" \
  --stream "${STREAM}"
set +e
fm_run_cli "${COMPOSE_FILE}" reconcile --stream "${STREAM}"
set -e

fm_step "Step 3 & 4: Receiver cursor is active — scaling producer to zero, wiping corrupted DB, and restoring from WORM"
fm_compose "${COMPOSE_FILE}" stop producer
fm_compose "${COMPOSE_FILE}" exec -T redis-state redis-cli FLUSHDB
fm_compose "${COMPOSE_FILE}" run --rm -e RECONCILE_MODE=restore reconcile-gate
fm_compose "${COMPOSE_FILE}" run --rm -e RECONCILE_MODE=verify reconcile-gate
fm_compose "${COMPOSE_FILE}" start producer

fm_step "Verifying '${STREAM}' integrity and restored v2 payload"
fm_run_cli "${COMPOSE_FILE}" verify --stream "${STREAM}"
fm_run_cli "${COMPOSE_FILE}" read --stream "${STREAM}" --history
fm_ok "FM6 resolved: tampered DB replaced and restored cleanly from WORM."
