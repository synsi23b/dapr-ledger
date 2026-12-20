#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm1}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_step "Step 1: Adding rotated key producer-v2.pem to allowlist.json (keeping v1 key)"
fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py allowlist-add-key \
  --key-path /data/keys/producer-v2.pem \
  --public-key-export /data/public-keys/producer-v2.pub.pem \
  --allowlist-path /data/config/allowlist.json \
  --app-id "${PRODUCER_APP_ID:-playground-producer}" \
  --ledger-id "${PRODUCER_LEDGER_ID:-demo_ledger}"

fm_step "Step 2: Waiting 3s for CheckpointReceiver allowlist hot-reload"
sleep 3

fm_step "Step 3: Running pre-start reconcile-gate (RECONCILE_MODE=verify) to re-send unsent v3"
fm_compose "${COMPOSE_FILE}" run --rm -e RECONCILE_MODE=verify reconcile-gate

fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" active 3 30
fm_ok "FM1 resolved: '${STREAM}' is now active at WORM v3."
fm_info "Security note: For the forged messages (bad-signature / spoof-app / malformed), audit Dapr Pub/Sub ACLs and APP_API_TOKEN."
