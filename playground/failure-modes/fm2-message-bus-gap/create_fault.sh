#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm2}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_step "Seeding baseline entries on stream '${STREAM}' (v1, v2)"
fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload '{"step":1}' >/dev/null
fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload '{"step":2}' >/dev/null
fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" active 2 30 >/dev/null

fm_step "Simulating message bus loss of v3 & v4 (empty outbox) and out-of-order delivery of v5"
fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py fm2-create-gap \
  --dapr-url http://producer-dapr:3500 \
  --app-id "${PRODUCER_APP_ID:-playground-producer}" \
  --ledger-id "${PRODUCER_LEDGER_ID:-demo_ledger}" \
  --stream "${STREAM}" \
  --key-path /data/keys/producer.pem \
  --gap-timeout 5

sleep 1

fm_step "Fault state summary (producer_ahead, version_gap_timeout recorded, stream stays active at WORM v2)"
fm_run_cli "${COMPOSE_FILE}" receiver metrics
fm_run_cli "${COMPOSE_FILE}" receiver incidents --limit 5
fm_run_cli "${COMPOSE_FILE}" reconcile --stream "${STREAM}"
fm_ok "FM2 fault created: producer DB is at v5 while WORM is waiting at v2 for missing v3 & v4."
