#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm1}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_step "Seeding valid baseline entries on stream '${STREAM}' (v1, v2)"
fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload '{"order":1,"amount":100}' >/dev/null
fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload '{"order":2,"amount":200}' >/dev/null
fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" active 2 30 >/dev/null

fm_step "Injecting forged/unauthenticated messages onto Dapr Pub/Sub"
fm_run_cli "${COMPOSE_FILE}" attack bad-signature --stream "${STREAM}"
fm_run_cli "${COMPOSE_FILE}" attack spoof-app --stream "${STREAM}" --target-app evil-app
fm_run_cli "${COMPOSE_FILE}" attack malformed --stream "${STREAM}" --extra-bytes 8192

fm_step "Simulating key rotation before updating allowlist.json (appends v3 with producer-v2.pem)"
fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py fm1-rotated-append \
  --dapr-url http://producer-dapr:3500 \
  --app-id "${PRODUCER_APP_ID:-playground-producer}" \
  --ledger-id "${PRODUCER_LEDGER_ID:-demo_ledger}" \
  --stream "${STREAM}" \
  --key-path /data/keys/producer-v2.pem \
  --public-key-export /data/public-keys/producer-v2.pub.pem \
  --public-keys-dir /data/public-keys

sleep 2

fm_step "Fault state summary (non-halting incidents recorded; stream stays active at WORM v2)"
fm_run_cli "${COMPOSE_FILE}" receiver incidents --limit 10
fm_run_cli "${COMPOSE_FILE}" receiver cursor --stream "${STREAM}"
fm_ok "FM1 fault created: forged messages dropped, and v3 sits in DB awaiting allowlist update."
