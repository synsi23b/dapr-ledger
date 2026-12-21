#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm7}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_step "Setting initial producer config (v1 key + directory resolver + OrderV1)"
fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py fm7-set-mode \
  --config-path /data/config/producer_mode.json \
  --signing-key-path /data/keys/producer.pem \
  --key-resolver directory \
  --schema-mode v1

fm_step "Seeding 2 OrderV1 entries on '${STREAM}'"
fm_run_lab "${COMPOSE_FILE}" python /app/producer_fm7.py --seed --stream "${STREAM}"
fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" active 2 30 >/dev/null

fm_step "Rotating signing key cleanly on receiver (adding producer-v2.pem to allowlist)"
fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py allowlist-add-key \
  --key-path /data/keys/producer-v2.pem \
  --public-key-export /data/public-keys/producer-v2.pub.pem \
  --allowlist-path /data/config/allowlist.json \
  --app-id "${PRODUCER_APP_ID:-playground-producer}" \
  --ledger-id "${PRODUCER_LEDGER_ID:-demo_ledger}"
sleep 3

fm_step "Deploying misconfigured producer (single-key resolver + strict OrderV2Strict schema)"
fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py fm7-set-mode \
  --config-path /data/config/producer_mode.json \
  --signing-key-path /data/keys/producer-v2.pem \
  --key-resolver single \
  --schema-mode v2_strict
fm_compose "${COMPOSE_FILE}" restart producer

fm_step "Probing safe read on '${STREAM}' — reproduces both false tamper alarms"
set +e
fm_run_lab "${COMPOSE_FILE}" python /app/producer_fm7.py --check-once --stream "${STREAM}"
check_rc=$?
set -e
fm_info "producer_fm7.py --check-once exited with status ${check_rc} (expected 2)."

fm_step "Confirming WORM receiver has zero security incidents and stream is intact"
fm_run_cli "${COMPOSE_FILE}" receiver incidents --limit 5
fm_run_cli "${COMPOSE_FILE}" receiver cursor --stream "${STREAM}"
fm_ok "FM7 fault created: false tamper alarms triggered by config while DB and WORM are intact."
