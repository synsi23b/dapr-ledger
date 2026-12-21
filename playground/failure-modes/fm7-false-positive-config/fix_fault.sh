#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm7}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_step "Step 1-3: Configuring LocalPemKeyResolver (directory) and backward-compatible OrderV2Compat schema"
fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py fm7-set-mode \
  --config-path /data/config/producer_mode.json \
  --signing-key-path /data/keys/producer-v2.pem \
  --key-resolver directory \
  --schema-mode v2_compat

fm_step "Step 4: Redeploying producer pods with fixed configuration (without wiping DB)"
fm_compose "${COMPOSE_FILE}" restart producer

fm_step "Verifying safe read on historical '${STREAM}' passes cleanly"
fm_run_lab "${COMPOSE_FILE}" python /app/producer_fm7.py --check-once --stream "${STREAM}"

fm_step "Appending v3 with OrderV2Compat signed by rotated key producer-v2.pem"
fm_run_lab "${COMPOSE_FILE}" python /app/producer_fm7.py --append-v2 --stream "${STREAM}"
fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" active 3 30
fm_run_lab "${COMPOSE_FILE}" python /app/producer_fm7.py --check-once --stream "${STREAM}"
fm_ok "FM7 resolved: historical v1..v2 entries and new v3 entry verify cleanly."
