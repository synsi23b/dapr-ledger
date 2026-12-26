#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm9}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_step "Step 1: Running offline verify-worm against gen1/checkpoints.jsonl"
set +e
fm_run_cli "${COMPOSE_FILE}" verify-worm \
  --jsonl /data/checkpoint-store/gen1/checkpoints.jsonl \
  --public-key /data/public-keys
vw_rc=$?
set -e

if [ "${vw_rc}" -eq 0 ]; then
  fm_step "Step 2 (verify-worm PASSED): Harmless cursor cache + DB loss — restoring from WORM JSONL"
  fm_compose "${COMPOSE_FILE}" stop producer
  fm_compose "${COMPOSE_FILE}" run --rm \
    -e WORM_SOURCE=jsonl \
    -e CHECKPOINT_WORM_FILE=/data/checkpoint-store/gen1/checkpoints.jsonl \
    -e CHECKPOINT_INCIDENTS_FILE=/data/checkpoint-store/gen1/incidents.jsonl \
    -e RECONCILE_MODE=restore \
    reconcile-gate
  fm_compose "${COMPOSE_FILE}" start producer
  fm_step "Appending v4 so CheckpointReceiver rebuilds the stream cursor from WORM"
  fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload '{"order":"fm9","v":4,"recovered":true}'
  fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" active 4 30
  fm_run_cli "${COMPOSE_FILE}" verify --stream "${STREAM}"
  fm_ok "FM9 resolved (cursor-loss): DB restored from WORM JSONL and cursor rebuilt at v4."
else
  fm_step "Step 3 (verify-worm FAILED): WORM altered — rotating CheckpointReceiver to gen2"
  fm_info "In production, enable write-once retention (Azure immutability policy or Linux chattr +a) on gen2."
  fm_compose "${COMPOSE_FILE}" stop producer
  fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py allowlist-set-start-any \
    --allowlist-path /data/config/allowlist.json \
    --app-id "${PRODUCER_APP_ID:-playground-producer}" \
    --ledger-id "${PRODUCER_LEDGER_ID:-demo_ledger}"
  fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py fm9-prepare-gen2 \
    --gen2-dir /data/checkpoint-store/gen2

  fm_step "Recreating checkpoint-receiver and checkpoint-dapr on FM9_CHECKPOINT_DIR=/data/checkpoint-store/gen2"
  FM9_CHECKPOINT_DIR=/data/checkpoint-store/gen2 \
    fm_compose "${COMPOSE_FILE}" up -d --force-recreate checkpoint-receiver checkpoint-dapr
  fm_wait_receiver_ready "${COMPOSE_FILE}" 40
  fm_compose "${COMPOSE_FILE}" start producer

  fm_step "Appending v4 into gen2 and verifying gen2 WORM log"
  fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload '{"order":"fm9","v":4,"gen":2}'
  fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" active 4 30
  fm_run_cli "${COMPOSE_FILE}" verify-worm \
    --jsonl /data/checkpoint-store/gen2/checkpoints.jsonl \
    --public-key /data/public-keys
  fm_ok "FM9 resolved (worm-altered): gen1 archived untouched; gen2 active and verified."
fi
