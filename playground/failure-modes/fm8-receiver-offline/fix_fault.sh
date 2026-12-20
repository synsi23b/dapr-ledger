#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm8}"

if ! fm_stack_running "${COMPOSE_FILE}"; then
  fm_ensure_stack_up "${COMPOSE_FILE}"
fi

fm_step "Step 1: Inspecting receiver logs for storage errors"
fm_compose "${COMPOSE_FILE}" logs --tail=20 checkpoint-receiver

fm_step "Step 2: Restoring WORM storage access (chmod 700 /data/checkpoint-store/worm) and waiting for /readyz HTTP 200"
fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py fm8-set-storage-access \
  --path /data/checkpoint-store/worm --mode open
fm_wait_receiver_ready "${COMPOSE_FILE}" 30
fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py check-readyz --url http://checkpoint-receiver:8000

fm_step "Step 3: Draining queued backlog and watching checkpoints_written_total catch up"
fm_run_cli "${COMPOSE_FILE}" retry-unpublished
fm_compose "${COMPOSE_FILE}" run --rm -e RECONCILE_MODE=verify reconcile-gate
fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" active 4 30
fm_run_cli "${COMPOSE_FILE}" receiver metrics
fm_ok "FM8 resolved: receiver /readyz is 200 and all queued entries (v1..v4) are checkpointed in WORM."
