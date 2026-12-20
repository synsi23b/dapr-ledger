#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm2}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_step "Step 1: Verifying CheckpointReceiver readiness (/readyz)"
fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py check-readyz --url http://checkpoint-receiver:8000

fm_step "Step 2: Checking producer outbox (retry-unpublished) — empty because broker lost acked messages"
fm_run_cli "${COMPOSE_FILE}" retry-unpublished

fm_step "Step 3: Running reconcile-gate (RECONCILE_MODE=verify) to re-publish missing v3..v5"
fm_compose "${COMPOSE_FILE}" run --rm -e RECONCILE_MODE=verify reconcile-gate

fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" active 5 30
fm_run_cli "${COMPOSE_FILE}" reconcile --stream "${STREAM}"
fm_ok "FM2 resolved: '${STREAM}' is now in_sync and active at WORM v5."
