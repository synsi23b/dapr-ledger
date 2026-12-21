#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-alice-fm5}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_step "Seeding baseline entries on stream '${STREAM}' (v1..v3)"
fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload '{"amount":100}' >/dev/null
fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload '{"amount":150}' >/dev/null
fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload '{"amount":200}' >/dev/null
fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" active 3 30 >/dev/null

fm_step "Rolling back producer DB to v2 and appending a conflicting signed v3 (fork)"
fm_run_cli "${COMPOSE_FILE}" attack rollback-storage --stream "${STREAM}" --to-version 2 --then-append

fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" halted 3 30
fm_run_cli "${COMPOSE_FILE}" receiver incidents --limit 5
fm_ok "FM5 fault created: conflicting v3 triggered fork_detected and halted '${STREAM}' in WORM."
