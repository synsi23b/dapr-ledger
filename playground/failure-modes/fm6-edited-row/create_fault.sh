#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm6}"
HEALTHY_STREAM="${FM_HEALTHY_STREAM:-healthy-fm6}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_step "Seeding '${STREAM}' (v1..v3) and '${HEALTHY_STREAM}' (v1)"
fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload '{"order":"fm6","amount":100}' >/dev/null
fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload '{"order":"fm6","amount":250}' >/dev/null
fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload '{"order":"fm6","amount":300}' >/dev/null
fm_run_cli "${COMPOSE_FILE}" append --stream "${HEALTHY_STREAM}" --payload '{"order":"healthy","amount":50}' >/dev/null
fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" active 3 30 >/dev/null
fm_wait_cursor "${COMPOSE_FILE}" "${HEALTHY_STREAM}" active 1 30 >/dev/null

fm_step "Mutating v2 of '${STREAM}' directly in producer state store without re-signing"
fm_run_cli "${COMPOSE_FILE}" attack tamper-storage \
  --stream "${STREAM}" \
  --version 2 \
  --payload '{"order":"fm6","amount":999999,"edited_by":"rogue-dba"}'

fm_step "Confirming safe verify catches tampering on '${STREAM}' while '${HEALTHY_STREAM}' stays healthy"
set +e
fm_run_cli "${COMPOSE_FILE}" verify --stream "${STREAM}"
verify_rc=$?
set -e
fm_info "cli verify --stream ${STREAM} exited with status ${verify_rc} (expected 2)."
fm_run_cli "${COMPOSE_FILE}" verify --stream "${HEALTHY_STREAM}"
fm_ok "FM6 fault created: v2 edited in DB; original receipt remains intact in WORM."
