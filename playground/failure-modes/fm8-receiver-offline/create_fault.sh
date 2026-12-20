#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm8}"

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_step "Seeding baseline entry v1 on '${STREAM}'"
fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload '{"step":1}' >/dev/null
fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" active 1 30 >/dev/null

fm_step "Making WORM storage directory unreachable (chmod 000 /data/checkpoint-store/worm)"
fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py fm8-set-storage-access \
  --path /data/checkpoint-store/worm --mode locked

fm_step "Verifying CheckpointReceiver /readyz returns HTTP 503"
fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py check-readyz \
  --url http://checkpoint-receiver:8000 --expect-status 503

fm_step "Appending v2, v3, v4 while receiver WORM storage is unavailable (producer succeeds)"
for v in 2 3 4; do
  fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload "{\"step\":${v}}" >/dev/null
done

fm_ok "FM8 fault created: /readyz is 503, receiver returns RETRY, and producer kept accepting writes (v2..v4)."
