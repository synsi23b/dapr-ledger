#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common/lib.sh
. "${SCRIPT_DIR}/../common/lib.sh"

COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
STREAM="${FM_STREAM:-orders-fm9}"
VARIANT="${1:-${FM9_VARIANT:-cursor-loss}}"

case "${VARIANT}" in
  cursor-loss|worm-altered) ;;
  *)
    fm_err "Usage: $0 [cursor-loss|worm-altered]"
    exit 2
    ;;
esac

fm_ensure_stack_up "${COMPOSE_FILE}"

fm_step "Seeding baseline entries on '${STREAM}' (v1..v3) in WORM generation 1"
for i in 1 2 3; do
  fm_run_cli "${COMPOSE_FILE}" append --stream "${STREAM}" --payload "{\"order\":\"fm9\",\"v\":${i},\"amount\":$((i * 100))}" >/dev/null
done
fm_wait_cursor "${COMPOSE_FILE}" "${STREAM}" active 3 30 >/dev/null

if [ "${VARIANT}" = "cursor-loss" ]; then
  fm_step "Variant A (cursor-loss): stopping producer, wiping mutable cursor cache AND flushing producer DB (WORM JSONL intact)"
  fm_compose "${COMPOSE_FILE}" stop producer
  fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py fm9-wipe-cursors \
    --checkpoint-dir /data/checkpoint-store/gen1
  fm_compose "${COMPOSE_FILE}" exec -T redis-state redis-cli FLUSHDB
  fm_step "Inspecting HTTP cursor listing (looks empty) vs producer read (null)"
  fm_run_cli "${COMPOSE_FILE}" receiver checkpoints
  fm_run_cli "${COMPOSE_FILE}" read --stream "${STREAM}"
  fm_ok "FM9 (cursor-loss) created: cursor cache and producer DB wiped, WORM checkpoints.jsonl intact."
else
  fm_step "Variant B (worm-altered): mutating gen1/checkpoints.jsonl in place (simulating missing WORM lock)"
  fm_run_lab "${COMPOSE_FILE}" python /app/lab_helper.py fm9-tamper-worm \
    --checkpoints-jsonl /data/checkpoint-store/gen1/checkpoints.jsonl
  fm_step "Running offline verify-worm — expected to fail (valid=false, exit 2)"
  set +e
  fm_run_cli "${COMPOSE_FILE}" verify-worm \
    --jsonl /data/checkpoint-store/gen1/checkpoints.jsonl \
    --public-key /data/public-keys
  vw_rc=$?
  set -e
  fm_info "verify-worm exited with status ${vw_rc} (expected 2)."
  fm_ok "FM9 (worm-altered) created: WORM JSONL altered and fails offline signature verification."
fi
