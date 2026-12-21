#!/usr/bin/env bash
set -euo pipefail

# Optional chaos injector for the Dapr State (bg_batch) load-test Compose stack.
# Supports simulated publisher outages via `--targets rabbitmq-outage --outage 20`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"

INTERVAL=25
ROUNDS=0
OUTAGE_SECONDS=20
TARGETS="worker,receiver,checkpoint-dapr,rabbitmq,postgres,azurite"
DRY_RUN=0
RUN_CHECK=0

usage() {
  cat <<'EOF'
Usage: ./chaos.sh [OPTIONS]

Optional fault injector for the loadtest_dapr_store_bg_batch Compose stack.

Options:
  --interval SEC    Seconds between faults (default: 25)
  --rounds N        Number of faults to inject (0 = until coordinator stops; default: 0)
  --outage SEC      Duration in seconds for rabbitmq-outage stop/start (default: 20)
  --targets CSV     Comma-separated targets from:
                      worker,receiver,checkpoint-dapr,rabbitmq,rabbitmq-outage,postgres,state-dapr,azurite
                    (default: worker,receiver,checkpoint-dapr,rabbitmq,postgres,azurite)
  --dry-run         Print planned faults without killing or restarting containers
  --run-check       Wait for coordinator to exit, then run `compose run --rm check`
  -h, --help        Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --interval) INTERVAL="$2"; shift 2 ;;
    --rounds) ROUNDS="$2"; shift 2 ;;
    --outage) OUTAGE_SECONDS="$2"; shift 2 ;;
    --targets) TARGETS="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --run-check) RUN_CHECK=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

detect_runtime() {
  if [ -n "${CONTAINER_RUNTIME:-}" ]; then
    printf '%s\n' "${CONTAINER_RUNTIME}"
    return 0
  fi
  if command -v docker >/dev/null 2>&1; then
    printf 'docker\n'
    return 0
  fi
  if command -v podman >/dev/null 2>&1; then
    printf 'podman\n'
    return 0
  fi
  if [ -x /opt/podman/bin/podman ]; then
    printf '/opt/podman/bin/podman\n'
    return 0
  fi
  echo "ERROR: neither docker nor podman found" >&2
  return 1
}

RUNTIME="$(detect_runtime)"
IFS=',' read -r -a TARGET_ARR <<< "${TARGETS}"
if [ "${#TARGET_ARR[@]}" -eq 0 ]; then
  echo "ERROR: --targets cannot be empty" >&2
  exit 2
fi

compose() {
  "${RUNTIME}" compose -f "${COMPOSE_FILE}" "$@"
}

coordinator_running() {
  [ -n "$(compose ps --status running -q coordinator 2>/dev/null || true)" ]
}

inject_one() {
  local target="$1"
  local ts
  ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  case "${target}" in
    worker)
      local workers=()
      while IFS= read -r wid; do
        [ -n "${wid}" ] && workers+=("${wid}")
      done < <(compose ps --status running -q worker 2>/dev/null || true)
      if [ "${#workers[@]}" -eq 0 ]; then
        echo "[${ts}] chaos: no running worker containers to kill"
        return 0
      fi
      local victim="${workers[$((RANDOM % ${#workers[@]}))]}"
      echo "[${ts}] chaos #${round}: SIGKILL worker ${victim:0:12}"
      if [ "${DRY_RUN}" -eq 0 ]; then
        "${RUNTIME}" kill -s SIGKILL "${victim}" >/dev/null
      fi
      ;;
    receiver)
      echo "[${ts}] chaos #${round}: restart checkpoint-receiver"
      if [ "${DRY_RUN}" -eq 0 ]; then
        compose restart checkpoint-receiver >/dev/null
      fi
      ;;
    rabbitmq-outage)
      echo "[${ts}] chaos #${round}: stop rabbitmq for ${OUTAGE_SECONDS}s"
      if [ "${DRY_RUN}" -eq 0 ]; then
        compose stop rabbitmq >/dev/null
        sleep "${OUTAGE_SECONDS}"
        echo "[${ts}] chaos #${round}: start rabbitmq"
        compose start rabbitmq >/dev/null
      fi
      ;;
    checkpoint-dapr|rabbitmq|postgres|state-dapr|azurite)
      echo "[${ts}] chaos #${round}: restart ${target}"
      if [ "${DRY_RUN}" -eq 0 ]; then
        compose restart "${target}" >/dev/null
      fi
      ;;
    *)
      echo "ERROR: unknown chaos target: ${target}" >&2
      return 2
      ;;
  esac
}

round=0
injected=0
echo "Starting chaos loop (runtime=${RUNTIME}, interval=${INTERVAL}s, rounds=${ROUNDS}, outage=${OUTAGE_SECONDS}s, targets=${TARGETS}, dry_run=${DRY_RUN})"

while true; do
  if ! coordinator_running; then
    echo "Coordinator is not running; stopping chaos loop."
    break
  fi
  if [ "${ROUNDS}" -gt 0 ] && [ "${round}" -ge "${ROUNDS}" ]; then
    echo "Completed ${ROUNDS} chaos round(s)."
    break
  fi
  round=$((round + 1))
  idx=$((RANDOM % ${#TARGET_ARR[@]}))
  inject_one "${TARGET_ARR[$idx]}"
  injected=$((injected + 1))
  if [ "${ROUNDS}" -gt 0 ] && [ "${round}" -ge "${ROUNDS}" ]; then
    break
  fi
  sleep "${INTERVAL}"
done

echo "Chaos summary: ${injected} fault(s) injected."

if [ "${RUN_CHECK}" -eq 1 ]; then
  echo "Waiting for coordinator to finish..."
  while coordinator_running; do
    sleep 2
  done
  echo "Running gap checker..."
  compose run --rm check
fi
