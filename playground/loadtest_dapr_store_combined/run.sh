#!/usr/bin/env bash
set -euo pipefail

# Single-command runner for loadtest_dapr_store_combined:
#   1. Cleans persistent volumes (`down -v`)
#   2. Builds and starts the stack (`up --build -d`)
#   3. Waits for coordinator phase == "running", streams logs
#   4. Waits CHAOS_DELAY seconds (default 20s) and triggers chaos.sh
#   5. Waits for coordinator to finish, runs `compose run --rm check`

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yml"
CONTROL_PORT="${LOADTEST_CONTROL_PORT:-8093}"
if ! [[ "${CONTROL_PORT}" =~ ^[0-9]+$ ]] || [ "${CONTROL_PORT}" -lt 1 ] || [ "${CONTROL_PORT}" -gt 65535 ]; then
  echo "ERROR: LOADTEST_CONTROL_PORT must be an integer between 1 and 65535 (got '${CONTROL_PORT}')" >&2
  exit 2
fi

CHAOS_DELAY=20
OUTAGE_SECONDS=20
CHAOS_TARGETS="rabbitmq-outage"
CHAOS_ROUNDS=1
CHAOS_INTERVAL=5
DO_CHAOS=1
DO_BUILD=1
DO_CLEAN=1
DO_CHECK=1
DO_DOWN=0

usage() {
  cat <<'EOF'
Usage: ./run.sh [OPTIONS]

Run a clean 1-minute Dapr State (combined) load test with automatic chaos injection
and final gap verification.

Options:
  --chaos-delay SEC   Seconds after producers start running before chaos (default: 20)
  --outage SEC        Duration in seconds for rabbitmq-outage (default: 20)
  --targets CSV       Chaos targets passed to chaos.sh (default: rabbitmq-outage)
  --rounds N          Chaos rounds passed to chaos.sh (default: 1)
  --interval SEC      Interval passed to chaos.sh (default: 5)
  --no-build          Skip rebuilding images (`compose up -d`)
  --no-chaos          Skip chaos injection (clean ramp only)
  --no-clean          Skip initial `compose down -v --remove-orphans`
  --no-check          Skip final `compose run --rm check`
  --down              Run `compose down -v --remove-orphans` after check finishes
  -h, --help          Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --chaos-delay) CHAOS_DELAY="$2"; shift 2 ;;
    --outage) OUTAGE_SECONDS="$2"; shift 2 ;;
    --targets) CHAOS_TARGETS="$2"; shift 2 ;;
    --rounds) CHAOS_ROUNDS="$2"; shift 2 ;;
    --interval) CHAOS_INTERVAL="$2"; shift 2 ;;
    --no-build) DO_BUILD=0; shift ;;
    --no-chaos) DO_CHAOS=0; shift ;;
    --no-clean) DO_CLEAN=0; shift ;;
    --no-check) DO_CHECK=0; shift ;;
    --down) DO_DOWN=1; shift ;;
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

compose() {
  "${RUNTIME}" compose -f "${COMPOSE_FILE}" "$@"
}

LOG_PID=""
cleanup() {
  if [ -n "${LOG_PID}" ] && kill -0 "${LOG_PID}" 2>/dev/null; then
    kill "${LOG_PID}" 2>/dev/null || true
    wait "${LOG_PID}" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

fetch_health() {
  local url="http://127.0.0.1:${CONTROL_PORT}/health"
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --noproxy '*' --max-time 2 "${url}" 2>/dev/null || true
  else
    python3 -c 'import sys, urllib.request; print(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(sys.argv[1], timeout=2).read().decode())' "${url}" 2>/dev/null || true
  fi
}

coordinator_running() {
  [ -n "$(compose ps --status running -q coordinator 2>/dev/null || true)" ]
}

if [ "${DO_CLEAN}" -eq 1 ]; then
  echo "==> Cleaning persistent volumes..."
  compose down -v --remove-orphans
fi

echo "==> Starting stack (runtime=${RUNTIME})..."
if [ "${DO_BUILD}" -eq 1 ]; then
  compose up --build -d
else
  compose up -d
fi

echo "==> Waiting for coordinator and producers to start running (http://127.0.0.1:${CONTROL_PORT}/health)..."
deadline=$((SECONDS + 120))
WARMUP_SHOWN=0
while true; do
  health="$(fetch_health)"
  if [ "${WARMUP_SHOWN}" -eq 0 ] && printf '%s' "${health}" | grep -Eq '"phase"[[:space:]]*:[[:space:]]*"warmup"'; then
    echo "==> Warming up producers..."
    WARMUP_SHOWN=1
    if [ -z "${LOG_PID}" ]; then
      compose logs -f --no-log-prefix coordinator &
      LOG_PID=$!
    fi
  fi
  if printf '%s' "${health}" | grep -Eq '"phase"[[:space:]]*:[[:space:]]*"(running|stopping|finished)"'; then
    echo "==> Producers are running!"
    break
  fi
  if [ "${SECONDS}" -ge "${deadline}" ]; then
    echo "ERROR: Timed out waiting for coordinator to enter running phase." >&2
    compose logs --tail=60 coordinator >&2 || true
    exit 1
  fi
  if [ -n "$(compose ps -a -q coordinator 2>/dev/null || true)" ] && ! coordinator_running; then
    exited="$(compose ps --status exited -q coordinator 2>/dev/null || true)"
    if [ -n "${exited}" ]; then
      echo "ERROR: Coordinator exited prematurely." >&2
      compose logs --tail=60 coordinator >&2 || true
      exit 1
    fi
  fi
  sleep 1
done

if [ -z "${LOG_PID}" ]; then
  compose logs -f --no-log-prefix coordinator &
  LOG_PID=$!
fi

if [ "${DO_CHAOS}" -eq 1 ]; then
  echo "==> Waiting ${CHAOS_DELAY}s before injecting chaos (${CHAOS_TARGETS}, outage=${OUTAGE_SECONDS}s)..."
  sleep "${CHAOS_DELAY}"
  if coordinator_running; then
    CONTAINER_RUNTIME="${RUNTIME}" "${SCRIPT_DIR}/chaos.sh" \
      --targets "${CHAOS_TARGETS}" \
      --outage "${OUTAGE_SECONDS}" \
      --rounds "${CHAOS_ROUNDS}" \
      --interval "${CHAOS_INTERVAL}"
  else
    echo "==> Coordinator already finished before chaos; skipping."
  fi
fi

echo "==> Waiting for coordinator to finish..."
while coordinator_running; do
  sleep 2
done

cleanup
LOG_PID=""

EXIT_CODE=0
COORD_CID="$(compose ps -a -q coordinator 2>/dev/null || true)"
if [ -n "${COORD_CID}" ]; then
  COORD_EXIT="$("${RUNTIME}" inspect -f '{{.State.ExitCode}}' "${COORD_CID}" 2>/dev/null || echo 1)"
  if [ "${COORD_EXIT}" != "0" ]; then
    echo "ERROR: Coordinator exited with code ${COORD_EXIT}." >&2
    EXIT_CODE="${COORD_EXIT}"
  fi
fi
if [ "${DO_CHECK}" -eq 1 ]; then
  echo "==> Running gap checker..."
  set +e
  compose run --rm check
  CHECK_EXIT=$?
  set -e
  if [ "${EXIT_CODE}" -eq 0 ]; then
    EXIT_CODE="${CHECK_EXIT}"
  fi
fi

if [ "${DO_DOWN}" -eq 1 ]; then
  echo "==> Tearing down stack and volumes..."
  compose down -v --remove-orphans
fi

exit "${EXIT_CODE}"
