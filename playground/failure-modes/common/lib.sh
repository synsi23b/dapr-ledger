#!/usr/bin/env bash
# Shared bash 3.2-compatible helpers for the dapr-ledger failure-modes lab.

if [ -t 1 ]; then
  _FM_BOLD=$'\033[1m'
  _FM_CYAN=$'\033[36m'
  _FM_GREEN=$'\033[32m'
  _FM_YELLOW=$'\033[33m'
  _FM_RED=$'\033[31m'
  _FM_RESET=$'\033[0m'
else
  _FM_BOLD=""
  _FM_CYAN=""
  _FM_GREEN=""
  _FM_YELLOW=""
  _FM_RED=""
  _FM_RESET=""
fi

fm_step() {
  printf '\n%s==> %s%s\n' "${_FM_BOLD}${_FM_CYAN}" "$*" "${_FM_RESET}"
}

fm_info() {
  printf '    %s\n' "$*"
}

fm_warn() {
  printf '%s[WARN] %s%s\n' "${_FM_YELLOW}" "$*" "${_FM_RESET}"
}

fm_ok() {
  printf '%s[OK] %s%s\n' "${_FM_GREEN}" "$*" "${_FM_RESET}"
}

fm_err() {
  printf '%s[ERROR] %s%s\n' "${_FM_RED}" "$*" "${_FM_RESET}" >&2
}

detect_container_runtime() {
  if [ -n "${CONTAINER_RUNTIME:-}" ]; then
    printf '%s\n' "${CONTAINER_RUNTIME}"
    return 0
  fi
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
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
  if command -v docker >/dev/null 2>&1; then
    printf 'docker\n'
    return 0
  fi
  fm_err "Neither docker nor podman was found in PATH."
  return 1
}

FM_RUNTIME="${FM_RUNTIME:-$(detect_container_runtime)}"

fm_compose() {
  local compose_file="$1"
  shift
  "${FM_RUNTIME}" compose -f "${compose_file}" "$@"
}

fm_run_cli() {
  local compose_file="$1"
  shift
  fm_compose "${compose_file}" run --rm cli "$@"
}

fm_run_lab() {
  local compose_file="$1"
  shift
  fm_compose "${compose_file}" run --rm lab "$@"
}

fm_stack_running() {
  local compose_file="$1"
  local running
  running="$(fm_compose "${compose_file}" ps --status running -q 2>/dev/null || true)"
  [ -n "${running}" ]
}

fm_wait_receiver_ready() {
  local compose_file="$1"
  local attempts="${2:-30}"
  local i=1
  while [ "${i}" -le "${attempts}" ]; do
    if fm_run_lab "${compose_file}" python /app/lab_helper.py check-readyz \
      --url http://checkpoint-receiver:8000 >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
    i=$((i + 1))
  done
  fm_err "Timed out waiting for checkpoint-receiver /readyz (HTTP 200)."
  return 1
}

fm_ensure_stack_up() {
  local compose_file="$1"
  if ! fm_stack_running "${compose_file}"; then
    fm_step "Starting Compose stack (${compose_file})"
    fm_compose "${compose_file}" up --build -d
  fi
  fm_wait_receiver_ready "${compose_file}" 40
}

fm_wait_cursor() {
  local compose_file="$1"
  local stream="$2"
  local expected_status="$3"
  local min_version="$4"
  local attempts="${5:-30}"
  fm_run_lab "${compose_file}" python /app/lab_helper.py wait-cursor \
    --receiver-url http://checkpoint-receiver:8000 \
    --app-id "${PRODUCER_APP_ID:-playground-producer}" \
    --ledger-id "${PRODUCER_LEDGER_ID:-demo_ledger}" \
    --stream "${stream}" \
    --status "${expected_status}" \
    --min-version "${min_version}" \
    --timeout "${attempts}"
}
