#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"

TEARDOWN=0
for arg in "$@"; do
  case "${arg}" in
    --down)
      TEARDOWN=1
      ;;
    -h|--help)
      cat <<'EOF'
Usage: ./run_demo.sh [--down] [--help]

Starts the dapr-ledger-privacy Compose stack, waits for checkpoint-receiver
/readyz, and runs the 7-step crypto-shredding walkthrough.

Options:
  --down   Tear down containers and named volumes after the walkthrough finishes.
  --help   Show this help message and exit.
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: ${arg}" >&2
      exit 2
      ;;
  esac
done

detect_compose() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    echo "docker compose"
    return 0
  fi
  if command -v podman >/dev/null 2>&1 && podman compose version >/dev/null 2>&1; then
    echo "podman compose"
    return 0
  fi
  echo "ERROR: neither 'docker compose' nor 'podman compose' was found." >&2
  return 1
}

read -r -a COMPOSE_CMD <<< "$(detect_compose)"
RECEIVER_PORT="${PRIVACY_RECEIVER_PORT:-8150}"
MONGO_PORT="${PRIVACY_MONGO_PORT:-27019}"
MONGO_DB="${PRIVACY_MONGO_DB:-dapr_ledger}"

cleanup() {
  if [ "${TEARDOWN}" -eq 1 ]; then
    echo "==> Tearing down dapr-ledger-privacy stack and volumes..."
    "${COMPOSE_CMD[@]}" down -v
  fi
}
trap cleanup EXIT

echo "==> Starting dapr-ledger-privacy stack..."
"${COMPOSE_CMD[@]}" up --build -d

echo "==> Waiting for checkpoint-receiver http://127.0.0.1:${RECEIVER_PORT}/readyz ..."
ready=0
for _ in $(seq 1 60); do
  if curl -sf --noproxy '*' "http://127.0.0.1:${RECEIVER_PORT}/readyz" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [ "${ready}" -ne 1 ]; then
  echo "ERROR: checkpoint-receiver did not become ready in time." >&2
  "${COMPOSE_CMD[@]}" logs checkpoint-receiver init-keys
  exit 1
fi

echo "==> Waiting briefly for Dapr subscription registration..."
sleep 2

echo "==> Running 7-step crypto-shredding walkthrough..."
"${COMPOSE_CMD[@]}" run --rm demo walkthrough

cat <<EOF

==> Walkthrough complete!
Dashboard: http://127.0.0.1:${RECEIVER_PORT}/dashboard
  (Click Auth -> Dev Headers, e.g. X-Actor: dev)

Next commands to try:
  ${COMPOSE_CMD[*]} run --rm demo inspect-raw
  ${COMPOSE_CMD[*]} run --rm demo list-streams --ledger user_profiles
  ${COMPOSE_CMD[*]} run --rm demo verify-worm
  ${COMPOSE_CMD[*]} run --rm demo test-append-only
  ${COMPOSE_CMD[*]} exec mongo mongosh -u "${PRIVACY_MONGO_ADMIN_USER:-root}" -p "${PRIVACY_MONGO_ADMIN_PASSWORD:-privacy-admin-pass}" \\
    --authenticationDatabase admin --quiet "${MONGO_DB}" \\
    --eval "printjson(db.user_profiles.find().sort({sk:1,v:1}).toArray()); printjson(db.dapr_ledger_subjects.find().toArray())"
  ${COMPOSE_CMD[*]} down -v
EOF
