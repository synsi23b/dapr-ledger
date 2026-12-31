#!/usr/bin/env bash
# Live integration tests using Docker or Podman:
#   Phase 1: Full Playground Compose stack (local build) + dapr-ledger-cli normal & attack flows
#   Phase 2: Live daprd + PostgreSQL (state.postgresql v2) + MongoDB 8 backend verification

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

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
  if command -v docker >/dev/null 2>&1; then
    printf 'docker\n'
    return 0
  fi
  echo "ERROR: neither docker nor podman was found in PATH" >&2
  return 1
}

detect_native_platform() {
  if [ -n "${CONTAINER_PLATFORM:-}" ]; then
    printf '%s\n' "${CONTAINER_PLATFORM}"
    return 0
  fi
  local arch
  arch="$(uname -m)"
  case "${arch}" in
    x86_64|amd64)
      printf 'linux/amd64\n'
      ;;
    arm64|aarch64)
      printf 'linux/arm64\n'
      ;;
    *)
      printf 'linux/%s\n' "${arch}"
      ;;
  esac
}

platform_arch() {
  local platform="$1"
  local rest="${platform#*/}"
  printf '%s\n' "${rest%%/*}"
}

build_native_image() {
  local tag="$1"
  shift
  local target_arch
  target_arch="$(platform_arch "${CONTAINER_PLATFORM}")"

  "${CONTAINER_RUNTIME}" build --platform "${CONTAINER_PLATFORM}" -t "${tag}" "$@"

  local built_arch=""
  built_arch="$("${CONTAINER_RUNTIME}" image inspect "${tag}" --format '{{.Architecture}}' 2>/dev/null || true)"
  if [ -n "${built_arch}" ] && [ "${built_arch}" != "${target_arch}" ]; then
    echo "==> ${tag} resolved as ${built_arch} (expected ${target_arch}; stale cross-arch cache) — rebuilding with --pull=always --no-cache"
    "${CONTAINER_RUNTIME}" build --platform "${CONTAINER_PLATFORM}" --pull=always --no-cache -t "${tag}" "$@"
    built_arch="$("${CONTAINER_RUNTIME}" image inspect "${tag}" --format '{{.Architecture}}' 2>/dev/null || true)"
    if [ -n "${built_arch}" ] && [ "${built_arch}" != "${target_arch}" ]; then
      echo "ERROR: ${tag} built as ${built_arch}, expected ${target_arch} (${CONTAINER_PLATFORM})" >&2
      return 1
    fi
  fi
}

CONTAINER_RUNTIME="$(detect_container_runtime)"
CONTAINER_PLATFORM="$(detect_native_platform)"
TEST_IMAGE="${TEST_IMAGE:-dapr-ledger-test}"
COMPOSE_PROJECT="dapr-ledger-it-$$"
COMPOSE_FILE="${REPO_ROOT}/playground/basic/docker-compose.yml"
NET_NAME="dapr-ledger-net-$$"
PG_CONTAINER="dapr-ledger-pg-$$"
MONGO_CONTAINER="dapr-ledger-mongo-$$"
DAPRD_CONTAINER="dapr-ledger-daprd-$$"
CACHE_DIR="${HOME}/.cache/dapr-ledger-check/it-$$"
PHASE1_ACTIVE=0
PHASE2_ACTIVE=0

run_cli_json() {
  "${CONTAINER_RUNTIME}" compose -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" run --rm cli --json "$@"
}

cleanup() {
  local exit_code=$?
  set +e
  if [ "${exit_code}" -ne 0 ]; then
    echo "==> Integration test failed (exit ${exit_code}); dumping recent container logs" >&2
    if [ "${PHASE1_ACTIVE}" -eq 1 ]; then
      "${CONTAINER_RUNTIME}" compose -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" logs --tail=60 >&2 || true
    fi
    if [ "${PHASE2_ACTIVE}" -eq 1 ]; then
      "${CONTAINER_RUNTIME}" logs --tail=60 "${DAPRD_CONTAINER}" >&2 || true
      "${CONTAINER_RUNTIME}" logs --tail=30 "${PG_CONTAINER}" >&2 || true
      "${CONTAINER_RUNTIME}" logs --tail=30 "${MONGO_CONTAINER}" >&2 || true
    fi
  fi
  if [ "${PHASE1_ACTIVE}" -eq 1 ]; then
    "${CONTAINER_RUNTIME}" compose -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  if [ "${PHASE2_ACTIVE}" -eq 1 ]; then
    "${CONTAINER_RUNTIME}" rm -f "${DAPRD_CONTAINER}" "${PG_CONTAINER}" "${MONGO_CONTAINER}" >/dev/null 2>&1 || true
    "${CONTAINER_RUNTIME}" network rm "${NET_NAME}" >/dev/null 2>&1 || true
  fi
  rm -rf "${CACHE_DIR}"
  exit "${exit_code}"
}
trap cleanup EXIT

wait_for_cursor() {
  local stream="$1"
  local expected_status="$2"
  local min_version="$3"
  local attempts="${4:-30}"
  local out
  for _ in $(seq 1 "${attempts}"); do
    if out="$(run_cli_json receiver cursor --stream "${stream}" 2>/dev/null)"; then
      if python3 -c "
import json, sys
d = json.loads(sys.argv[1])
assert d.get('status') == sys.argv[2], d
assert int(d.get('last_version', 0)) >= int(sys.argv[3]), d
" "${out}" "${expected_status}" "${min_version}" 2>/dev/null; then
        return 0
      fi
    fi
    sleep 1
  done
  echo "ERROR: timed out waiting for cursor ${stream} status=${expected_status} last_version>=${min_version}" >&2
  return 1
}

echo "==> [Phase 1/2] Starting live Playground Compose stack (${CONTAINER_RUNTIME})"
PHASE1_ACTIVE=1
export PLAYGROUND_RECEIVER_PORT="${PLAYGROUND_RECEIVER_PORT:-18000}"
export PLAYGROUND_DAPR_PORT="${PLAYGROUND_DAPR_PORT:-13500}"
"${CONTAINER_RUNTIME}" compose -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" down -v --remove-orphans >/dev/null 2>&1 || true
"${CONTAINER_RUNTIME}" compose -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" up --build -d

echo "==> Waiting for playground producer heartbeat & attestation"
ready=0
for _ in $(seq 1 60); do
  if metrics_out="$(run_cli_json receiver metrics 2>/dev/null)" \
    && cursor_out="$(run_cli_json receiver cursor --stream heartbeat 2>/dev/null)"; then
    if python3 -c "
import json, sys
m = json.loads(sys.argv[1])
c = json.loads(sys.argv[2])
assert c.get('status') == 'active', c
assert int(c.get('last_version', 0)) >= 3, c
assert int(m.get('attestations_verified', 0)) >= 1, m
" "${metrics_out}" "${cursor_out}" 2>/dev/null; then
      ready=1
      break
    fi
  fi
  sleep 1
done
if [ "${ready}" -ne 1 ]; then
  echo "ERROR: playground stack did not produce 3 heartbeat checkpoints and 1 attestation in time" >&2
  exit 1
fi

echo "==> Testing normal dapr-ledger-cli operations against live playground"
run_cli_json append --stream orders --payload '{"order_id":101,"amount":42}' >/dev/null
wait_for_cursor orders active 1
read_out="$(run_cli_json read --stream orders)"
verify_out="$(run_cli_json verify --stream orders)"
python3 -c "
import json, sys
r = json.loads(sys.argv[1])
v = json.loads(sys.argv[2])
assert r['entry']['version'] == 1 and r['entry']['payload']['order_id'] == 101, r
assert v['valid'] is True, v
" "${read_out}" "${verify_out}"

echo "==> Testing bad-actor simulations against live playground"
run_cli_json append --stream attack-demo --payload '{"step":1}' >/dev/null
wait_for_cursor attack-demo active 1

run_cli_json attack bad-signature --stream attack-demo >/dev/null
run_cli_json attack tamper-hash --stream attack-demo >/dev/null
run_cli_json attack untrusted-key --stream attack-demo >/dev/null
run_cli_json attack spoof-app --stream attack-demo --target-app evil-app >/dev/null
run_cli_json attack malformed --stream attack-demo --extra-bytes 8192 >/dev/null

# Allow pubsub delivery before inspecting incidents & confirming attack-demo stays active
sleep 2
wait_for_cursor attack-demo active 1
inc_out="$(run_cli_json receiver incidents --limit 20)"
python3 -c "
import json, sys
items = json.loads(sys.argv[1])['items']
reasons = {i['reason'] for i in items}
assert 'signature_invalid' in reasons, reasons
assert 'entry_hash_mismatch' in reasons, reasons
assert any(r.startswith('unauthorized_key_id:') or r == 'unknown_signing_key' for r in reasons), reasons
assert any(r.startswith('unauthorized_app_id:') for r in reasons), reasons
assert any(r.startswith('invalid_event_schema:') for r in reasons), reasons
" "${inc_out}"

run_cli_json attack tamper-storage --stream attack-demo >/dev/null
set +e
run_cli_json verify --stream attack-demo >/dev/null 2>&1
verify_rc=$?
set -e
if [ "${verify_rc}" -ne 2 ]; then
  echo "ERROR: expected exit code 2 from cli verify after tamper-storage, got ${verify_rc}" >&2
  exit 1
fi

run_cli_json append --stream fork-demo --payload '{"ok":true}' >/dev/null
wait_for_cursor fork-demo active 1
run_cli_json attack fork --stream fork-demo >/dev/null
wait_for_cursor fork-demo halted 1

run_cli_json append --stream rollback-demo --payload '{"v":1}' >/dev/null
run_cli_json append --stream rollback-demo --payload '{"v":2}' >/dev/null
wait_for_cursor rollback-demo active 2
sleep 6
run_cli_json attack rollback-storage --stream rollback-demo --to-version 1 --attest >/dev/null
wait_for_cursor rollback-demo halted 2

echo "==> Phase 1 passed; tearing down Playground Compose stack"
"${CONTAINER_RUNTIME}" compose -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" down -v --remove-orphans >/dev/null
PHASE1_ACTIVE=0

echo "==> [Phase 2/2] Starting live PostgreSQL, MongoDB, and daprd (${CONTAINER_RUNTIME})"
PHASE2_ACTIVE=1
build_native_image "${TEST_IMAGE}" -f Dockerfile.test .

mkdir -p "${CACHE_DIR}/components"
cat > "${CACHE_DIR}/components/statestore-pg.yaml" <<'EOF'
apiVersion: dapr.io/v1alpha1
kind: Component
metadata:
  name: statestore
spec:
  type: state.postgresql
  version: v2
  metadata:
    - name: connectionString
      value: "host=dapr-ledger-pg-HOST port=5432 user=postgres password=it-postgres-pass dbname=dapr_ledger sslmode=disable"
    - name: tablePrefix
      value: "dapr_state"
    - name: metadataTableName
      value: "dapr_metadata"
EOF
# Substitute actual container hostname on isolated bridge network
python3 -c "
from pathlib import Path
import sys
p = Path(sys.argv[1])
p.write_text(p.read_text().replace('dapr-ledger-pg-HOST', sys.argv[2]))
" "${CACHE_DIR}/components/statestore-pg.yaml" "${PG_CONTAINER}"

"${CONTAINER_RUNTIME}" network create "${NET_NAME}" >/dev/null

"${CONTAINER_RUNTIME}" run -d \
  --name "${PG_CONTAINER}" \
  --network "${NET_NAME}" \
  -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=it-postgres-pass \
  -e POSTGRES_DB=dapr_ledger \
  postgres:17-alpine >/dev/null

"${CONTAINER_RUNTIME}" run -d \
  --name "${MONGO_CONTAINER}" \
  --network "${NET_NAME}" \
  mongo:8.0 >/dev/null

echo "==> Waiting for PostgreSQL and MongoDB readiness"
pg_ready=0
for _ in $(seq 1 40); do
  if "${CONTAINER_RUNTIME}" exec "${PG_CONTAINER}" pg_isready -U postgres -d dapr_ledger >/dev/null 2>&1; then
    pg_ready=1
    break
  fi
  sleep 1
done
[ "${pg_ready}" -eq 1 ] || { echo "ERROR: PostgreSQL did not become ready" >&2; exit 1; }

mongo_ready=0
for _ in $(seq 1 40); do
  if "${CONTAINER_RUNTIME}" exec -e HOME=/tmp -e XDG_CONFIG_HOME=/tmp -e XDG_DATA_HOME=/tmp "${MONGO_CONTAINER}" mongosh --norc --quiet --eval "db.runCommand({ ping: 1 }).ok" >/dev/null 2>&1; then
    mongo_ready=1
    break
  fi
  sleep 1
done
[ "${mongo_ready}" -eq 1 ] || { echo "ERROR: MongoDB did not become ready" >&2; exit 1; }

"${CONTAINER_RUNTIME}" run -d \
  --name "${DAPRD_CONTAINER}" \
  --network "${NET_NAME}" \
  -e DAPR_API_TOKEN=it-dapr-secret \
  -v "${CACHE_DIR}/components:/components:ro" \
  daprio/daprd:1.15.4 \
  ./daprd \
  --app-id it-app \
  --dapr-http-port 3500 \
  --dapr-listen-addresses 0.0.0.0 \
  --resources-path /components \
  --log-level info >/dev/null

echo "==> Waiting for daprd outbound health endpoint"
"${CONTAINER_RUNTIME}" run --rm \
  --network "${NET_NAME}" \
  -e "DAPR_HTTP_URL=http://${DAPRD_CONTAINER}:3500" \
  "${TEST_IMAGE}" \
  python -c "
import os, time, httpx2
url = os.environ['DAPR_HTTP_URL'] + '/v1.0/healthz/outbound'
for _ in range(40):
    try:
        r = httpx2.get(url, timeout=2.0)
        if 200 <= r.status_code < 300:
            print('daprd ready')
            raise SystemExit(0)
    except Exception:
        pass
    time.sleep(0.5)
raise SystemExit('daprd did not become ready')
"

echo "==> Running live Dapr State (PostgreSQL v2) + MongoDB + PostgresLedgerStorage verification"
"${CONTAINER_RUNTIME}" run --rm \
  --network "${NET_NAME}" \
  -e "DAPR_HTTP_URL=http://${DAPRD_CONTAINER}:3500" \
  -e DAPR_API_TOKEN=it-dapr-secret \
  -e "MONGO_URL=mongodb://${MONGO_CONTAINER}:27017" \
  -e "POSTGRES_URL=postgresql://postgres:it-postgres-pass@${PG_CONTAINER}:5432/dapr_ledger" \
  "${TEST_IMAGE}" \
  python /app/scripts/verify_live_backends.py

echo "==> All live integration tests passed."
