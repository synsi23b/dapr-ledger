#!/usr/bin/env bash
# Run unit tests, SLOC checks, Ruff (lint/format/Bandit SAST), mypy type checks, pip-audit,
# hardened container smoke tests, Trivy scans, and live integration tests
# locally using Docker or Podman.
#
# Usage:
#   ./scripts/check.sh                # Run tests, lint, typecheck, audit, and container checks
#   ./scripts/check.sh tests lint     # Run selected checks
#   ./scripts/check.sh integration    # Run live Playground + daprd/Postgres/MongoDB tests
#   ./scripts/check.sh --help         # Show available targets

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

CHECK_CID=""
CHECK_ARCHIVE=""
cleanup_check_artifacts() {
  if [ -n "${CHECK_CID}" ]; then
    "${CONTAINER_RUNTIME:-docker}" rm -f "${CHECK_CID}" >/dev/null 2>&1 || true
    CHECK_CID=""
  fi
  if [ -n "${CHECK_ARCHIVE}" ]; then
    rm -f "${CHECK_ARCHIVE}"
    CHECK_ARCHIVE=""
  fi
}
trap cleanup_check_artifacts EXIT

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

CONTAINER_RUNTIME="$(detect_container_runtime)"
CONTAINER_PLATFORM="$(detect_native_platform)"
TEST_IMAGE="${TEST_IMAGE:-dapr-ledger-test}"
APP_IMAGE="${APP_IMAGE:-dapr-ledger-checkpoint}"
TRIVY_IMAGE="${TRIVY_IMAGE:-ghcr.io/aquasecurity/trivy:0.77.0}"
TEST_IMAGE_BUILT=0

usage() {
  cat <<'EOF'
Usage: ./scripts/check.sh [target ...]

Targets (default: all):
  tests        Run unit tests (core + ledger-cli), SLOC budgets, and coverage ratchet in container
  lint         Run Ruff lint (incl. Bandit SAST) and format checks
  typecheck    Run mypy static type checks
  audit        Run pip-audit against installed dependencies
  container    Build hardened distroless image, verify invariants/smoke test, and run Trivy
  integration  Run live Playground Compose and daprd + PostgreSQL + MongoDB integration suite
  all          Run tests, lint, typecheck, audit, and container
EOF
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

ensure_test_image() {
  if [ "${TEST_IMAGE_BUILT}" -eq 0 ]; then
    echo "==> Building ${TEST_IMAGE} (Dockerfile.test, ${CONTAINER_PLATFORM}) via ${CONTAINER_RUNTIME}"
    build_native_image "${TEST_IMAGE}" -f Dockerfile.test .
    TEST_IMAGE_BUILT=1
  fi
}

run_tests() {
  ensure_test_image
  echo "==> Running unit tests, SLOC budgets, and coverage ratchet"
  "${CONTAINER_RUNTIME}" run --rm "${TEST_IMAGE}"
}

run_lint() {
  ensure_test_image
  echo "==> Running Ruff lint (including Bandit SAST) & format checks"
  "${CONTAINER_RUNTIME}" run --rm "${TEST_IMAGE}" ruff check src tests tools/ledger-cli playground scripts
  "${CONTAINER_RUNTIME}" run --rm "${TEST_IMAGE}" ruff format --check src tests tools/ledger-cli playground scripts
}

run_typecheck() {
  ensure_test_image
  echo "==> Running mypy static type checks"
  "${CONTAINER_RUNTIME}" run --rm "${TEST_IMAGE}" mypy src/dapr_ledger tools/ledger-cli/ledger_cli
}

run_audit() {
  ensure_test_image
  echo "==> Running pip-audit dependency CVE scan"
  "${CONTAINER_RUNTIME}" run --rm "${TEST_IMAGE}" pip-audit --skip-editable --progress-spinner off
}

run_container() {
  echo "==> Building hardened reference consumer image (${APP_IMAGE}, ${CONTAINER_PLATFORM}) via ${CONTAINER_RUNTIME}"
  build_native_image "${APP_IMAGE}" .

  echo "==> Verifying distroless container hardening invariants"
  if "${CONTAINER_RUNTIME}" run --rm --entrypoint /bin/sh "${APP_IMAGE}" -c 'exit 0' 2>/dev/null; then
    echo "ERROR: shell must not exist in distroless runtime image" >&2
    exit 1
  fi
  "${CONTAINER_RUNTIME}" run --rm --entrypoint /app/.venv/bin/python "${APP_IMAGE}" -c "
import importlib.metadata, importlib.util, os, pathlib, shutil, ssl, httpx2
assert os.getuid() == 65532 and os.getgid() == 65532, (os.getuid(), os.getgid())
assert shutil.which('pip') is None and shutil.which('uv') is None and shutil.which('sh') is None
dists = {d.metadata['Name'].lower() for d in importlib.metadata.distributions()}
for forbidden in ('pip', 'setuptools', 'wheel', 'hatchling', 'pymongo', 'psycopg', 'psycopg-pool', 'ruff', 'mypy', 'uvloop', 'pyyaml', 'websockets', 'watchfiles', 'python-dotenv', 'httptools', 'httpx'):
    assert forbidden not in dists, f'unexpected dist: {forbidden}'
assert 'httpx2' in dists and importlib.util.find_spec('httpx') is None
from dapr_ledger.reference.app import load_dashboard_template
assert '__CSP_NONCE__' in load_dashboard_template()
from dapr_ledger.ops.server import load_ui_template
assert '__CSP_NONCE__' in load_ui_template()
with httpx2.Client() as c:
    assert c is not None
assert ssl.create_default_context().cert_store_stats()['x509_ca'] > 50
for p in ('/app/.venv/.write_probe', '/python/.write_probe'):
    try:
        pathlib.Path(p).write_text('x')
        raise AssertionError(f'should not be writable: {p}')
    except PermissionError:
        pass
print('Container hardening invariants OK')
"

  echo "==> Verifying distroless reconcile entrypoint"
  "${CONTAINER_RUNTIME}" run --rm --entrypoint /app/.venv/bin/dapr-ledger-reconcile "${APP_IMAGE}" --help >/dev/null

  echo "==> Verifying distroless ops entrypoint fails closed without config"
  if "${CONTAINER_RUNTIME}" run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true --entrypoint /app/.venv/bin/dapr-ledger-ops "${APP_IMAGE}" 2>/dev/null; then
    echo "ERROR: dapr-ledger-ops must fail closed without production config" >&2
    exit 1
  fi

  echo "==> Verifying fail-closed startup & read-only runtime smoke test"
  if "${CONTAINER_RUNTIME}" run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true "${APP_IMAGE}" 2>/dev/null; then
    echo "ERROR: container must fail closed without production config" >&2
    exit 1
  fi

  local cache_dir
  CHECK_CID=""
  cache_dir="${HOME}/.cache/dapr-ledger-check"
  mkdir -p "${cache_dir}"
  CHECK_ARCHIVE="${cache_dir}/app-image-$$.tar"

  CHECK_CID="$("${CONTAINER_RUNTIME}" run -d \
    --read-only \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    --tmpfs /data/checkpoint-store:rw,mode=0777 \
    -e CHECKPOINT_STORAGE_BACKEND=file \
    -e AUTH_MODE=easyauth \
    -e APP_API_TOKEN=local-check-token \
    -e DAPR_PUBSUB_NAME=smoke-pubsub \
    -e LEDGER_TOPIC=smoke-ledger-topic \
    -e LOG_FORMAT=json \
    -e 'ALLOWLIST_JSON={"apps":{"app1":{"key_ids":["kid-1"]}}}' \
    "${APP_IMAGE}")"

  "${CONTAINER_RUNTIME}" exec "${CHECK_CID}" /app/.venv/bin/python -c "
import json, time, urllib.error, urllib.request
for _ in range(20):
    try:
        with urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2) as r:
            assert r.status == 200 and json.loads(r.read())['status'] == 'ok'
            break
    except Exception:
        time.sleep(0.5)
else:
    raise SystemExit('server did not become healthy')
try:
    urllib.request.urlopen('http://127.0.0.1:8000/dashboard', timeout=2)
    raise AssertionError('expected 404 when DASHBOARD_ENABLED is unset')
except urllib.error.HTTPError as e:
    assert e.code == 404
try:
    urllib.request.urlopen('http://127.0.0.1:8000/dapr/subscribe', timeout=2)
    raise AssertionError('expected 401 without token')
except urllib.error.HTTPError as e:
    assert e.code == 401
req = urllib.request.Request(
    'http://127.0.0.1:8000/dapr/subscribe',
    headers={'dapr-api-token': 'local-check-token'},
)
with urllib.request.urlopen(req, timeout=2) as r:
    assert r.status == 200
    subs = json.loads(r.read())
    assert subs == [
        {
            'pubsubname': 'smoke-pubsub',
            'topic': 'smoke-ledger-topic',
            'route': '/events/ledger-entries',
        }
    ], subs
print('Live hardened smoke test OK')
"

  echo "==> Running Trivy config scan"
  "${CONTAINER_RUNTIME}" run --rm \
    -v "${REPO_ROOT}:/repo:ro" \
    "${TRIVY_IMAGE}" config \
    --severity HIGH,CRITICAL \
    --exit-code 1 \
    /repo

  echo "==> Running Trivy image vulnerability scan"
  "${CONTAINER_RUNTIME}" save -o "${CHECK_ARCHIVE}" "${APP_IMAGE}"
  "${CONTAINER_RUNTIME}" run --rm \
    -v "${CHECK_ARCHIVE}:/image.tar:ro" \
    "${TRIVY_IMAGE}" image \
    --input /image.tar \
    --severity HIGH,CRITICAL \
    --ignore-unfixed \
    --exit-code 1
  cleanup_check_artifacts
}

run_integration() {
  CONTAINER_RUNTIME="${CONTAINER_RUNTIME}" CONTAINER_PLATFORM="${CONTAINER_PLATFORM}" "${REPO_ROOT}/scripts/integration_test.sh"
}

if [ "$#" -eq 0 ]; then
  set -- all
fi

for target in "$@"; do
  case "${target}" in
    -h|--help)
      usage
      exit 0
      ;;
    tests)
      run_tests
      ;;
    lint)
      run_lint
      ;;
    typecheck)
      run_typecheck
      ;;
    audit)
      run_audit
      ;;
    container)
      run_container
      ;;
    integration)
      run_integration
      ;;
    all)
      run_tests
      run_lint
      run_typecheck
      run_audit
      run_container
      ;;
    *)
      echo "Unknown target: ${target}" >&2
      usage >&2
      exit 2
      ;;
  esac
done

echo "==> All requested checks passed."
