#!/usr/bin/env bash
# Run unit tests, SLOC checks, Ruff (lint/format/Bandit SAST), pip-audit,
# hardened container smoke tests, and Trivy scans locally using Docker.
#
# Usage:
#   ./scripts/check.sh                # Run all checks
#   ./scripts/check.sh tests lint     # Run selected checks
#   ./scripts/check.sh --help         # Show available targets

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

TEST_IMAGE="${TEST_IMAGE:-dapr-ledger-test}"
APP_IMAGE="${APP_IMAGE:-dapr-ledger-checkpoint}"
TRIVY_IMAGE="${TRIVY_IMAGE:-ghcr.io/aquasecurity/trivy:0.77.0}"
TEST_IMAGE_BUILT=0

usage() {
  cat <<'EOF'
Usage: ./scripts/check.sh [target ...]

Targets (default: all):
  tests      Run unit tests and SLOC budget checks in Docker
  lint       Run Ruff lint (incl. Bandit S rules) and format checks
  audit      Run pip-audit against installed dependencies
  container  Build hardened distroless image, verify invariants/smoke test, and run Trivy
  all        Run all of the above
EOF
}

ensure_test_image() {
  if [ "${TEST_IMAGE_BUILT}" -eq 0 ]; then
    echo "==> Building ${TEST_IMAGE} (Dockerfile.test)"
    docker build -f Dockerfile.test -t "${TEST_IMAGE}" .
    TEST_IMAGE_BUILT=1
  fi
}

run_tests() {
  ensure_test_image
  echo "==> Running unit tests & SLOC budgets"
  docker run --rm "${TEST_IMAGE}"
}

run_lint() {
  ensure_test_image
  echo "==> Running Ruff lint (including Bandit SAST) & format checks"
  docker run --rm "${TEST_IMAGE}" ruff check src tests
  docker run --rm "${TEST_IMAGE}" ruff format --check src tests
}

run_audit() {
  ensure_test_image
  echo "==> Running pip-audit dependency CVE scan"
  docker run --rm "${TEST_IMAGE}" pip-audit --skip-editable --progress-spinner off
}

run_container() {
  echo "==> Building hardened reference consumer image (${APP_IMAGE})"
  docker build -t "${APP_IMAGE}" .

  echo "==> Verifying distroless container hardening invariants"
  if docker run --rm --entrypoint /bin/sh "${APP_IMAGE}" -c 'exit 0' 2>/dev/null; then
    echo "ERROR: shell must not exist in distroless runtime image" >&2
    exit 1
  fi
  docker run --rm --entrypoint /app/.venv/bin/python "${APP_IMAGE}" -c "
import importlib.metadata, os, pathlib, shutil, ssl
assert os.getuid() == 65532 and os.getgid() == 65532, (os.getuid(), os.getgid())
assert shutil.which('pip') is None and shutil.which('uv') is None and shutil.which('sh') is None
dists = {d.metadata['Name'].lower() for d in importlib.metadata.distributions()}
for forbidden in ('pip', 'setuptools', 'wheel', 'hatchling', 'pymongo', 'ruff', 'uvloop', 'pyyaml', 'websockets', 'watchfiles', 'python-dotenv', 'httptools'):
    assert forbidden not in dists, f'unexpected dist: {forbidden}'
assert ssl.create_default_context().cert_store_stats()['x509_ca'] > 50
for p in ('/app/.venv/.write_probe', '/python/.write_probe'):
    try:
        pathlib.Path(p).write_text('x')
        raise AssertionError(f'should not be writable: {p}')
    except PermissionError:
        pass
print('Container hardening invariants OK')
"

  echo "==> Verifying fail-closed startup & read-only runtime smoke test"
  if docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true "${APP_IMAGE}" 2>/dev/null; then
    echo "ERROR: container must fail closed without production config" >&2
    exit 1
  fi

  local tmpdir cid
  tmpdir="$(mktemp -d)"
  cid=""
  cleanup_smoke() {
    [ -n "${cid}" ] && docker rm -f "${cid}" >/dev/null 2>&1 || true
    rm -rf "${tmpdir}"
  }
  trap cleanup_smoke RETURN
  chmod 0777 "${tmpdir}"

  cid="$(docker run -d \
    --read-only \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -v "${tmpdir}:/data/checkpoint-store" \
    -e CHECKPOINT_STORAGE_BACKEND=file \
    -e AUTH_MODE=easyauth \
    -e APP_API_TOKEN=local-check-token \
    -e LOG_FORMAT=json \
    -e 'ALLOWLIST_JSON={"apps":{"app1":{"key_ids":["kid-1"]}}}' \
    "${APP_IMAGE}")"

  docker exec "${cid}" /app/.venv/bin/python -c "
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
print('Live hardened smoke test OK')
"

  echo "==> Running Trivy config scan"
  docker run --rm \
    -v "${REPO_ROOT}:/repo:ro" \
    "${TRIVY_IMAGE}" config \
    --severity HIGH,CRITICAL \
    --exit-code 1 \
    /repo

  echo "==> Running Trivy image vulnerability scan"
  docker run --rm \
    -v /var/run/docker.sock:/var/run/docker.sock \
    "${TRIVY_IMAGE}" image \
    --severity HIGH,CRITICAL \
    --ignore-unfixed \
    --exit-code 1 \
    "${APP_IMAGE}"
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
    audit)
      run_audit
      ;;
    container)
      run_container
      ;;
    all)
      run_tests
      run_lint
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
