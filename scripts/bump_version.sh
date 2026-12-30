#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

usage() {
  cat <<'EOF'
Usage: ./scripts/bump_version.sh <new-version>

Bumps the repository version across all tracked version files (FILES) using
the current version in pyproject.toml. Fails if any listed file is missing,
does not contain the current version, or if any other tracked file not
matched by EXCLUDES contains the current version.
EOF
}

if [ "$#" -ne 1 ]; then
  usage >&2
  exit 2
fi

case "$1" in
  -h|--help)
    usage
    exit 0
    ;;
esac

NEW_VERSION="$1"
if ! [[ "${NEW_VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+((a|b|rc)[0-9]+)?(\.post[0-9]+)?(\.dev[0-9]+)?$ ]]; then
  echo "ERROR: invalid version format: ${NEW_VERSION} (expected e.g. 0.4.0)" >&2
  exit 2
fi

FILES=(
  "pyproject.toml"
  "src/dapr_ledger/version.py"
  "tools/ledger-cli/pyproject.toml"
  "tools/ledger-cli/ledger_cli/__init__.py"
  "README.md"
  "playground/README.md"
  "playground/benchmark/bare_append.py"
)

# Paths or git exclude pathspecs ignored when scanning for untracked references
# to OLD_VERSION (e.g. historical docs, tests, security reviews, and this script).
# Plain paths without a git exclude prefix (":!" or ":(exclude...") are
# automatically prefixed with ":!" before passing to git grep.
EXCLUDES=(
  ":!scripts/bump_version.sh"
  ":!CHANGELOG.md"
  ":!NICE_TO_HAVE.md"
  ":!tests/"
  ":!tools/ledger-cli/tests/"
  ":!sec_reviews/"
  ":!docs/adr/"
  ":!docs/benchmark-results.md"
)

missing=0
for f in "${FILES[@]}"; do
  if [ ! -f "${f}" ]; then
    echo "ERROR: missing file: ${f}" >&2
    missing=1
  fi
done
if [ "${missing}" -ne 0 ]; then
  exit 1
fi

OLD_VERSION="$(sed -nE 's/^version = "([^"]+)"$/\1/p' pyproject.toml | head -n 1)"
if [ -z "${OLD_VERSION}" ]; then
  echo "ERROR: could not read current version from pyproject.toml" >&2
  exit 1
fi

if [ "${OLD_VERSION}" = "${NEW_VERSION}" ]; then
  echo "ERROR: repository is already at version ${NEW_VERSION}" >&2
  exit 1
fi

OLD_REGEX="${OLD_VERSION//./\\.}"

missing_match=0
for f in "${FILES[@]}"; do
  if ! grep -qE -- "(^|[^0-9.])${OLD_REGEX}([^0-9A-Za-z.-]|$)" "${f}"; then
    echo "ERROR: expected previous version ${OLD_VERSION} not found in ${f}" >&2
    missing_match=1
  fi
done
if [ "${missing_match}" -ne 0 ]; then
  exit 1
fi

is_known_file() {
  local target="$1"
  local f
  for f in "${FILES[@]}"; do
    if [ "${f}" = "${target}" ]; then
      return 0
    fi
  done
  return 1
}

exclude_args=()
for ex in "${EXCLUDES[@]+"${EXCLUDES[@]}"}"; do
  case "${ex}" in
    ":!"*|":(exclude"*|":("*exclude*)
      exclude_args+=("${ex}")
      ;;
    *)
      exclude_args+=(":!${ex}")
      ;;
  esac
done

extra_files=()
while IFS= read -r matched; do
  [ -n "${matched}" ] || continue
  if ! is_known_file "${matched}"; then
    extra_files+=("${matched}")
  fi
done < <(git grep -lE -- "(^|[^0-9.])${OLD_REGEX}([^0-9A-Za-z.-]|$)" -- . "${exclude_args[@]+"${exclude_args[@]}"}" || true)

if [ "${#extra_files[@]}" -gt 0 ]; then
  echo "ERROR: extra file(s) match previous version ${OLD_VERSION}:" >&2
  for ef in "${extra_files[@]}"; do
    echo "  ${ef}" >&2
  done
  echo "Update FILES (to bump) or EXCLUDES (to ignore) in scripts/bump_version.sh." >&2
  exit 1
fi

TMP_FILE=""
cleanup() {
  if [ -n "${TMP_FILE}" ] && [ -f "${TMP_FILE}" ]; then
    rm -f "${TMP_FILE}"
  fi
}
trap cleanup EXIT

TMP_FILE="$(mktemp)"
for f in "${FILES[@]}"; do
  sed -E "s/(^|[^0-9.])${OLD_REGEX}([^0-9A-Za-z.-]|$)/\\1${NEW_VERSION}\\2/g" "${f}" \
    | sed -E "s/(^|[^0-9.])${OLD_REGEX}([^0-9A-Za-z.-]|$)/\\1${NEW_VERSION}\\2/g" > "${TMP_FILE}"
  cat "${TMP_FILE}" > "${f}"
done

echo "Bumped version: ${OLD_VERSION} -> ${NEW_VERSION} (${#FILES[@]} files updated)"
