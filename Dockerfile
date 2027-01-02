ARG PYTHON_VERSION=3.14
ARG UV_VERSION=0.13.15
ARG EXTRAS=azure,fastapi

FROM ghcr.io/astral-sh/uv:${UV_VERSION}-trixie-slim AS builder

ARG PYTHON_VERSION
ARG EXTRAS

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_NO_CACHE=1 \
    UV_PYTHON_INSTALL_DIR=/python \
    UV_PYTHON_PREFERENCE=only-managed

WORKDIR /build

RUN uv python install --no-bin "${PYTHON_VERSION}" \
    && uv venv /app/.venv --python "${PYTHON_VERSION}"

# Install only required runtime dependencies first for better layer caching
COPY pyproject.toml ./
RUN set -eu; \
    set --; \
    OLD_IFS=$IFS; \
    IFS=,; \
    for raw_extra in ${EXTRAS}; do \
        extra=$(printf '%s' "${raw_extra}" | tr -d '[:space:]'); \
        [ -n "${extra}" ] && set -- "$@" --extra "${extra}"; \
    done; \
    IFS=$OLD_IFS; \
    uv pip install --python /app/.venv/bin/python -r pyproject.toml "$@"

# Install only the package wheel (non-editable, no build tools left in .venv)
COPY README.md LICENSE ./
COPY src ./src
RUN uv pip install --python /app/.venv/bin/python --no-deps . \
    && uv pip check --python /app/.venv/bin/python

# Strip unused libraries/extensions/CLIs and lock permissions read-only
RUN rm -rf \
        /python/.lock \
        /python/.temp \
        /python/.gitignore \
        /python/cpython-*/include \
        /python/cpython-*/share \
        /python/cpython-*/bin/pip* \
        /python/cpython-*/bin/idle* \
        /python/cpython-*/bin/pydoc* \
        /python/cpython-*/bin/python*-config \
        /python/cpython-*/lib/pkgconfig \
        /python/cpython-*/lib/libpython3* \
        /python/cpython-*/lib/libncurses* \
        /python/cpython-*/lib/tcl* \
        /python/cpython-*/lib/tk* \
        /python/cpython-*/lib/itcl* \
        /python/cpython-*/lib/thread* \
        /python/cpython-*/lib/libtcl* \
        /python/cpython-*/lib/libtk* \
        /python/cpython-*/lib/python*/ensurepip \
        /python/cpython-*/lib/python*/idlelib \
        /python/cpython-*/lib/python*/tkinter \
        /python/cpython-*/lib/python*/turtledemo \
        /python/cpython-*/lib/python*/pydoc_data \
        /python/cpython-*/lib/python*/sqlite3 \
        /python/cpython-*/lib/python*/dbm \
        /python/cpython-*/lib/python*/curses \
        /python/cpython-*/lib/python*/lib-dynload/_sqlite3*.so \
        /python/cpython-*/lib/python*/lib-dynload/_dbm*.so \
        /python/cpython-*/lib/python*/lib-dynload/_curses*.so \
        /python/cpython-*/lib/python*/lib-dynload/_tkinter*.so \
        /python/cpython-*/lib/python*/lib-dynload/_remote_debugging*.so \
        /python/cpython-*/lib/python*/site-packages/pip* \
    && find /app/.venv/bin -maxdepth 1 -mindepth 1 \
        ! -name 'python' ! -name 'python3' ! -name 'python3.*' \
        ! -name 'dapr-ledger-checkpoint' ! -name 'dapr-ledger-reconcile' ! -name 'dapr-ledger-ops' \
        -delete \
    && chmod -R a+rX,go-w /python /app/.venv

FROM gcr.io/distroless/cc-debian13:nonroot

WORKDIR /app

COPY --from=builder /python /python
COPY --from=builder /app/.venv /app/.venv

ENV PATH="/app/.venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONFAULTHANDLER=1 \
    HOST=0.0.0.0 \
    PORT=8000 \
    DAPR_PUBSUB_NAME=pubsub \
    LEDGER_TOPIC=ledger-entries

EXPOSE 8000

USER 65532:65532

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD ["/app/.venv/bin/python", "-c", "import os, urllib.request; urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"8000\")}/health', timeout=2)"]

ENTRYPOINT ["/app/.venv/bin/dapr-ledger-checkpoint"]
