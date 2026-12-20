FROM daprio/daprd:1.15.4 AS daprd

FROM python:3.14-slim

ARG DAPR_LEDGER_SPEC="/tmp/dapr-ledger-src[azure]"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY --from=daprd /daprd /usr/local/bin/daprd

COPY pyproject.toml README.md LICENSE /tmp/dapr-ledger-src/
COPY src /tmp/dapr-ledger-src/src
COPY tools/ledger-cli /tmp/ledger-cli-src
RUN pip install --no-cache-dir "${DAPR_LEDGER_SPEC}" \
    && pip install --no-cache-dir --no-deps /tmp/ledger-cli-src \
    && rm -rf /tmp/dapr-ledger-src /tmp/ledger-cli-src

COPY playground/loadtest_dapr_store_bg_batch/*.py ./loadtest/

RUN groupadd --system --gid 65532 nonroot \
    && useradd --system --uid 65532 --gid 65532 --no-create-home nonroot \
    && mkdir -p /data/certs /data/config /data/results \
    && chmod -R a+rX,go-w /app \
    && chown -R 65532:65532 /data

USER 65532:65532

CMD ["python", "/app/loadtest/coordinator.py"]
