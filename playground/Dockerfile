FROM python:3.14-slim

ARG DAPR_LEDGER_SPEC=/tmp/dapr-ledger-src

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install dapr-ledger (local checkout by default, or PyPI spec via DAPR_LEDGER_SPEC),
# then the local ledger-cli tool.
COPY pyproject.toml README.md LICENSE /tmp/dapr-ledger-src/
COPY src /tmp/dapr-ledger-src/src
COPY tools/ledger-cli /tmp/ledger-cli-src
RUN pip install --no-cache-dir "${DAPR_LEDGER_SPEC}" \
    && pip install --no-cache-dir --no-deps /tmp/ledger-cli-src \
    && rm -rf /tmp/dapr-ledger-src /tmp/ledger-cli-src

COPY playground/init_keys.py playground/basic/producer.py ./

RUN groupadd --system --gid 65532 nonroot \
    && useradd --system --uid 65532 --gid 65532 --no-create-home nonroot \
    && mkdir -p /data/keys /data/public-keys /data/config /data/checkpoint-store \
    && chmod -R a+rX,go-w /app \
    && chown -R 65532:65532 /data

USER 65532:65532

CMD ["python", "/app/producer.py"]
