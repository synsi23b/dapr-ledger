FROM python:3.14-slim

ARG DAPR_LEDGER_SPEC=dapr-ledger==0.1.0

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Install the published dapr-ledger package from PyPI, then the local ledger-cli tool.
RUN pip install --no-cache-dir "${DAPR_LEDGER_SPEC}"

COPY tools/ledger-cli ./tools/ledger-cli
RUN pip install --no-cache-dir --no-deps ./tools/ledger-cli

COPY playground/init_keys.py playground/producer.py ./

RUN groupadd --system --gid 65532 nonroot \
    && useradd --system --uid 65532 --gid 65532 --no-create-home nonroot \
    && mkdir -p /data/keys /data/public-keys /data/config /data/checkpoint-store \
    && chown -R 65532:65532 /app /data

USER 65532:65532

CMD ["python", "/app/producer.py"]
