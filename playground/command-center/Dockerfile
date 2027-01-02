FROM python:3.14-slim

ARG DAPR_LEDGER_SPEC="/tmp/dapr-ledger-src[azure,fastapi,mongo]"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE /tmp/dapr-ledger-src/
COPY src /tmp/dapr-ledger-src/src
RUN pip install --no-cache-dir "${DAPR_LEDGER_SPEC}" \
    && rm -rf /tmp/dapr-ledger-src

COPY playground/command-center/ops-config.json \
     playground/command-center/producer.py \
     playground/command-center/demo.py \
     ./command-center/

RUN groupadd --system --gid 65532 nonroot \
    && useradd --system --uid 65532 --gid 65532 --no-create-home nonroot \
    && chmod -R a+rX,go-w /app

USER 65532:65532

CMD ["dapr-ledger-ops"]
