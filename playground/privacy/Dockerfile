FROM python:3.14-slim

ARG DAPR_LEDGER_SPEC="/tmp/dapr-ledger-src[postgres]"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE /tmp/dapr-ledger-src/
COPY src /tmp/dapr-ledger-src/src
RUN pip install --no-cache-dir "${DAPR_LEDGER_SPEC}" \
    && rm -rf /tmp/dapr-ledger-src

COPY playground/privacy/init_privacy.py playground/privacy/demo.py ./

RUN groupadd --system --gid 65532 nonroot \
    && useradd --system --uid 65532 --gid 65532 --no-create-home nonroot \
    && mkdir -p /data/keys /data/public-keys /data/config /data/checkpoint-store \
    && chmod -R a+rX,go-w /app \
    && chown -R 65532:65532 /data

USER 65532:65532

ENTRYPOINT ["python", "/app/demo.py"]
CMD ["--help"]
