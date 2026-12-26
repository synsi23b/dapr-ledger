FROM python:3.14-slim

ARG DAPR_LEDGER_SPEC="/tmp/dapr-ledger-src[mongo,azure,fastapi]"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE /tmp/dapr-ledger-src/
COPY src /tmp/dapr-ledger-src/src
RUN pip install --no-cache-dir "${DAPR_LEDGER_SPEC}" \
    && rm -rf /tmp/dapr-ledger-src

COPY playground/loadtest_direct_worm/common.py \
     playground/loadtest_direct_worm/writer.py \
     playground/loadtest_direct_worm/dashboard_app.py \
     playground/loadtest_direct_worm/dashboard.html \
     playground/loadtest_direct_worm/check_gaps.py \
     ./loadtest/

RUN groupadd --system --gid 65532 nonroot \
    && useradd --system --uid 65532 --gid 65532 --no-create-home nonroot \
    && chmod -R a+rX,go-w /app

USER 65532:65532

CMD ["python", "/app/loadtest/writer.py"]
