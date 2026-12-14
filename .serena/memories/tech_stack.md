# Tech Stack

- Language: Python `>=3.11` (CI matrix tests 3.11, 3.12, 3.13, 3.14; Dockerfiles and CI lint/security/coverage pin Python `3.14`).
- Build backend: `hatchling>=1.25.0` (both root `dapr-ledger` and `tools/ledger-cli`).
- Base dependencies: `cryptography>=44.0.0`, `httpx2>=2.18.1`, `pydantic>=2.10.4`.
- Optional extras in root `pyproject.toml`:
  - `mongo`: `pymongo>=4.13.0` (`AsyncMongoClient`)
  - `postgres`: `psycopg[binary]>=3.2.0`, `psycopg-pool>=3.2.0`
  - `azure`: `aiohttp>=3.11.0`, `azure-identity>=1.19.0`, `azure-keyvault-keys>=4.10.0`, `azure-storage-blob>=12.24.0`
  - `fastapi`: `fastapi>=0.115.6`, `pyjwt[crypto]>=2.10.1`, `uvicorn>=0.34.0`
  - `dev`: `coverage>=7.6.0`, `pip-audit>=2.9.0`, `ruff>=0.9.0`
  - `all`: `mongo,azure,fastapi,postgres`
- Test runner: stdlib `unittest` (no pytest).
- Linter/formatter/SAST: `ruff` (includes `S` / Bandit rules).
- Security scanning: `pip-audit` (Python CVEs) and Trivy (`ghcr.io/aquasecurity/trivy:0.77.0`) for IaC config and container image scans.
- Container build: `uv` (`ghcr.io/astral-sh/uv:0.13.15-trixie-slim`) builder stage into `gcr.io/distroless/cc-debian13:nonroot` runtime image (`Dockerfile`); `python:3.14-slim` for test container (`Dockerfile.test`).
- Dapr sidecars in playground/integration: `daprio/daprd:1.15.4` with Redis (`redis:7.4-alpine`), PostgreSQL, and MongoDB 8.