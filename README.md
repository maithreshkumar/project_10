# Qrypta

Qrypta is an enterprise cryptographic discovery and post-quantum migration-analysis platform. It is intentionally deterministic: core detection, risk classification, and recommendations do not use an LLM.

This repository contains a production-oriented vertical slice of the finalized architecture:

- React 19 + TypeScript on Vite/Vinext for the responsive security workspace
- FastAPI, Pydantic, SQLAlchemy 2, Alembic, and MySQL for the modular monolith
- Celery and Redis for isolated scanner queues and real progress state
- private MinIO artifact storage
- Python AST crypto-API discovery with import-alias resolution and exact evidence
- structured configuration and dependency-manifest discovery
- fail-closed archive extraction with traversal, link, count, expansion, and compression-ratio controls
- purpose-aware quantum risk, Mosca XYZ, HNDL, migration-priority scoring, and a migration DAG
- tenant-scoped resource queries and JWT-based authorization
- CLI and API entry points

## Start the complete local application

Docker Desktop must be installed and running. Copy the example environment once and replace every placeholder password:

```powershell
Copy-Item .env.example .env
docker compose up --build -d
npm run dev
```

After source updates, run `docker compose up --build -d` again so the API and database migrations are refreshed.

For faster day-to-day use without the development compiler, build and run the frontend in production mode:

```powershell
npm run build
npm run start
```

Open:

- Application: `http://localhost:3000`
- FastAPI documentation: `http://localhost:8000/docs`
- MinIO console: `http://localhost:9001`

The MinIO username is `qrypta`; its password is the `MINIO_PASSWORD` value in `.env`.

## Run only the interface

```powershell
npm run dev
```

Open `http://localhost:3000`.

## Run backend tests

```powershell
cd backend
python -m pytest -q
```

## Run the backend services

Copy `.env.example` to `.env`, replace every value, and then:

```powershell
docker compose up --build
```

The API listens on `http://localhost:8000`, and MinIO publishes its API and console on ports 9000 and 9001. Buckets remain private; artifacts are addressed by immutable object key and processed in per-scan temporary workspaces. Uploaded code and binaries are parsed, never executed.

## CLI

From an installed backend environment:

```powershell
qrypta path\to\repository
```

The CLI prints normalized occurrences, evidence, purpose-aware risk, recommendations, and parser errors as JSON. Parser errors are explicit and must not be interpreted as a clean scan.

## Repository map

```text
app/                       React security workspace
backend/qrypta/api/        Tenant-scoped REST and SSE API
backend/qrypta/discovery/  Deterministic discovery adapters
backend/qrypta/ingestion/  Hostile-artifact safety boundaries
backend/qrypta/intelligence/ Versioned knowledge and risk engine
backend/qrypta/migration/  Evidence-driven migration DAG
backend/qrypta/worker.py   Celery scan orchestration
backend/tests/             Security and semantic correctness tests
docs/IMPLEMENTATION_MAP.md Scope and next slices
```

The current implementation is a secure foundation, not a claim that every finalized Group 1–10 capability is already production complete. The remaining work is tracked explicitly in the implementation map.
