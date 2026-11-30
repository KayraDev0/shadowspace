.PHONY: up dev worker migrate test perf lint fmt types report-check tier2-demo tier2-demo-clean

# Full stack in Docker (same as the README quick start).
up:
	docker compose up -d --build

migrate:
	cd backend && uv run alembic upgrade head

# Run exactly one worker: on startup it restarts every unfinished investigation.
worker:
	cd backend && uv run arq app.worker.WorkerSettings

# Local development against locally running PostgreSQL and Redis (no Docker needed).
# Applies migrations, then starts the API, the worker and the frontend. Ctrl+C stops all of
# them and their child processes. Refuses to start while another worker is running.
dev:
	@bash scripts/dev.sh

test:
	cd backend && uv run pytest -q --tb=short
	cd frontend && npm run test

# Wall-clock performance checks; left out of `make test` because timing depends on the machine.
perf:
	cd backend && uv run pytest -q --tb=short -m perf -s

lint:
	cd backend && uv run ruff check . && uv run ruff format --check . && uv run mypy app
	cd frontend && npm run lint && npm run typecheck

fmt:
	cd backend && uv run ruff check . --fix && uv run ruff format .
	cd frontend && npm run format

# Generate frontend API types from the backend OpenAPI schema.
types:
	cd frontend && npm run gen:api

# Optional: print a report to PDF with headless Chromium and check the A4 layout (needs make dev).
# make report-check [ID=<investigation uuid>] [REPORT_LANG=tr|en]
report-check:
	@bash scripts/report-check.sh "$(ID)" "$(or $(REPORT_LANG),tr)"

# Optional: Tier 2 (ownership check, brute-force, permutations, AXFR) end to end against two
# local fake nameservers on 127.0.0.1. Needs no database and contacts nothing else.
# SAVE=1 also writes a Tier 1 and a Tier 2 scan of demo.shadowspace.test to the development
# database (marked DEMO; needs `make migrate`), to look at in the UI. Still nothing leaves 127.0.0.1.
tier2-demo:
	cd backend && uv run python -m tests.tier2_demo $(if $(SAVE),--save,)

# Deletes the demo scans written by `make tier2-demo SAVE=1`.
tier2-demo-clean:
	cd backend && uv run python -m tests.tier2_demo --clean
