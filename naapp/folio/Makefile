.PHONY: test test-server lint compile run e2e api-serve api-stop \
	prod-status prod-deploy prod-wait prod-verify prod-rollback

API_PORT ?= 8765
export NAAPP_E2E_PROJECT ?= folio-e2e
PROD_CONFIG ?= ops/render-production.json
# The dev server reads a local .env when one exists, and otherwise the
# committed .env.example, so `make run` works in a fresh clone. A variable
# already in the environment wins over either file. Folio itself reads no
# .env file.
LOCAL_ENV_FILE := --env-file $(if $(wildcard .env),.env,.env.example)

test:
	uv run pytest -q -m "not e2e"

test-server:
	uv run pytest -q

lint:
	uv run ruff check .
	uv run mypy src

# The tests start and remove their own lane (docker-compose.e2e.yml). The lane's
# machines run the aw release at NAAPP_AW_BINARY.
e2e:
	FOLIO_E2E=1 uv run pytest -q -m e2e

compile:
	uv run python -m compileall -q src tests

run:
	uv run $(LOCAL_ENV_FILE) python -m uvicorn folio.api:app --host 127.0.0.1 --port $(API_PORT) --reload

api-serve:
	@[ ! -f .api.pid ] || { echo "api server already running (pid $$(cat .api.pid)); make api-stop first"; exit 1; }
	@nohup uv run $(LOCAL_ENV_FILE) python -m uvicorn folio.api:app --host 127.0.0.1 --port $(API_PORT) > .api.log 2>&1 & echo $$! > .api.pid
	@echo "api serving at http://127.0.0.1:$(API_PORT)/ (pid $$(cat .api.pid))"

api-stop:
	@[ -f .api.pid ] && { kill $$(cat .api.pid) 2>/dev/null || true; rm -f .api.pid; echo "api server stopped"; } || echo "api server not running"

# Production Render operations are Make-only and run the shared aweb_naapp.ops tool
# against ops/render-production.json. status and verify only read; deploy and
# rollback need APPLY=1 and CONFIRM_SERVICE_ID. Inputs come from the environment:
# PROD_COMMIT, PROD_DEPLOY_ID, ROLLBACK_DEPLOY_ID, ROLLBACK_COMMIT,
# CURRENT_DEPLOY_ID, CURRENT_COMMIT, RENDER_ENV_FILE.
prod-status:
	uv run python -m aweb_naapp.ops --config $(PROD_CONFIG) status

prod-deploy:
	uv run python -m aweb_naapp.ops --config $(PROD_CONFIG) deploy --repo-root ../..

prod-wait:
	uv run python -m aweb_naapp.ops --config $(PROD_CONFIG) wait

prod-verify:
	uv run python -m aweb_naapp.ops --config $(PROD_CONFIG) verify

prod-rollback:
	uv run python -m aweb_naapp.ops --config $(PROD_CONFIG) rollback
