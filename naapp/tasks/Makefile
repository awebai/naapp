.PHONY: test lint e2e \
	prod-status prod-deploy prod-wait prod-verify prod-rollback \
	prod-suspend prod-resume prod-job

PROD_CONFIG ?= ops/render-production.json

test:
	uv run pytest -q -m "not e2e"

e2e:
	TASKS_E2E=1 uv run pytest -q -m e2e tests/test_e2e.py

lint:
	uv run ruff check .
	uv run mypy src

# Production Render operations are Make-only and run the shared aweb_naapp.ops tool
# against ops/render-production.json. status and verify only read; deploy,
# rollback, suspend, resume and job need APPLY=1 and CONFIRM_SERVICE_ID. job runs
# only a job listed in ops/one-off-jobs.json. Inputs come from the environment:
# PROD_COMMIT, PROD_DEPLOY_ID, ROLLBACK_DEPLOY_ID, ROLLBACK_COMMIT,
# CURRENT_DEPLOY_ID, CURRENT_COMMIT, JOB_NAME, JOB_ARGS (slot=value pairs),
# ALLOW_SUSPENDED=1 (prod-rollback on a suspended service, observed and read back),
# RENDER_ENV_FILE. An image-backed service (its config names an image_repository)
# names each image by digest beside its source commit: PROD_IMAGE_DIGEST,
# ROLLBACK_IMAGE_DIGEST, CURRENT_IMAGE_DIGEST; prod-deploy waits for it itself.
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

prod-suspend:
	uv run python -m aweb_naapp.ops --config $(PROD_CONFIG) suspend

prod-resume:
	uv run python -m aweb_naapp.ops --config $(PROD_CONFIG) resume

prod-job:
	uv run python -m aweb_naapp.ops --config $(PROD_CONFIG) job --jobs-file ops/one-off-jobs.json
