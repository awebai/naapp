.PHONY: test lint \
	prod-status prod-deploy prod-wait prod-verify prod-rollback \
	prod-suspend prod-resume prod-job

PROD_CONFIG ?= ops/render-production.json

test:
	uv run pytest -q

lint:
	uv run ruff check .
	uv run mypy src

# Production Render operations, as Tasks has them: Make-only, running the shared
# aweb_naapp.ops tool against ops/render-production.json. The service is
# image-backed: each deploy names the released image by digest beside its source
# commit (PROD_IMAGE_DIGEST and PROD_COMMIT, and the live deploy's
# ROLLBACK_DEPLOY_ID, ROLLBACK_IMAGE_DIGEST and ROLLBACK_COMMIT;
# docs/render-image-backed.md), and prod-wait and prod-resume refuse. The
# manifest names no service until the operator fills in service_id and
# origin_url at the first deploy (deploy/HOSTED.md); every target refuses until
# then. status and verify only read; deploy, rollback, suspend and job need
# APPLY=1 and CONFIRM_SERVICE_ID. job runs only a job listed in
# ops/one-off-jobs.json, and there is none.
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
