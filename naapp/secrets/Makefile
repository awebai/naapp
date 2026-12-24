.PHONY: test check-shards lint e2e graph-rehearsal \
	prod-status prod-deploy prod-wait prod-verify prod-rollback \
	prod-suspend prod-resume prod-job

PROD_CONFIG ?= ops/render-production.json

SECRETS_UNIT = pytest -q -m "not e2e"

test:
	$(if $(AWEB_SECRETS_SHARD_SERVICES),python3 ../../scripts/secrets_shards.py -- uv run --no-sync,uv run) $(SECRETS_UNIT)

check-shards:
	python3 ../../scripts/secrets_shards.py --check -- uv run --frozen --no-sync $(SECRETS_UNIT)

# The H owner-acts journey: the real aw against AWID, aweb and this app's
# production image, with the holder's human key in a real Secret Service.
# It starts Docker containers, so it runs only in an assigned slot.
e2e:
	SECRETS_E2E=1 uv run pytest -q -m e2e tests/test_e2e_owner_acts.py

graph-rehearsal:
	test -x "$$NAAPP_AW_BINARY"
	uv run --no-sync pytest -q -m e2e tests/test_graph_mailbox_rehearsal.py

# Static checks, and the collection-only check that every test module is in
# exactly one shard of ../../candidate-gate/secrets-shards.json.
lint:
	uv run ruff check .
	uv run mypy src e2e
	$(MAKE) check-shards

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
