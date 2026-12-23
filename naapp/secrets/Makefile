.PHONY: test check-shards lint e2e graph-rehearsal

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
