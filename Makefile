# The repository's checks, for any runner: release-checks runs them all, and
# the workflow in .github/workflows/ci.yml calls only these targets. PACKAGES narrows a run to the packages a change
# affects (scripts/affected_packages.py); by default it is every package.

ALL_PACKAGES := naapp-lib naapp/folio naapp/library naapp/logs naapp/secrets naapp/secrets/runner naapp/secrets/values naapp/tasks
PACKAGES ?= $(ALL_PACKAGES)

# The suites run behind the egress guard, which refuses network access beyond
# loopback and the reserved test names.
TEST_EGRESS_RUNNER ?= python3 $(abspath scripts/test-egress/native.py) --

# The AWID release production runs, locked, for the suites that test against
# it; synced before a suite goes offline.
PRODUCTION_AWID_PROJECT := scripts/test-egress/production-awid

# The aw release the e2e journeys run, installed by scripts/install-aw.sh, and
# the aweb release the journeys on the new stack run, by scripts/install-aweb.sh.
AW_DIR ?= $(abspath .tools/bin)

SCRIPT_TESTS := test_affected_packages test_check_migrations test_ci_result test_ci_workflow test_release_files \
	test_served_manifest_digests \
	test_secrets_shards test_shipping test_generate_owner_act_delivery_vector test_naapp_image_users \
	test_naapp_packaged_identity test_naapp_packaged_images

.PHONY: affected sync lint lint-scripts check-migrations test test-scripts production-awid-sync browsers renderer-deps test-renderer image-smoke-folio image-smoke-library image-smoke-tasks image-smoke-secrets image-smoke-logs check-library-dev check-folio-dev aw aweb \
	check-library-aatk check-secrets-shards secrets-aw-tools e2e-folio e2e-library e2e-secrets e2e-tasks rehearse-secrets-graph release-checks \
	release-candidate release-publish

# The packages the change from BASE to HEAD affects, as a JSON list.
affected:
	@test -n "$(BASE)" || { echo "BASE is required" >&2; exit 2; }
	@git diff --name-only "$(BASE)"...HEAD | python3 scripts/affected_packages.py

production-awid-sync:
	uv sync --frozen --project $(PRODUCTION_AWID_PROJECT)

# Installs each package's locked dependencies, for a runner that then goes offline.
sync:
	set -e; for package in $(PACKAGES); do \
		uv sync --frozen --project $$package; \
	done

# UV_FROZEN keeps each run on its committed lock, and a lock the run changed
# fails it.
lint:
	set -e; for package in $(PACKAGES); do \
		echo "=== lint $$package ==="; \
		UV_FROZEN=1 $(MAKE) -C $$package lint; \
		git diff --exit-code -- $$package/uv.lock; \
	done

# What Secrets' tests run with aw, prepared while the network is still allowed:
# the pinned aw release and the lab's human fixture built against it.
SECRETS_AW_TOOLS := $(if $(filter naapp/secrets,$(PACKAGES)),secrets-aw-tools)

secrets-aw-tools: aw
	scripts/build-lab-human-fixture.sh $(AW_DIR)

# JUNIT_DIR, when set, receives one JUnit report per package (per shard for
# Secrets), so two runs can be compared test by test.
# The suites run offline behind the egress guard. AWS_EC2_METADATA_DISABLED
# keeps the AWS SDK from probing a cloud host's metadata service for credentials.
test: production-awid-sync $(SECRETS_AW_TOOLS)
	set -e; for package in $(PACKAGES); do \
		echo "=== test $$package ==="; \
		uv sync --frozen --project $$package; \
		UV_FROZEN=1 UV_OFFLINE=1 PYTHONPYCACHEPREFIX=/tmp/pycache \
			NAAPP_REQUIRE_TEST_DATABASE=1 LIBRARY_REQUIRE_TEST_DATABASE=1 \
			AWS_EC2_METADATA_DISABLED=true \
			NAAPP_AW_BINARY=$(AW_DIR)/aw NAAPP_LAB_HUMAN_FIXTURE=$(AW_DIR)/lab-human-fixture \
			PYTEST_ADDOPTS="$$PYTEST_ADDOPTS $(if $(JUNIT_DIR),--junitxml=$(JUNIT_DIR)/$$(echo $$package | tr / _).xml)" \
			$(TEST_EGRESS_RUNNER) $(MAKE) -C $$package test; \
		git diff --exit-code -- $$package/uv.lock; \
	done

# The repository's own scripts: package selection, manifest digests, shards
# and the test infrastructure, in the runtime's locked environment, which has
# the pytest the shard check runs.
# Pyflakes and syntax errors in the repository's scripts, which no package lints.
lint-scripts:
	uv run --frozen --project naapp-lib ruff check --select F,E9 scripts

# A migration released at Secrets', Logs' or naapp-lib's latest tag never changes.
check-migrations:
	python3 scripts/check_migrations.py

test-scripts:
	cd scripts && uv run --frozen --project ../naapp-lib python -m unittest -q $(SCRIPT_TESTS)
	cd scripts/test-egress && python3 -m unittest -q test_native test_pgdg_key
	cd naapp/ops/egress-echo && python3 -I -m unittest discover -q -s . -p test_echo.py

# The Chromium each package's browser tests drive, through its own lock.
browsers:
	set -e; for package in $(PACKAGES); do \
		if uv run --project $$package --frozen --no-sync python -c 'import playwright' 2>/dev/null; then \
			(cd $$package && uv run --frozen --no-sync playwright install --with-deps --only-shell chromium); \
		fi; \
	done

# The page renderer's npm lock and the Chromium of its own Playwright, which
# naapp-lib's store/renderer browser test and the renderer's tests drive.
renderer-deps:
	npm ci --ignore-scripts --no-audit --no-fund --prefix naapp-lib/renderer
	naapp-lib/renderer/node_modules/.bin/playwright install --with-deps --only-shell chromium

# The page renderer's own tests (Node, then Playwright against the gallery).
test-renderer:
	cd naapp-lib/renderer && $(TEST_EGRESS_RUNNER) npm test

# Folio's service image, built as the release builds it, starts and serves /live.
image-smoke-folio:
	bash scripts/image-smoke.sh folio

# Library's service image, built as the release builds it, starts and serves /live.
image-smoke-library:
	bash scripts/image-smoke.sh library

# Tasks' service image, built as the release builds it, starts and serves /live.
image-smoke-tasks:
	bash scripts/image-smoke.sh tasks

# Secrets' and Logs' service images, built as the release builds them, started
# from their hosted descriptors (render.yaml) on Render's PORT: each is ready on
# its agent host and answers /live on any host.
image-smoke-secrets:
	bash scripts/image-smoke.sh secrets

image-smoke-logs:
	bash scripts/image-smoke.sh logs

# Library's developer targets work from a naapp clone: compile, then the dev
# server started by make run answers /live.
# A developer's `make run` serves /live from a fresh clone: no .env, the
# environment supplying only a database and throwaway key files.
check-library-dev:
	$(MAKE) -C naapp/library compile
	python3 scripts/dev_server_check.py library

check-folio-dev:
	$(MAKE) -C naapp/folio compile
	python3 scripts/dev_server_check.py folio

aw:
	scripts/install-aw.sh $(AW_DIR)

aweb:
	scripts/install-aweb.sh $(AW_DIR)

rehearse-secrets-graph:
	NAAPP_AW_BINARY="$${NAAPP_AW_BINARY:-$(AW_DIR)/aw}" $(MAKE) -C naapp/secrets graph-rehearsal

check-library-aatk:
	$(MAKE) -C naapp/library aatk-spec-check

# The real-stack journeys. They start Docker containers.
e2e-folio:
	PATH="$(AW_DIR):$$PATH" bash scripts/check-naapp-e2e-aw.sh
	NAAPP_AW_BINARY="$${NAAPP_AW_BINARY:-$(AW_DIR)/aw}" $(MAKE) -C naapp/folio e2e

e2e-library:
	PATH="$(AW_DIR):$$PATH" bash scripts/check-naapp-e2e-aw.sh
	NAAPP_AW_BINARY="$${NAAPP_AW_BINARY:-$(AW_DIR)/aw}" $(MAKE) -C naapp/library e2e

e2e-secrets:
	NAAPP_AW_BINARY="$${NAAPP_AW_BINARY:-$(AW_DIR)/aw}" NAAPP_AWEB_BINARY="$${NAAPP_AWEB_BINARY:-$(AW_DIR)/aweb}" \
		$(MAKE) -C naapp/secrets e2e

e2e-tasks:
	NAAPP_AW_BINARY="$${NAAPP_AW_BINARY:-$(AW_DIR)/aw}" $(MAKE) -C naapp/tasks e2e

# Each Secrets test module is in exactly one shard of candidate-gate/secrets-shards.json.
check-secrets-shards:
	uv sync --frozen --project naapp/secrets
	$(MAKE) -C naapp/secrets check-shards

# The full check: everything ci.yml runs, for every package, on one host. A
# release needs it green on merak at the exact commit (docs/release.md). SHA
# names that commit, for the image smokes, and DATABASE_URL a PostgreSQL the
# image smokes and Library's dev server start against. The host needs
# PostgreSQL (max_prepared_transactions above 0, for Tasks) with its client of
# the same major version, Redis, Docker, Node 22, the network for the syncs,
# and the release tags for check-migrations.
release-checks:
	@test -n "$(SHA)" || { echo "SHA is required" >&2; exit 2; }
	@test -n "$(DATABASE_URL)" || { echo "DATABASE_URL is required" >&2; exit 2; }
	$(MAKE) sync PACKAGES="$(ALL_PACKAGES)"
	$(MAKE) browsers PACKAGES="$(ALL_PACKAGES)"
	$(MAKE) renderer-deps
	$(MAKE) lint PACKAGES="$(ALL_PACKAGES)"
	$(MAKE) lint-scripts
	$(MAKE) test-scripts
	$(MAKE) check-migrations
	$(MAKE) check-library-aatk
	python3 scripts/release_files.py build --out "$$(mktemp -d)"
	$(MAKE) test PACKAGES="$(ALL_PACKAGES)"
	$(MAKE) test-renderer
	$(MAKE) aw
	$(MAKE) rehearse-secrets-graph
	keys=$$(mktemp -d) && chmod 0755 "$$keys" && printf '%064d' 2 | tr 0 2 > "$$keys/grant.hex" && \
		chmod 0644 "$$keys/grant.hex" && LIBRARY_DATABASE_URL="$(DATABASE_URL)" \
		LIBRARY_APP_KEY_FILES="{\"library:grant-read-1\": \"$$keys/grant.hex\"}" $(MAKE) check-library-dev && \
		printf '%064d' 3 | tr 0 3 > "$$keys/emit.hex" && chmod 0644 "$$keys/emit.hex" && \
		FOLIO_DATABASE_URL="$(DATABASE_URL)" \
		FOLIO_APP_KEY_FILES="{\"folio:emit-1\": \"$$keys/emit.hex\", \"folio:grant-read-1\": \"$$keys/grant.hex\"}" $(MAKE) check-folio-dev
	IMAGE_SMOKE_SHA="$(SHA)" IMAGE_SMOKE_DATABASE_URL="$(DATABASE_URL)" $(MAKE) image-smoke-folio
	IMAGE_SMOKE_SHA="$(SHA)" IMAGE_SMOKE_DATABASE_URL="$(DATABASE_URL)" $(MAKE) image-smoke-library
	IMAGE_SMOKE_SHA="$(SHA)" IMAGE_SMOKE_DATABASE_URL="$(DATABASE_URL)" $(MAKE) image-smoke-tasks
	IMAGE_SMOKE_SHA="$(SHA)" IMAGE_SMOKE_DATABASE_URL="$(DATABASE_URL)" $(MAKE) image-smoke-secrets
	IMAGE_SMOKE_SHA="$(SHA)" IMAGE_SMOKE_DATABASE_URL="$(DATABASE_URL)" $(MAKE) image-smoke-logs
	$(MAKE) e2e-folio
	$(MAKE) e2e-library
	$(MAKE) e2e-secrets
	$(MAKE) e2e-tasks

# Tags SOURCE (default HEAD), a commit of origin/main that the full check passed
# on merak, citing Dispatch's RECEIPT of that run: '<commit> <tree> <archive
# sha256>' (docs/release.md).
release-candidate:
	@test -n "$(TAGS)" || { echo "TAGS is required" >&2; exit 2; }
	@test -n "$(RECEIPT)" || { echo "RECEIPT is required" >&2; exit 2; }
	python3 scripts/release_candidate.py --receipt $(RECEIPT) $(if $(SOURCE),--source $(SOURCE)) $(if $(FILES),--files $(FILES)) $(TAGS)

release-publish:
	@test -n "$(TAG)" || { echo "TAG is required" >&2; exit 2; }
	python3 scripts/publish_release.py "$(TAG)"
