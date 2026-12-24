from __future__ import annotations

import asyncio
import json
import os
import tempfile
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio
from aweb_naapp.runtime.team_auth import Principal, record_observed_principal
from aweb_naapp_testing.databases import TEST_SCHEMA, SchemaDatabases
from fastapi import FastAPI
from fastapi.testclient import TestClient
from library_lane import (  # noqa: F401
    library,
    library_lane,
    library_on_pre_status_registry,
    library_without_awid_service_token,
    namespace,
)
from manifest_config import TEST_GRANT_SEED_HEX
from pgdbm import AsyncDatabaseManager, AsyncMigrationManager
from pgdbm.testing import AsyncTestDatabase, DatabaseTestConfig

# The tests' deployment names its registry: the app has no default one. This
# one is process-wide because library.api builds the served app at import. A test
# of the missing setting starts its own process without it.
os.environ.setdefault("LIBRARY_AWID_REGISTRY_URL", "https://registry.example.test")


@pytest.fixture
def isolated_make_env() -> dict[str, str]:
    """A Make invocation under test is independent of the suite's parent Make."""
    inherited_options = {"MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES"}
    return {name: value for name, value in os.environ.items() if name not in inherited_options}


_MIGRATIONS = Path(__file__).resolve().parent.parent / "src" / "library" / "migrations"


_TEST_DB_CONFIG = DatabaseTestConfig(
    host=os.environ.get("TEST_DB_HOST", "localhost"),
    port=int(os.environ.get("TEST_DB_PORT", "5432")),
    user=os.environ.get("TEST_DB_USER", "postgres"),
    password=os.environ.get("TEST_DB_PASSWORD", "postgres"),
)


@pytest_asyncio.fixture
async def migrated_db() -> AsyncIterator[AsyncDatabaseManager]:
    """A real Postgres database with library's migrations applied. Skips cleanly when
    no Postgres is reachable, so it runs in CI / the reviewer's real-DB pass and is a
    no-op in environments without a database."""
    test_database = AsyncTestDatabase(_TEST_DB_CONFIG)
    try:
        await test_database.create_test_database()
    except Exception as exc:  # pragma: no cover - environment without Postgres
        if os.environ.get("LIBRARY_REQUIRE_TEST_DATABASE") == "1":
            raise RuntimeError("real Postgres is required for this test run") from exc
        pytest.skip(f"real Postgres not available: {exc}")

    try:
        async with test_database.get_test_db_manager(schema=TEST_SCHEMA) as db:
            migrations = AsyncMigrationManager(
                db, migrations_path=str(_MIGRATIONS), module_name="library"
            )
            await migrations.apply_pending_migrations()
            yield db
    finally:
        await test_database.drop_test_database()


@pytest_asyncio.fixture
async def test_database() -> AsyncIterator[AsyncTestDatabase]:
    """A fresh, empty real Postgres database. A test's own reads and writes
    beside the app go through its ``get_test_db_manager``, pgdbm's sized pool."""
    test_database = AsyncTestDatabase(_TEST_DB_CONFIG)
    try:
        await test_database.create_test_database()
    except Exception as exc:  # pragma: no cover - environment without Postgres
        if os.environ.get("LIBRARY_REQUIRE_TEST_DATABASE") == "1":
            raise RuntimeError("real Postgres is required for this test run") from exc
        pytest.skip(f"real Postgres not available: {exc}")
    try:
        yield test_database
    finally:
        await test_database.drop_test_database()


@pytest.fixture
def database_url(test_database: AsyncTestDatabase) -> str:
    """That database's URL, for the app under test."""
    return test_database.get_test_db_config().get_dsn()


def hosted_library(database_url: str) -> FastAPI:
    """Library's app at its hosted origin, on ``database_url``."""
    # library.api builds its runtime at import, after pytest_configure's key.
    from library.api import create_app
    from library.config import Settings

    return create_app(
        Settings(
            _env_file=None,
            database_url=database_url,
            db_schema=TEST_SCHEMA,
            public_origin="https://library.aweb.ai",
        )
    )


@pytest.fixture
def library_client(database_url: str) -> Iterator[TestClient]:
    """Library at its hosted origin, started on a real, empty database."""
    with TestClient(hosted_library(database_url)) as client:
        yield client


@pytest.fixture
async def test_db_factory(test_db_factory: Any) -> SchemaDatabases:
    return SchemaDatabases(test_db_factory)


def pytest_configure(config: pytest.Config) -> None:
    # library.api constructs its real runtime at import, and the runtime reads
    # the installation grant-read key then. Give every test process a
    # disposable key file before that module is imported.
    directory = tempfile.TemporaryDirectory(prefix="library-test-key-")
    grant = Path(directory.name) / "grant-read.hex"
    grant.write_text(TEST_GRANT_SEED_HEX)
    grant.chmod(0o600)
    env = pytest.MonkeyPatch()
    env.setenv("LIBRARY_APP_KEY_FILES", json.dumps({"library:grant-read-1": str(grant)}))
    config.add_cleanup(directory.cleanup)
    config.add_cleanup(env.undo)


_ENGINEERING = Path(__file__).parent / "vectors" / "blueprints" / "engineering" / "source"
_PUBLISHER = Principal(
    team_id="default:publisher.example",
    did_key="did:key:z6MkPublisherMember",
    did_aw=None,
    address=None,
    alias="publisher",
    certificate_id="cert-publisher",
    team_did_key="did:key:z6MkPublisherTeam",
)


def publish_engineering(test_database: AsyncTestDatabase) -> None:
    """The engineering vector blueprint published by a team, through the
    product's own writers: the team is recorded as the runtime records an
    admitted member, then the blueprint is published as the import route does."""
    from library.digest import BLUEPRINT_PAYLOAD_SCHEMA, collect_files
    from library.repository import publish_blueprint

    async def publish() -> None:
        async with test_database.get_test_db_manager(schema=TEST_SCHEMA) as db:
            await record_observed_principal(db, _PUBLISHER)
            payload = {"files": collect_files(_ENGINEERING), "schema": BLUEPRINT_PAYLOAD_SCHEMA}
            await publish_blueprint(db, principal=_PUBLISHER, payload=payload)

    asyncio.run(publish())


@pytest.fixture
def published_engineering(
    library_client: TestClient, test_database: AsyncTestDatabase
) -> TestClient:
    """Library with the engineering vector blueprint published."""
    publish_engineering(test_database)
    return library_client
