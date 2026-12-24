"""The shared lifespan never leaves its pool open: a start that fails after
the pool opened, and a shutdown that is cut short, both close it. Counted in
PostgreSQL itself, on the app's own database.

No ``from __future__ import annotations``: see test_naapp_runtime.
"""

import asyncio
from pathlib import Path

import pytest
from awid_service.testing import REGISTRY_URL
from fastapi import FastAPI
from pgdbm import AsyncDatabaseManager

from aweb_naapp.runtime.app import NaappRuntime
from tests.runtime.test_hook_production import runtime as hook_runtime
from tests.runtime.test_naapp_runtime import CREATE, ExampleSettings, _manifest, _migrations

LIMIT_SECONDS = 10


async def others(db: AsyncDatabaseManager) -> int:
    """Connections to this database besides the one asking."""
    return await db.fetch_value(
        "SELECT count(*) FROM pg_stat_activity"
        " WHERE datname = current_database() AND pid <> pg_backend_pid()"
    )


async def closed(db: AsyncDatabaseManager, before: int) -> None:
    """Wait for the database to hold no connection beyond ``before``. A
    backend leaves pg_stat_activity just after its client closes, so this
    waits for that, with a limit; a pool left open never gets there."""
    async with asyncio.timeout(LIMIT_SECONDS):
        while (now := await others(db)) > before:
            await asyncio.sleep(0.05)
    assert now == before


def example(db: AsyncDatabaseManager, tmp_path: Path, migrations: Path, **extra) -> NaappRuntime:
    return NaappRuntime(
        ExampleSettings(
            _env_file=None, database_url=db.config.get_dsn(), awid_registry_url=REGISTRY_URL,
            db_pool_min_connections=2,
        ),
        module_name="example",
        migrations_path=migrations,
        manifest_path=_manifest(tmp_path, CREATE),
        **extra,
    )


async def test_a_start_that_fails_at_the_apps_migration_closes_the_pool(
    tmp_path: Path, test_db_factory
) -> None:
    db = await test_db_factory.create_db(suffix="lifespan_migration")
    before = await others(db)
    migrations = tmp_path / "broken"
    migrations.mkdir()
    (migrations / "001_initial.sql").write_text("CREATE TABLE {{tables.things}} (id nosuchtype);\n")
    runtime = example(db, tmp_path, migrations)
    app = FastAPI(lifespan=runtime.lifespan)

    with pytest.raises(Exception, match="nosuchtype"):
        async with app.router.lifespan_context(app):
            pytest.fail("the app started on a migration that fails")

    await closed(db, before)


async def test_a_start_that_fails_in_an_apps_store_closes_the_pool(
    tmp_path: Path, test_db_factory
) -> None:
    db = await test_db_factory.create_db(suffix="lifespan_store")
    before = await others(db)

    async def store(manager: AsyncDatabaseManager) -> None:
        await manager.execute("SELECT * FROM no_such_table_for_this_store")

    runtime = example(db, tmp_path, _migrations(tmp_path), stores=(store,))
    app = FastAPI(lifespan=runtime.lifespan)

    with pytest.raises(Exception, match="no_such_table_for_this_store"):
        async with app.router.lifespan_context(app):
            pytest.fail("the app started on a store that fails")

    await closed(db, before)


async def test_a_shutdown_cancelled_while_it_waits_for_its_drains_closes_the_pool(
    tmp_path: Path, test_db_factory
) -> None:
    """A forced stop cancels the lifespan while it waits for a drain to
    end: the cancellation is raised in the shutdown itself."""
    db = await test_db_factory.create_db(suffix="lifespan_shutdown")
    before = await others(db)
    runtime = hook_runtime(
        tmp_path, database_url=db.config.get_dsn(), db_schema=db.config.schema_name,
        db_pool_min_connections=2,
    )
    app = FastAPI(lifespan=runtime.lifespan)
    held = 0

    async def serve() -> None:
        nonlocal held
        async with app.router.lifespan_context(app):
            held = await others(db) - before
            # Delivered at the shutdown's first wait: for its drain to end.
            asyncio.get_running_loop().call_soon(serving.cancel)

    serving = asyncio.create_task(serve())
    with pytest.raises(asyncio.CancelledError):
        await serving

    assert held >= 2, "the running app held no pool to close"
    await closed(db, before)


async def test_a_stop_after_serving_closes_the_pool(tmp_path: Path, test_db_factory) -> None:
    db = await test_db_factory.create_db(suffix="lifespan_stop")
    before = await others(db)
    runtime = example(db, tmp_path, _migrations(tmp_path))
    app = FastAPI(lifespan=runtime.lifespan)

    async with app.router.lifespan_context(app):
        assert await others(db) - before >= 2

    await closed(db, before)
