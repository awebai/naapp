"""What a test's own way into the database costs the server: publishing the
fixture blueprint beside a running Library opens no more sessions than the
app's pool and the test pool allow. Counted by PostgreSQL itself, once every
session on the database has ended."""

from __future__ import annotations

import asyncio
from urllib.parse import urlsplit

import asyncpg
from conftest import hosted_library, publish_engineering
from fastapi.testclient import TestClient
from pgdbm.testing import AsyncTestDatabase

from library.config import Settings

# pgdbm's pool for a test database holds at most this many connections
# (pgdbm.testing.AsyncTestDatabase.get_test_db_config).
TEST_POOL_MAX = 5
LIMIT_SECONDS = 10


async def sessions_once_all_ended(database_url: str) -> int:
    """The sessions PostgreSQL counted on the database, read from the
    server's own database after the last of them has left."""
    target = urlsplit(database_url)
    name = target.path.lstrip("/")
    server = await asyncpg.connect(target._replace(path="/postgres").geturl())
    try:
        async with asyncio.timeout(LIMIT_SECONDS):
            while await server.fetchval(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = $1", name
            ):
                await asyncio.sleep(0.05)
        return await server.fetchval(
            "SELECT sessions FROM pg_stat_database WHERE datname = $1", name
        )
    finally:
        await server.close()


def test_publishing_beside_a_running_library_stays_within_the_two_pools(
    test_database: AsyncTestDatabase, database_url: str
) -> None:
    app_pool_max = Settings(_env_file=None, database_url=database_url).db_pool_max_connections
    with TestClient(hosted_library(database_url)) as client:
        publish_engineering(test_database)
        assert client.get("/v1/blueprints").status_code == 200

    sessions = asyncio.run(sessions_once_all_ended(database_url))

    assert 0 < sessions <= app_pool_max + TEST_POOL_MAX
