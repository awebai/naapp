"""A team's coordination server for naapp tests (the ``server`` extra).

AWID (``awid_service.testing``) and the aweb server (``aweb.testing``) run
in-process on their own test databases and the Redis at ``REDIS_URL``. A naapp
finds the server as it does in production, through the team's AWID
``aweb.team-server/1`` record, and reaches it as an operator's own team
server: a real TLS listener on this host's private address
(:mod:`aweb_naapp_testing.team_server_site`), through the app's egress guard
with ``coordination.site``'s settings and resolver. AWID is reached through
its recording transport.

Load it as a pytest plugin next to pgdbm's fixtures::

    pytest_plugins = ("pgdbm.fixtures.conftest", "aweb_naapp_testing.server")

The ``coordination`` fixture sets the server's environment with
``monkeypatch``, as the server reads its configuration from there. AWID and
the server share one DNS: the server's `_awid` lookups answer what AWID's own
domain verifier answers, so a namespace a test registers (``registered_human``)
is visible to both, and nothing reaches real DNS.

The server reads the AWID ``coordination_registry`` gives: this repository's,
in-process. A test module overrides that fixture to run against another AWID,
for example the release production runs (``production_registry``).
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest_asyncio
from aweb.testing import Server, running_server
from awid.dns_verify import DomainAuthority
from awid_service.testing import (
    REGISTRY_URL,
    SERVICE_TOKEN,
    Registry,
    ServiceTransport,
    fixture_domain_authority,
    running_registry,
)
from fastapi import FastAPI
from nacl.signing import SigningKey

from aweb_naapp.runtime.team_auth import AWIDTeamCache
from aweb_naapp.runtime.team_server import TeamServerDirectory
from aweb_naapp_testing import Member
from aweb_naapp_testing.redis_database import KeyRecordingRedis, redis_test_url
from aweb_naapp_testing.team_server_site import SITE_NAME, TeamServerSite, team_server_site


@dataclass
class Coordination:
    """AWID and a coordination server, the teams' server once each publishes it."""

    registry: Registry
    server: Server
    # Where the server listens: its public origin, its DNS and its CA.
    site: TeamServerSite
    # The base URL its teams publish: its public origin, plus the path it is
    # mounted under when it has one (as a server behind /api is).
    base: str = ""
    # What its listener answers with: the server itself, or the server
    # mounted under its path.
    served: httpx.AsyncBaseTransport | None = None

    def __post_init__(self) -> None:
        self.base = self.base or self.server.url
        self.served = self.served or self.server.transport

    async def add_member(
        self, member: Member, *, namespace_controller: SigningKey | None = None
    ) -> None:
        """Registers the member's team, if new, and its certificate in AWID."""
        name, domain = member.team_id.split(":", 1)
        known = await self.registry.db.fetch_value(
            "SELECT 1 FROM {{tables.teams}} WHERE domain = $1 AND name = $2", domain, name
        )
        if known is None:
            await self.registry.add_team(
                member.team_id, member.team_did_key, namespace_controller=namespace_controller
            )
        await self.registry.add_certificate(member.certificate(), team_key=member.team_key)

    async def publish_server(self, member: Member) -> None:
        """Publishes the server as the member's team server, signed by the team key."""
        await self.registry.publish_team_server(
            member.team_id, member.team_key, server_url=self.base
        )

    async def connect(self, member: Member) -> dict:
        """Connects the member through the server's own ``POST /v1/connect``,
        which provisions its team and agent there; returns the server's answer."""
        body = json.dumps({"hostname": "naapp-test"}).encode()
        headers = member.headers(aud=self.server.url, method="POST", path="/v1/connect", body=body)
        async with self.server.client() as client:
            response = await client.post(
                "/v1/connect", content=body, headers={**headers, "Content-Type": "application/json"}
            )
        if response.is_error:
            # The server's refusal detail, which raise_for_status() drops.
            raise httpx.HTTPStatusError(
                f"/v1/connect answered {response.status_code}: {response.text}",
                request=response.request,
                response=response,
            )
        return response.json()

    def directory(self, *, ttl_seconds: int = 60) -> TeamServerDirectory:
        """Team-server discovery against this AWID, as a naapp runs it."""

        async def no_registry_override(domain: str) -> str | None:
            return None

        team_cache = AWIDTeamCache(
            registry_url=REGISTRY_URL,
            ttl_seconds=60,
            service_token=SERVICE_TOKEN,
            transport=self.registry.transport,
        )
        return TeamServerDirectory(
            team_cache=team_cache,
            transport=self.registry.transport,
            registry_override=no_registry_override,
            ttl_seconds=ttl_seconds,
        )


def awid_dns(registry: Registry):
    """The `_awid` lookup ``registry`` itself uses: its test override, or no
    record at all (tests never reach real DNS)."""

    async def verify(domain: str) -> DomainAuthority:
        return await fixture_domain_authority(registry.app.dependency_overrides, domain)

    return verify


@pytest_asyncio.fixture
async def coordination_registry(test_db_factory) -> AsyncIterator[Registry]:
    awid_db = await test_db_factory.create_db(suffix="coordination_awid")
    async with KeyRecordingRedis.from_url(redis_test_url(), decode_responses=True) as redis:
        async with running_registry(awid_db.config.get_dsn(), redis=redis) as registry:
            yield registry


@asynccontextmanager
async def coordination_server(
    registry: Registry,
    test_db_factory,
    monkeypatch,
    site_dir: Path,
    *,
    name: str = SITE_NAME,
    mount: str = "",
) -> AsyncIterator[Coordination]:
    """A coordination server on its own test database, reading ``registry``,
    listening as an operator's team server named ``name`` whose TLS material
    is in ``site_dir``. With ``mount`` (such as ``/api``) it is served only
    under that path, and its teams publish the base that includes it."""
    monkeypatch.setenv("AWEB_DATABASE_URL", "postgresql://unused/aweb")
    monkeypatch.setenv("AWID_SERVICE_TOKEN", SERVICE_TOKEN)
    monkeypatch.setenv("AWID_REGISTRY_URL", REGISTRY_URL)
    server_db = await test_db_factory.create_db(suffix="coordination_aweb")
    # The server's AWID client caches what it reads in the Redis other runs
    # share; the client removes exactly what it wrote when the server stops.
    async with KeyRecordingRedis.from_url(redis_test_url(), decode_responses=True) as redis:
        async with (
            team_server_site(site_dir, name=name) as site,
            running_server(
                server_db.config.get_dsn(),
                redis,
                awid_transport=registry.transport,
                domain_verifier=awid_dns(registry),
                public_origin=site.origin,
            ) as server,
        ):
            served: httpx.AsyncBaseTransport = server.transport
            if mount:
                mounted = FastAPI()
                mounted.mount(mount, server.app)
                served = ServiceTransport(mounted)
            site.serve_transport(served)
            yield Coordination(
                registry=registry, server=server, site=site, base=server.url + mount, served=served
            )


@pytest_asyncio.fixture
async def coordination(
    test_db_factory, monkeypatch, coordination_registry, tmp_path_factory
) -> AsyncIterator[Coordination]:
    async with coordination_server(
        coordination_registry, test_db_factory, monkeypatch,
        tmp_path_factory.mktemp("coordination-site"),
    ) as served:
        yield served
