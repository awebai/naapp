"""One Tasks deployment wakes teams on two coordination servers (aweb-adyx.2).

Two real aweb servers on their own databases, reading one real AWID, each
served only under ``/api`` on its own name, as the pilot's is. Each team
publishes its own server's base in its controller-signed record and installs
Tasks there. The one Tasks app routes each team's events to that team's own
server through its egress guard, and each server keeps only its own team's.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from aweb_naapp.egress import DnsResolver
from aweb_naapp.runtime.app_keys import APP_EVENT, load_app_key
from aweb_naapp.runtime.event_emit import build_emit_request
from aweb_naapp_testing import Member
from aweb_naapp_testing.server import Coordination, coordination_server
from awid_service.testing import REGISTRY_URL, SERVICE_TOKEN, dns_naming
from pgdbm import AsyncDatabaseManager

from aweb_tasks.app import create_app
from aweb_tasks.config import TasksSettings

from .deployment import TEST_APP_ID, served_manifest, write_key_files
from .test_app import ALL_SCOPES, DOMAIN, NAMESPACE_KEY, ORIGIN, install, team_members

NAME_A = "a.coord.test"
NAME_B = "b.coord.test"


@dataclass
class Journey:
    servers: dict[str, Coordination]
    teams: dict[str, Member]
    client: httpx.AsyncClient
    settings: TasksSettings
    runtime: Any


async def _stored_events(coordination: Coordination) -> list[tuple[str, str]]:
    rows = await coordination.server.db.get_manager("aweb").fetch_all(
        "SELECT team_id, event_type FROM {{tables.app_events}} ORDER BY created_at"
    )
    return [(row["team_id"], row["event_type"]) for row in rows]


@pytest.fixture
async def journey(
    coordination_registry, test_db_factory, monkeypatch, tmp_path
) -> AsyncIterator[Journey]:
    async with (
        coordination_server(
            coordination_registry, test_db_factory, monkeypatch, tmp_path / "a", name=NAME_A,
            mount="/api",
        ) as server_a,
        coordination_server(
            coordination_registry, test_db_factory, monkeypatch, tmp_path / "b", name=NAME_B,
            mount="/api",
        ) as server_b,
    ):
        # One DNS for the operator's network answers both names, and the app
        # trusts both servers' CAs.
        server_a.site.dns.records[(NAME_B, "A")] = [server_b.site.host]
        ca_file = tmp_path / "operator-cas.pem"
        ca_file.write_bytes(
            server_a.site.ca_file.read_bytes() + server_b.site.ca_file.read_bytes()
        )
        operator_network = {
            **server_a.site.settings(),
            "team_server_internal_origins": frozenset({server_a.server.url, server_b.server.url}),
            "hook_ca_file": ca_file,
        }
        assert server_a.site.host == server_b.site.host

        db = await test_db_factory.create_db(suffix="tasks_event_routing")
        key_files = write_key_files(tmp_path)
        settings = TasksSettings(
            _env_file=None, database_url=db.config.get_dsn(), db_schema=db.schema,
            app_id=TEST_APP_ID, public_origin=ORIGIN, awid_registry_url=REGISTRY_URL,
            awid_service_token=SERVICE_TOKEN, app_key_files=key_files,
            app_events_routing="team-server",
            **operator_network,
        )
        manifest = served_manifest(key_files, origin=ORIGIN)
        servers = {"a": server_a, "b": server_b}
        teams = {}
        # A third team, private in AWID, on server B.
        (private,) = team_members("private", ["owner"])
        await coordination_registry.add_team(
            private.team_id, private.team_did_key, visibility="private",
            namespace_controller=NAMESPACE_KEY,
        )
        for label, coordination, member in (
            ("a", server_a, None), ("b", server_b, None), ("private", server_b, private),
        ):
            if member is None:
                (member,) = team_members(label, ["owner"])
            await coordination.add_member(member, namespace_controller=NAMESPACE_KEY)
            await coordination.publish_server(member)
            await coordination.connect(member)
            await install(
                coordination.server.db.get_manager("aweb"), member.team_id, manifest, ALL_SCOPES
            )
            teams[label] = member

        app = create_app(
            settings, awid_transport=coordination_registry.transport,
            awid_txt_resolver=dns_naming(DOMAIN, NAMESPACE_KEY),
            resolver=DnsResolver(nameservers=["127.0.0.1"], port=server_a.site.dns.port),
        )
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url=ORIGIN
            ) as client:
                yield Journey(servers, teams, client, settings, app.state.runtime)


def _team_server_record_reads(coordination: Coordination) -> int:
    """The app's reads of teams' aweb.team-server/1 records from AWID."""
    return sum(
        1 for request in coordination.registry.transport.calls
        if request.method == "GET" and request.url.path.endswith("/server")
    )


async def _create_task(journey: Journey, member: Member, title: str) -> None:
    body = f'{{"title": "{title}", "body": "", "type": "task", "priority": 2}}'.encode()
    headers = member.headers(aud=ORIGIN, method="POST", path="/v1/tasks", body=body)
    response = await journey.client.post(
        "/v1/tasks", content=body, headers={**headers, "Content-Type": "application/json"}
    )
    assert response.status_code == 200, response.text


async def _until(condition, seconds: float = 15) -> None:
    async with asyncio.timeout(seconds):
        while not await condition():
            await asyncio.sleep(0.05)


class _Held:
    """A table held in SHARE mode on a connection of its own until released:
    reads and row locks go on, writes to it wait."""

    def __init__(self, db: AsyncDatabaseManager, table: str) -> None:
        self._db, self._table = db, table
        self._transaction: Any = None
        self.pid = 0

    async def __aenter__(self) -> _Held:
        self._transaction = self._db.transaction()
        tx = await self._transaction.__aenter__()
        await tx.execute(f"LOCK TABLE {{{{tables.{self._table}}}}} IN SHARE MODE")
        self.pid = await tx.fetch_value("SELECT pg_backend_pid()")
        return self

    async def release(self) -> None:
        transaction, self._transaction = self._transaction, None
        if transaction is not None:
            await transaction.__aexit__(None, None, None)

    async def __aexit__(self, *exc: object) -> None:
        await self.release()

    async def blocks_a_write(self) -> bool:
        return bool(await self._db.fetch_value(
            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted"
            " AND $1 = ANY(pg_blocking_pids(pid)))",
            self.pid,
        ))


@pytest.fixture
async def held(journey: Journey) -> AsyncIterator[AsyncExitStack]:
    """Locks a test holds; released before the journey stops, whatever the test's outcome."""
    async with AsyncExitStack() as stack:
        yield stack


async def test_each_teams_event_reaches_only_its_own_mounted_server(
    journey: Journey, held: AsyncExitStack
) -> None:
    server_a, server_b = journey.servers["a"], journey.servers["b"]
    team_a, team_b = journey.teams["a"].team_id, journey.teams["b"].team_id
    record_reads = _team_server_record_reads(server_a)
    # Team B's event is the last one sent. Its server's store waits, so the
    # send is in flight; the app's outbox then takes no write, so the drain
    # records team B's delivery only after server B has stored the event.
    store_b = await held.enter_async_context(
        _Held(server_b.server.db.get_manager("aweb"), "app_events")
    )

    await _create_task(journey, journey.teams["a"], "Ours")
    await _create_task(journey, journey.teams["b"], "Theirs")

    await _until(store_b.blocks_a_write)
    outbox = await held.enter_async_context(_Held(journey.runtime.db(), "outbox_deliveries"))
    await store_b.release()

    async def both_delivered() -> bool:
        return bool(await _stored_events(server_a)) and bool(await _stored_events(server_b))

    await _until(both_delivered)
    assert await _stored_events(server_a) == [(team_a, f"{TEST_APP_ID}/task.status")]
    assert await _stored_events(server_b) == [(team_b, f"{TEST_APP_ID}/task.status")]
    # Each server was reached only under its mount.
    for coordination in (server_a, server_b):
        targets = [seen.request_line.split(" ")[1] for seen in coordination.site.tls.seen]
        assert "/api/v1/events/app" in targets
        assert all(target.startswith("/api/") for target in targets), targets

    # A server stores the event before it answers; the drain records the
    # delivery once the answer is back.
    await outbox.release()

    async def deliveries() -> list[Any]:
        return await journey.runtime.db().fetch_all(
            "SELECT target_id, state FROM {{tables.outbox_deliveries}}"
        )

    async def both_recorded() -> bool:
        return [row["state"] for row in await deliveries()] == ["delivered", "delivered"]

    await _until(both_recorded)
    delivered = await deliveries()
    assert [(row["target_id"], row["state"]) for row in delivered] == [
        ("app-events:team-server", "delivered"),
        ("app-events:team-server", "delivered"),
    ]
    # The work: each team's record was read from AWID once, cold, by its
    # request; the emit pinned that verification and the drain's refresh
    # found it still fresh. Each server received exactly one event.
    assert _team_server_record_reads(server_a) - record_reads == 2
    for coordination in (server_a, server_b):
        posts = [
            seen for seen in coordination.site.tls.seen
            if seen.request_line.startswith("POST /api/v1/events/app ")
        ]
        assert len(posts) == 1


async def test_a_server_refuses_another_teams_event_and_another_servers_audience(
    journey: Journey,
) -> None:
    server_a, server_b = journey.servers["a"], journey.servers["b"]
    key = load_app_key(journey.settings, journey.runtime.manifest, APP_EVENT)
    body = b'{"delivery_intent":"wake","payload":{},"resource_ref":"1","type":"tasks-test/task.status"}'

    async def post_to_b(team_id: str, signed_for: Coordination) -> int:
        _, headers = build_emit_request(
            origin=signed_for.base, app_id=TEST_APP_ID, key=key, team_id=team_id, body=body,
            timestamp=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
        async with httpx.AsyncClient(
            transport=server_b.served, base_url=server_b.server.url
        ) as client:
            response = await client.post("/api/v1/events/app", content=body, headers=headers)
        return response.status_code

    # Team A's event, correctly signed for team A's own server, sent to B.
    assert await post_to_b(journey.teams["a"].team_id, server_a) in (401, 403)
    # Team A's event signed for B's audience: Tasks is not installed for A there.
    assert await post_to_b(journey.teams["a"].team_id, server_b) == 403
    assert await _stored_events(server_b) == []



async def test_a_private_teams_cold_route_is_read_on_its_members_request_and_delivered(
    journey: Journey,
) -> None:
    # The request's own grant read resolves the private team's record, with
    # the authority the app holds for it (the member's certificate, or the
    # app's service token), and the emit pins that verification.
    server_b = journey.servers["b"]
    private = journey.teams["private"]
    record_reads = _team_server_record_reads(server_b)

    await _create_task(journey, private, "Private")

    async def delivered() -> bool:
        return (private.team_id, f"{TEST_APP_ID}/task.status") in await _stored_events(server_b)

    await _until(delivered)
    # One cold read of the private team's record, by its request.
    assert _team_server_record_reads(server_b) - record_reads == 1
