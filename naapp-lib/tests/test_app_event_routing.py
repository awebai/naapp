"""App events delivered to each team's own server (aweb-adyx.2).

Each team's server comes from its controller-signed ``aweb.team-server/1``
record in a real AWID on real PostgreSQL, verified by the app's directory. The
servers are a real TLS listener on this host's private address, answering two
names, each mounted under ``/api`` as the pilot's is, and reached through the
deployment's egress guard. They record what they receive: whether a real aweb
server accepts these deliveries is the journey test's to show.

An event's route is pinned when it is enqueued, from what the directory last
verified, and checked again before each send; nothing is ever sent to a route
the event was not pinned to.
"""

import asyncio
import base64
import json
import secrets
import ssl
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from aweb_naapp_testing import did_key
from aweb_naapp_testing.team_server_site import TeamServerSite, team_server_site
from awid.did import did_from_public_key
from awid_service.testing import REGISTRY_URL, SERVICE_TOKEN
from fastapi import FastAPI, Request, Response
from nacl.signing import SigningKey
from pgdbm import AsyncDatabaseManager
from pydantic import Field
from pydantic_settings import SettingsConfigDict

from aweb_naapp.manifest import Manifest, canonical_bytes, load_manifest
from aweb_naapp.outbox import OutboxEvent, apply_outbox_migrations, drain, enqueue, mint_event_id
from aweb_naapp.runtime.clock import seconds_to_ns
from aweb_naapp.runtime.event_emit import APP_EVENTS_CHANNEL, AppEvents, app_event_body
from aweb_naapp.runtime.operator_egress import OperatorNetworkSettings
from aweb_naapp.runtime.settings import NaappSettings
from aweb_naapp.runtime.team_auth import AWIDTeamCache
from aweb_naapp.runtime.team_server import TeamServerDirectory, TeamServerReach

_KID = "example:emit-1"
_TEAM_A = "alpha:routing.example"
_TEAM_B = "beta:routing.example"
_NAME_A = "a.coord.test"
_NAME_B = "b.coord.test"
_EVENT = dict(
    event_type="example/thing.changed",
    resource_ref="thing-1",
    delivery_intent="wake",
    payload={"version": "3"},
)


class ExampleSettings(NaappSettings):
    model_config = SettingsConfigDict(env_prefix="EXAMPLE_")
    awid_registry_url: str = Field(default="https://registry.example.test")

    database_url: str = "postgresql://localhost/example"
    public_origin: str = "https://example.test"
    app_id: str = "example"


class Clock:
    def __init__(self) -> None:
        self.now = seconds_to_ns(1000)

    def __call__(self) -> int:
        return self.now


@dataclass
class Servers:
    """Both teams' servers on one listener: what each name received."""

    site: TeamServerSite
    received: list[dict[str, Any]] = field(default_factory=list)
    status: int = 202
    # Seconds each answer is held, as a slow server holds it.
    hold: float = 0.0

    def origin(self, name: str) -> str:
        return f"https://{name}:{self.site.tls.port}"


def _receiving(servers: Servers) -> FastAPI:
    app = FastAPI()

    @app.post("/v1/events/app")
    @app.post("/api/v1/events/app")
    async def emitted(request: Request) -> Response:
        servers.received.append(
            {
                "host": request.headers["host"],
                "path": request.url.path,
                "team": request.headers.get("x-aweb-team-id"),
                "body": await request.body(),
                "signed": _signed(request.headers["x-aweb-signed-payload"]),
            }
        )
        if servers.hold:
            await asyncio.sleep(servers.hold)
        return Response(status_code=servers.status)

    return app


def _signed(encoded: str) -> dict[str, Any]:
    return json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))


@pytest.fixture
async def servers(tmp_path) -> AsyncIterator[Servers]:
    async with team_server_site(tmp_path / "site", name=_NAME_A, also_names=(_NAME_B,)) as site:
        served = Servers(site=site)
        site.serve(_receiving(served))
        yield served


@pytest.fixture
async def db(test_db_factory) -> AsyncIterator[AsyncDatabaseManager]:
    database = await test_db_factory.create_db(suffix="naapp_app_event_routing")
    await apply_outbox_migrations(database)
    yield database


@pytest.fixture
def seed() -> str:
    return secrets.token_hex(32)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
async def teams(registry, servers: Servers) -> dict[str, SigningKey]:
    """Two teams, each publishing its own server under /api."""
    keys = {}
    for team_id, name in ((_TEAM_A, _NAME_A), (_TEAM_B, _NAME_B)):
        key = SigningKey.generate()
        await registry.add_team(team_id, did_key(key))
        await registry.publish_team_server(
            team_id, key, server_url=servers.origin(name) + "/api",
            issued_at=datetime.now(UTC) - timedelta(minutes=2),
        )
        keys[team_id] = key
    return keys


def _directory(registry, clock: Clock, registry_override=None) -> TeamServerDirectory:
    async def no_override(domain: str) -> str | None:
        return None

    return TeamServerDirectory(
        team_cache=AWIDTeamCache(
            registry_url=REGISTRY_URL, ttl_seconds=60, service_token=SERVICE_TOKEN,
            transport=registry.transport,
        ),
        transport=registry.transport,
        registry_override=registry_override or no_override,
        clock=clock,
    )


def _reach(servers: Servers) -> TeamServerReach:
    site = servers.site
    egress = site.egress(
        OperatorNetworkSettings(
            **{
                **site.settings(),
                "team_server_internal_origins": frozenset(
                    {servers.origin(_NAME_A), servers.origin(_NAME_B)}
                ),
            }
        )
    )
    return TeamServerReach(egress=egress.egress, internal=egress.team_servers)


def _manifest(seed_hex: str) -> Manifest:
    did = did_from_public_key(bytes(SigningKey(bytes.fromhex(seed_hex)).verify_key))
    return load_manifest(
        canonical_bytes(
            {
                "manifest_version": 1,
                "app": {"id": "example", "origin": "https://example.test"},
                "tools": [],
                "event_emitters": [{"kid": _KID, "did_key": did}],
            }
        )
    )


def _events(
    seed_hex: str, directory: TeamServerDirectory, reach: TeamServerReach, **values: object
) -> AppEvents:
    settings = ExampleSettings(
        _env_file=None,
        app_events_routing="team-server",
        app_emit_kid=_KID,
        app_emit_key_seed_hex=seed_hex,
        **values,
    )
    return AppEvents.from_settings(settings, _manifest(seed_hex), directory=directory, reach=reach)


def _fixed_origin_client(servers: Servers) -> httpx.AsyncClient:
    """The runtime's plain client that fixed-origin events are posted with,
    trusting the test site's CA and resolving its name to the site."""
    context = ssl.create_default_context(cafile=str(servers.site.ca_file))
    transport = httpx.AsyncHTTPTransport(verify=context)

    class ToSite(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            request.extensions["sni_hostname"] = request.url.host
            request.url = request.url.copy_with(host=servers.site.host)
            return await transport.handle_async_request(request)

    return httpx.AsyncClient(transport=ToSite())


async def _pass(
    db: AsyncDatabaseManager, events: AppEvents, servers: Servers, *, refresh: bool = True
) -> None:
    """One drain-loop pass: the route refresh outside the drain's locks, then the drain."""
    async with _fixed_origin_client(servers) as client:
        options = dict(events.drain_options(client, db))
        before_pass = options.pop("before_pass", None)
        if refresh and before_pass is not None:
            await before_pass()
        await drain(db, **options)


async def _deliveries(db: AsyncDatabaseManager) -> list[tuple[str, str, str | None]]:
    rows = await db.fetch_all(
        "SELECT target_id, state, last_error_class FROM {{tables.outbox_deliveries}}"
        " ORDER BY target_id"
    )
    return [(row["target_id"], row["state"], row["last_error_class"]) for row in rows]


async def _producer(db: AsyncDatabaseManager, event_id) -> dict[str, Any]:
    value = await db.fetch_value(
        "SELECT producer FROM {{tables.outbox_events}} WHERE event_id = $1", event_id
    )
    return json.loads(value) if isinstance(value, str) else dict(value)


async def _emit(db: AsyncDatabaseManager, events: AppEvents, team_id: str):
    async with db.transaction() as tx:
        return await events.emit(tx, team_id=team_id, **_EVENT)


async def test_an_emit_pins_the_route_the_directory_last_verified(
    db, registry, servers, teams, seed, clock
) -> None:
    directory = _directory(registry, clock)
    events = _events(seed, directory, _reach(servers))
    await events.prefetch(_TEAM_A)

    event_id = await _emit(db, events, _TEAM_A)

    assert (await _producer(db, event_id))["route"] == {
        "v": 1,
        "mode": "team-server",
        "registry": REGISTRY_URL,
        "team_id": _TEAM_A,
        "team_did_key": did_key(teams[_TEAM_A]),
        "server_url": servers.origin(_NAME_A) + "/api",
    }


async def test_each_teams_event_reaches_only_its_own_mounted_server(
    db, registry, servers, teams, seed, clock
) -> None:
    directory = _directory(registry, clock)
    events = _events(seed, directory, _reach(servers))
    for team_id in (_TEAM_A, _TEAM_B):
        await events.prefetch(team_id)
        await _emit(db, events, team_id)

    await _pass(db, events, servers)

    assert sorted((seen["host"], seen["team"], seen["path"]) for seen in servers.received) == [
        (f"{_NAME_A}:{servers.site.tls.port}", _TEAM_A, "/api/v1/events/app"),
        (f"{_NAME_B}:{servers.site.tls.port}", _TEAM_B, "/api/v1/events/app"),
    ]
    for seen in servers.received:
        # The audience is the server's origin; the path carries the mount.
        assert seen["signed"]["aud"] == f"https://{seen['host']}"
        assert seen["signed"]["path"] == "/api/v1/events/app"
        assert seen["signed"]["team_id"] == seen["team"]
        assert seen["body"] == app_event_body(**_EVENT)
    assert {state for _, state, _ in await _deliveries(db)} == {"delivered"}


async def test_a_cold_route_blocks_the_event_and_the_write_still_commits(
    db, registry, servers, teams, seed, clock
) -> None:
    events = _events(seed, _directory(registry, clock), _reach(servers))

    event_id = await _emit(db, events, _TEAM_A)

    assert (await _producer(db, event_id))["route"] == {
        "v": 1, "mode": "blocked", "reason": "route_unresolved",
    }
    # A later refresh that could resolve the team never routes it.
    await _pass(db, events, servers)
    assert await _deliveries(db) == [("app-events:blocked", "cancelled", None)]
    assert servers.received == []


async def test_a_route_changed_before_the_first_materialization_is_not_followed(
    db, registry, servers, teams, seed, clock
) -> None:
    directory = _directory(registry, clock)
    events = _events(seed, directory, _reach(servers))
    await events.prefetch(_TEAM_A)
    await _emit(db, events, _TEAM_A)

    # The team moves to the other server before the drain first sees the event.
    await registry.publish_team_server(
        _TEAM_A, teams[_TEAM_A], server_url=servers.origin(_NAME_B) + "/api",
        issued_at=datetime.now(UTC) - timedelta(minutes=1),
    )
    clock.now += seconds_to_ns(61)
    await _pass(db, events, servers)

    assert servers.received == []
    assert await _deliveries(db) == [("app-events:team-server", "pending", "route_changed")]


async def test_a_route_changed_between_attempts_stalls_and_is_never_re_signed(
    db, registry, servers, teams, seed, clock
) -> None:
    directory = _directory(registry, clock)
    events = _events(seed, directory, _reach(servers))
    await events.prefetch(_TEAM_A)
    await _emit(db, events, _TEAM_A)
    servers.status = 503
    await _pass(db, events, servers)
    assert len(servers.received) == 1

    await registry.publish_team_server(
        _TEAM_A, teams[_TEAM_A], server_url=servers.origin(_NAME_B) + "/api",
        issued_at=datetime.now(UTC) - timedelta(minutes=1),
    )
    clock.now += seconds_to_ns(61)
    servers.status = 202
    await db.execute("UPDATE {{tables.outbox_deliveries}} SET next_attempt_at = NOW()")
    await _pass(db, events, servers)

    assert len(servers.received) == 1
    assert await _deliveries(db) == [("app-events:team-server", "pending", "route_changed")]


async def test_a_verification_past_its_freshness_is_not_used(
    db, registry, servers, teams, seed, clock
) -> None:
    directory = _directory(registry, clock)
    events = _events(seed, directory, _reach(servers))
    await events.prefetch(_TEAM_A)
    await _emit(db, events, _TEAM_A)

    # The verification expires between the refresh and the send.
    clock.now += seconds_to_ns(61)
    await _pass(db, events, servers, refresh=False)

    assert servers.received == []
    assert await _deliveries(db) == [("app-events:team-server", "pending", "route_unverified")]


async def test_a_team_on_another_registry_is_refused_with_no_fallback(
    db, registry, servers, teams, seed, clock
) -> None:
    async def other_registry(domain: str) -> str:
        return "https://other-registry.example"

    events = _events(seed, _directory(registry, clock, other_registry), _reach(servers))
    assert await events.prefetch(_TEAM_A) is False

    event_id = await _emit(db, events, _TEAM_A)
    await _pass(db, events, servers)

    assert (await _producer(db, event_id))["route"]["mode"] == "blocked"
    assert servers.received == []


@pytest.mark.parametrize(
    "route",
    [
        {"v": 1, "mode": "team-server"},
        {"v": 2, "mode": "team-server", "registry": REGISTRY_URL, "team_id": _TEAM_A,
         "team_did_key": "did:key:z", "server_url": "https://a.coord.test/api"},
        {"v": 1, "mode": "elsewhere"},
        "team-server",
    ],
)
async def test_a_new_event_with_malformed_route_metadata_is_refused(
    db, registry, servers, teams, seed, clock, route
) -> None:
    events = _events(seed, _directory(registry, clock), _reach(servers))
    async with db.transaction() as tx:
        await enqueue(tx, _event(_TEAM_A, {"route": route}))

    await _pass(db, events, servers)

    assert await _deliveries(db) == [("app-events:refused", "cancelled", None)]
    assert servers.received == []


async def test_a_route_pinned_to_another_team_is_refused(
    db, registry, servers, teams, seed, clock
) -> None:
    directory = _directory(registry, clock)
    events = _events(seed, directory, _reach(servers))
    await events.prefetch(_TEAM_B)
    async with db.transaction() as tx:
        await events.emit(tx, team_id=_TEAM_B, **_EVENT)
    pinned_b = await db.fetch_value("SELECT producer FROM {{tables.outbox_events}}")
    # Team A's event carrying team B's route.
    async with db.transaction() as tx:
        await enqueue(
            tx,
            _event(_TEAM_A, json.loads(pinned_b) if isinstance(pinned_b, str) else dict(pinned_b)),
        )

    await _pass(db, events, servers)

    delivered = [seen["team"] for seen in servers.received]
    assert delivered == [_TEAM_B]
    assert ("app-events:refused", "cancelled", None) in await _deliveries(db)


async def test_a_held_post_is_bounded_retried_and_sent_nowhere_else(
    db, registry, servers, teams, seed, clock
) -> None:
    directory = _directory(registry, clock)
    events = _events(seed, directory, _reach(servers), app_emit_timeout_seconds=0.5)
    await events.prefetch(_TEAM_A)
    await _emit(db, events, _TEAM_A)
    servers.hold = 3.0

    started = asyncio.get_running_loop().time()
    await _pass(db, events, servers)

    # The send gave up within its bound, and the delivery waits to be retried
    # on the same pinned route.
    assert asyncio.get_running_loop().time() - started < 2.5
    [(target, state, error)] = await _deliveries(db)
    assert (target, state) == ("app-events:team-server", "pending")
    assert error is not None
    assert [seen["host"] for seen in servers.received] == [f"{_NAME_A}:{servers.site.tls.port}"]


async def test_competing_drains_send_each_pinned_event_once(
    db, registry, servers, teams, seed, clock
) -> None:
    directory = _directory(registry, clock)
    events = _events(seed, directory, _reach(servers))
    for team_id in (_TEAM_A, _TEAM_B):
        await events.prefetch(team_id)
        await _emit(db, events, team_id)
    servers.hold = 0.3

    await asyncio.gather(*(_pass(db, events, servers) for _ in range(3)))

    assert sorted(seen["team"] for seen in servers.received) == [_TEAM_A, _TEAM_B]
    assert {state for _, state, _ in await _deliveries(db)} == {"delivered"}


async def test_fixed_origin_events_drain_on_their_original_route_in_every_state(
    db, registry, servers, teams, seed, clock
) -> None:
    fixed = servers.origin(_NAME_A)
    # Fixed mode, as the deployment ran before: one event materialized and
    # waiting on a retry, one not yet materialized.
    legacy = AppEvents.from_settings(
        ExampleSettings(
            _env_file=None, app_events_origin=fixed, app_emit_kid=_KID,
            app_emit_key_seed_hex=seed,
        ),
        _manifest(seed),
    )
    await _emit(db, legacy, _TEAM_A)
    servers.status = 503
    await _pass(db, legacy, servers)
    await _emit(db, legacy, _TEAM_B)
    # Both stored as fixed-mode writers store them: with no route.
    producers = [
        await _producer(db, row["event_id"])
        for row in await db.fetch_all("SELECT event_id FROM {{tables.outbox_events}}")
    ]
    assert len(producers) == 2 and all("route" not in producer for producer in producers)

    # The emitter switches to per-team routes, keeping the fixed origin
    # until its events drain; a new event takes its team's own route.
    directory = _directory(registry, clock)
    routed = _events(seed, directory, _reach(servers), app_events_origin=fixed)
    await routed.prefetch(_TEAM_B)
    await _emit(db, routed, _TEAM_B)
    servers.status = 202
    servers.received.clear()
    await db.execute("UPDATE {{tables.outbox_deliveries}} SET next_attempt_at = NOW()")
    await _pass(db, routed, servers)

    assert sorted((seen["team"], seen["host"], seen["path"]) for seen in servers.received) == [
        (_TEAM_A, f"{_NAME_A}:{servers.site.tls.port}", "/v1/events/app"),
        (_TEAM_B, f"{_NAME_A}:{servers.site.tls.port}", "/v1/events/app"),
        (_TEAM_B, f"{_NAME_B}:{servers.site.tls.port}", "/api/v1/events/app"),
    ]


async def test_switching_back_to_fixed_routing_keeps_valid_pinned_work_in_both_states(
    db, registry, servers, teams, seed, clock
) -> None:
    directory = _directory(registry, clock)
    reach = _reach(servers)
    routed = _events(seed, directory, reach)
    # A pinned event the drain picked up and is retrying, and one it has
    # not picked up yet.
    await routed.prefetch(_TEAM_A)
    await _emit(db, routed, _TEAM_A)
    servers.status = 503
    await _pass(db, routed, servers)
    await routed.prefetch(_TEAM_B)
    await _emit(db, routed, _TEAM_B)
    # A fixed-origin neighbour, and a pin of a registry this deployment
    # does not verify against.
    async with db.transaction() as tx:
        await enqueue(tx, _event(_TEAM_A, {}))
        await enqueue(
            tx,
            _event(
                _TEAM_A,
                {"route": {**(await _producer(db, (await db.fetch_value(
                    "SELECT event_id FROM {{tables.outbox_events}} WHERE team_id = $1"
                    " AND producer ? 'route' LIMIT 1", _TEAM_A,
                ))))["route"], "registry": "https://other-registry.example"}},
            ),
        )

    # The deployment switches back to the fixed origin.
    fixed = servers.origin(_NAME_A)
    switched = AppEvents.from_settings(
        ExampleSettings(
            _env_file=None, app_events_origin=fixed, app_emit_kid=_KID,
            app_emit_key_seed_hex=seed,
        ),
        _manifest(seed),
        directory=directory,
        reach=reach,
    )
    servers.status = 202
    servers.received.clear()
    await db.execute("UPDATE {{tables.outbox_deliveries}} SET next_attempt_at = NOW()")
    await _pass(db, switched, servers)

    port = servers.site.tls.port
    assert sorted((seen["team"], seen["host"], seen["path"]) for seen in servers.received) == [
        (_TEAM_A, f"{_NAME_A}:{port}", "/api/v1/events/app"),
        (_TEAM_A, f"{_NAME_A}:{port}", "/v1/events/app"),
        (_TEAM_B, f"{_NAME_B}:{port}", "/api/v1/events/app"),
    ]
    assert ("app-events:refused", "cancelled", None) in await _deliveries(db)


async def test_without_its_fixed_origin_a_fixed_origin_event_waits_and_goes_nowhere_else(
    db, registry, servers, teams, seed, clock
) -> None:
    async with db.transaction() as tx:
        await enqueue(tx, _event(_TEAM_A, {}))
    events = _events(seed, _directory(registry, clock), _reach(servers))
    await events.prefetch(_TEAM_A)

    await _pass(db, events, servers)

    assert servers.received == []
    assert await _deliveries(db) == []
    assert await events.fixed_origin_backlog(db) == 1


def _event(team_id: str, producer: dict[str, Any]) -> OutboxEvent:
    return OutboxEvent(
        event_id=mint_event_id(),
        team_id=team_id,
        kind=_EVENT["event_type"],
        occurred_at=datetime.now(UTC),
        payload=app_event_body(**_EVENT),
        producer=producer,
        channel=APP_EVENTS_CHANNEL,
    )


async def test_a_team_server_app_does_not_start_without_its_fixed_origin_while_its_events_remain(
    tmp_path, registry, seed, test_db_factory
) -> None:
    from aweb_naapp.manifest import write_manifest_file
    from aweb_naapp.runtime.app import NaappRuntime

    database_url = (await test_db_factory.create_db(suffix="naapp_routing_app")).config.get_dsn()
    manifest_path = tmp_path / "aweb-app.json"
    write_manifest_file(
        manifest_path,
        {
            "manifest_version": 1,
            "app": {"id": "example", "origin": "https://example.test"},
            "tools": [],
            "event_emitters": [{"kid": _KID}],
        },
    )
    migrations = tmp_path / "migrations"
    migrations.mkdir()

    def runtime() -> NaappRuntime:
        settings = ExampleSettings(
            _env_file=None, app_events_routing="team-server", app_emit_kid=_KID,
            app_emit_key_seed_hex=seed, database_url=database_url,
            awid_registry_url=REGISTRY_URL, awid_service_token=SERVICE_TOKEN,
        )
        return NaappRuntime(
            settings, module_name="example", migrations_path=migrations,
            manifest_path=manifest_path, awid_transport=registry.transport,
        )

    first = runtime()
    app = FastAPI(lifespan=first.lifespan)
    async with app.router.lifespan_context(app):
        # An event a fixed-origin writer enqueued, still undrained.
        async with first.db().transaction() as tx:
            await enqueue(tx, _event(_TEAM_A, {}))

    second = runtime()
    restarted = FastAPI(lifespan=second.lifespan)
    with pytest.raises(RuntimeError, match="EXAMPLE_APP_EVENTS_ORIGIN"):
        async with restarted.router.lifespan_context(restarted):
            pass


async def test_an_app_that_stops_emitting_does_not_start_while_pinned_events_remain(
    tmp_path, registry, seed, test_db_factory
) -> None:
    from aweb_naapp.manifest import write_manifest_file
    from aweb_naapp.runtime.app import NaappRuntime

    database_url = (await test_db_factory.create_db(suffix="naapp_routing_off")).config.get_dsn()
    manifest_path = tmp_path / "aweb-app.json"
    write_manifest_file(
        manifest_path,
        {"manifest_version": 1, "app": {"id": "example", "origin": "https://example.test"},
         "tools": []},
    )
    migrations = tmp_path / "migrations"
    migrations.mkdir()

    def runtime() -> NaappRuntime:
        # No app-events origin and no team-server routing: it emits nothing.
        return NaappRuntime(
            ExampleSettings(
                _env_file=None, database_url=database_url, awid_registry_url=REGISTRY_URL,
                awid_service_token=SERVICE_TOKEN,
            ),
            module_name="example", migrations_path=migrations, manifest_path=manifest_path,
            awid_transport=registry.transport,
        )

    first = runtime()
    app = FastAPI(lifespan=first.lifespan)
    async with app.router.lifespan_context(app):
        async with first.db().transaction() as tx:
            await enqueue(
                tx,
                _event(_TEAM_A, {"route": {
                    "v": 1, "mode": "team-server", "registry": REGISTRY_URL, "team_id": _TEAM_A,
                    "team_did_key": "did:key:z6Mk", "server_url": "https://a.coord.test/api",
                }}),
            )

    second = runtime()
    restarted = FastAPI(lifespan=second.lifespan)
    with pytest.raises(RuntimeError, match="EXAMPLE_APP_EVENTS_ROUTING"):
        async with restarted.router.lifespan_context(restarted):
            pass
