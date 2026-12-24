"""A credential handoff may return to the team server's verified origin
(human-confirmation-from-aw.md, "Custodial return: credential only").

Real AWID routes and records on real PostgreSQL; the start is team-auth v2
signed by the principal's own did:aw. Every refusal leaves no handoff.
"""

from datetime import UTC, datetime, timedelta

import httpx
import pytest
from aweb_naapp_testing import REGISTRY_URL, SERVICE_TOKEN, Member
from awid.registry import RegistryClient
from awid.team_server_record import record_signing_bytes
from awid_service.testing import dns_naming, signed_team_server_record
from fastapi import FastAPI, Request
from nacl.signing import SigningKey

from aweb_naapp.console import ClientIdentity, LoginLimiter
from aweb_naapp.console.handoff_store import HandoffStore, handoff_start_router
from aweb_naapp.runtime.origins import split_origins
from aweb_naapp.runtime.team_auth import AWIDTeamCache, authenticate_request
from aweb_naapp.runtime.team_server import TeamServerDirectory
from tests.console.test_handoff_authenticated_start import API, post_start
from tests.console.test_handoff_store import ORIGIN, handoff_db, start_body

__all__ = ["handoff_db"]

TEAM_ID = "people:custodial.example"
NAMESPACE_KEY = SigningKey.generate()
# The team's namespace controller, as DNS names it.
DNS = dns_naming("custodial.example", NAMESPACE_KEY)
SERVER_URL = "https://coord.people.example/api"
RETURN = "https://coord.people.example/aweb/handoff-return"


class Unreachable(httpx.AsyncBaseTransport):
    async def handle_async_request(self, request):
        raise httpx.ConnectError("the registry cannot be reached", request=request)


class ServerError(httpx.AsyncBaseTransport):
    async def handle_async_request(self, request):
        return httpx.Response(500, request=request)


async def no_override(domain: str) -> str | None:
    return None


@pytest.fixture
async def member(registry):
    member = Member(team_id=TEAM_ID)
    member.extra_cert_fields = {"member_did_aw": await registry.register_did(member.member_key)}
    await registry.add_team(member.team_id, member.team_did_key, namespace_controller=NAMESPACE_KEY)
    await registry.add_certificate(member.certificate(), team_key=member.team_key)
    return member


def start_app(handoff_db, registry, *, transport=None):
    cache = AWIDTeamCache(
        registry_url=REGISTRY_URL,
        ttl_seconds=60,
        service_token=SERVICE_TOKEN,
        transport=registry.transport,
        txt_resolver=DNS,
    )

    identity = RegistryClient(REGISTRY_URL, transport=registry.transport)

    async def principal(request: Request):
        return await authenticate_request(
            request, public_origin=API, team_cache=cache, identity_registry=identity
        )

    api = FastAPI()
    api.include_router(
        handoff_start_router(
            store=HandoffStore(handoff_db),
            principal=principal,
            limiter=LoginLimiter(
                handoff_db,
                client_identity=ClientIdentity(),
                limit=100,
                window=timedelta(minutes=1),
            ),
            team_servers=TeamServerDirectory(
                team_cache=cache,
                transport=transport or registry.transport,
                registry_override=no_override,
            ),
        )
    )
    return split_origins(api, FastAPI(), agent_origin=API, human_origin=ORIGIN)


def credential_body(member, redirect_uri, purpose="credential"):
    body = start_body(purpose=purpose, redirect_uri=redirect_uri)
    body["scope"]["principal"] = member.extra_cert_fields["member_did_aw"]
    return body


async def handoffs(handoff_db):
    return await handoff_db.fetch_value("SELECT count(*) FROM {{tables.console_handoffs}}")


async def publish(registry, member, server_url=SERVER_URL):
    await registry.publish_team_server(
        member.team_id,
        member.team_key,
        server_url=server_url,
        issued_at=datetime.now(UTC) - timedelta(minutes=1),
    )


async def refused(app, member, body, handoff_db):
    response = await post_start(app, member, body)
    assert (response.status_code, response.json()) == (
        400,
        {"detail": "redirect_uri_refused"},
    )
    assert await handoffs(handoff_db) == 0


async def test_a_credential_start_returns_to_the_verified_team_server_origin(
    handoff_db, registry, member
):
    await publish(registry, member)
    app = start_app(handoff_db, registry)

    response = await post_start(app, member, credential_body(member, RETURN))

    assert response.status_code == 201, response.text
    assert (
        await handoff_db.fetch_value("SELECT redirect_uri FROM {{tables.console_handoffs}}")
        == RETURN
    )


async def test_a_loopback_credential_start_is_unchanged(handoff_db, registry, member):
    app = start_app(handoff_db, registry)
    body = credential_body(member, "http://127.0.0.1:54321/callback")

    assert (await post_start(app, member, body)).status_code == 201
    assert await handoffs(handoff_db) == 1


@pytest.mark.parametrize(
    "redirect_uri",
    [
        "https://other.people.example/aweb/handoff-return",  # another host
        "https://coord.people.example:8443/aweb/handoff-return",  # another port
        "http://coord.people.example/aweb/handoff-return",  # http on its host
        "https://coord.people.example/aweb/handoff-return?next=1",  # query
        "https://coord.people.example/aweb/handoff-return#done",  # fragment
        "https://person@coord.people.example/aweb/handoff-return",  # userinfo
        "https://Coord.people.example/aweb/handoff-return",  # not canonical: host case
        "https://coord.people.example:443/aweb/handoff-return",  # not canonical: port
        "https://coord.people.example/aweb/handoff%2Dreturn",  # percent-encoding
        "https://coord.people.example/aweb/handoff!return",  # outside the path set
        "https://coord.people.example",  # no path
    ],
)
async def test_a_return_outside_the_record_s_origin_is_refused(
    handoff_db, registry, member, redirect_uri
):
    await publish(registry, member)
    await refused(
        start_app(handoff_db, registry), member, credential_body(member, redirect_uri), handoff_db
    )


async def test_a_team_without_a_record_is_refused(handoff_db, registry, member):
    await refused(
        start_app(handoff_db, registry), member, credential_body(member, RETURN), handoff_db
    )


async def store_record(registry, member, key, server_url):
    """A record held by the registry as is, which the app verifies itself."""
    record = signed_team_server_record(
        member.team_id,
        key,
        server_url=server_url,
        issued_at=datetime.now(UTC) - timedelta(minutes=1),
    )
    await registry.db.execute(
        """
        INSERT INTO {{tables.team_server_records}}
            (team_uuid, record_json, signature, team_did_key, server_url, issued_at)
        SELECT team_uuid, $3, $4, team_did_key, $5, now() - interval '1 minute'
        FROM {{tables.teams}} WHERE domain = $1 AND name = $2
        """,
        "custodial.example",
        "people",
        record_signing_bytes(record["record"])[len(b"aweb.team-server/1\n") :].decode(),
        record["signature"],
        server_url,
    )


async def test_a_record_that_does_not_verify_is_refused(handoff_db, registry, member):
    # Signed by a key that is not the team's.
    await store_record(registry, member, SigningKey.generate(), SERVER_URL)
    await refused(
        start_app(handoff_db, registry), member, credential_body(member, RETURN), handoff_db
    )


async def test_an_http_loopback_record_matches_no_https_return(handoff_db, registry, member):
    # AWID allows an http loopback server_url in development; the app's own
    # verification accepts the record, and no https return can match it.
    await store_record(registry, member, member.team_key, "http://127.0.0.1:8000")
    await refused(
        start_app(handoff_db, registry),
        member,
        credential_body(member, "https://127.0.0.1:8000/aweb/handoff-return"),
        handoff_db,
    )


async def test_a_session_start_never_takes_an_https_return(handoff_db, registry, member):
    await publish(registry, member)
    await refused(
        start_app(handoff_db, registry),
        member,
        credential_body(member, RETURN, purpose="session"),
        handoff_db,
    )


async def test_an_unreachable_registry_is_unavailable_and_creates_nothing(
    handoff_db, registry, member
):
    await publish(registry, member)
    app = start_app(handoff_db, registry, transport=Unreachable())

    response = await post_start(app, member, credential_body(member, RETURN))

    assert (response.status_code, response.json()) == (
        503,
        {"detail": "team_server_record_unavailable"},
    )
    assert await handoffs(handoff_db) == 0


async def test_a_registry_server_error_is_unavailable_and_creates_nothing(
    handoff_db, registry, member
):
    await publish(registry, member)
    app = start_app(handoff_db, registry, transport=ServerError())

    response = await post_start(app, member, credential_body(member, RETURN))

    assert (response.status_code, response.json()) == (
        503,
        {"detail": "team_server_record_unavailable"},
    )
    assert await handoffs(handoff_db) == 0
