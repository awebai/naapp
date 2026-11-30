"""A team key a naapp admitted is not replaced by an unsigned registry answer.

The registry operator is modelled by writing the registry's own tables: that
is exactly the power the threat gives it. Rotation goes through the real AWID
route. Two caches share the database pins, standing for the same app before
and after its in-memory facts expired or the process restarted. DNS, the root
the namespace controller is checked against, is the one answer the tests supply.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from aweb_naapp_testing import Member, did_key
from awid.signing import canonical_json_bytes, sign_message
from awid_service.testing import REGISTRY_URL, SERVICE_TOKEN, dns_naming
from fastapi import HTTPException
from nacl.signing import SigningKey
from pgdbm import AsyncMigrationManager

import aweb_naapp.runtime
from aweb_naapp.runtime.team_auth import AWIDTeamCache
from aweb_naapp.runtime.team_key_pins import DatabaseTeamKeyPins
from tests.runtime.conftest import relying_app

ORIGIN = "https://app.example.com"
TEAM_ID = "backend:example.com"
MIGRATIONS = Path(aweb_naapp.runtime.__file__).parent / "migrations"


@pytest.fixture
async def pins_db(test_db_factory):
    db = await test_db_factory.create_db(suffix="naapp_team_key_pins")
    await AsyncMigrationManager(
        db, migrations_path=str(MIGRATIONS), module_name="aweb_naapp"
    ).apply_pending_migrations()
    return db


@pytest.fixture
async def namespace_key(registry) -> SigningKey:
    key = SigningKey.generate()
    await registry.ensure_namespace(domain="example.com", controller=bytes(key))
    return key


@pytest.fixture(params=["certificate_status", "team_history"])
def team_cache(request, registry, pins_db, namespace_key):
    service_token = SERVICE_TOKEN if request.param == "team_history" else None

    def make(*, enforce: bool = True) -> AWIDTeamCache:
        return AWIDTeamCache(
            registry_url=REGISTRY_URL,
            ttl_seconds=60,
            transport=registry.transport,
            service_token=service_token,
            team_key_pins=DatabaseTeamKeyPins(lambda: pins_db),
            txt_resolver=dns_naming("example.com", namespace_key),
            enforce_team_key_pins=enforce,
        )

    return make


async def _rotate(
    registry, controller: SigningKey, expected_team_did_key: str, new_team_did_key: str
) -> None:
    timestamp = datetime.now(UTC).isoformat()
    body = {
        "expected_team_did_key": expected_team_did_key,
        "new_team_did_key": new_team_did_key,
    }
    claims = {
        "domain": "example.com",
        "operation": "rotate_team_key",
        "name": "backend",
        **body,
    }
    signature = sign_message(
        bytes(controller), canonical_json_bytes({**claims, "timestamp": timestamp})
    )
    async with httpx.AsyncClient(transport=registry.transport, base_url=REGISTRY_URL) as client:
        response = await client.post(
            "/v1/namespaces/example.com/teams/backend/rotate",
            json=body,
            headers={
                "Authorization": f"DIDKey {did_key(controller)} {signature}",
                "X-AWEB-Timestamp": timestamp,
            },
        )
    assert response.status_code == 200, response.text


async def _get(registry, cache: AWIDTeamCache, member: Member):
    async with relying_app(registry, public_origin=ORIGIN, cache=cache) as (client, _):
        return await client.get(
            "/v1/items", headers=member.headers(aud=ORIGIN, method="GET", path="/v1/items")
        )


async def _admitted(registry, team_cache) -> Member:
    member = Member(team_id=TEAM_ID)
    await registry.add_team(TEAM_ID, member.team_did_key, visibility="public")
    await registry.add_certificate(member.certificate(), team_key=member.team_key)
    admitted = await _get(registry, team_cache(), member)
    assert admitted.status_code == 200, admitted.text
    return member


async def test_substituted_registry_team_key_does_not_admit_a_forged_member(
    registry, team_cache, pins_db
):
    member = await _admitted(registry, team_cache)
    forger = Member(team_id=TEAM_ID, alias="mallory", certificate_id="forged-mallory")
    await registry.rotate_team_key(TEAM_ID, forger.team_did_key)
    await registry.add_certificate(forger.certificate(), team_key=forger.team_key)

    forged = await _get(registry, team_cache(), forger)

    assert forged.status_code == 401, forged.text
    assert forged.json()["detail"]["code"] == "team_key_unverified"
    pinned = await pins_db.fetch_value(
        "SELECT team_did_key FROM {{tables.team_key_pins}} WHERE team_id = $1", TEAM_ID
    )
    assert pinned == member.team_did_key


async def test_rotation_signed_by_the_dns_controller_moves_the_pin(
    registry, team_cache, pins_db, namespace_key
):
    member = await _admitted(registry, team_cache)
    await registry.ensure_namespace(domain="example.com", controller=bytes(namespace_key))
    rotated = Member(team_id=TEAM_ID, alias="dave", certificate_id="rotated-dave")
    await _rotate(registry, namespace_key, member.team_did_key, rotated.team_did_key)
    await registry.add_certificate(rotated.certificate(), team_key=rotated.team_key)

    cache = team_cache()
    accepted = await _get(registry, cache, rotated)
    former = await _get(registry, cache, member)

    assert accepted.status_code == 200, accepted.text
    assert former.status_code == 401, former.text
    pin = await pins_db.fetch_one(
        "SELECT * FROM {{tables.team_key_pins}} WHERE team_id = $1", TEAM_ID
    )
    assert pin["team_did_key"] == rotated.team_did_key
    assert pin["team_key_act_at"] is not None


async def test_rotation_by_a_controller_dns_does_not_name_is_refused(registry, team_cache, pins_db):
    member = await _admitted(registry, team_cache)
    registry_controller = SigningKey.generate()
    # The registry operator can substitute its row; the independent DNS key stays fixed.
    await registry.db.execute(
        "UPDATE {{tables.dns_namespaces}} SET controller_did=$1 WHERE domain='example.com'",
        did_key(registry_controller),
    )
    forger = Member(team_id=TEAM_ID, alias="mallory", certificate_id="forged-mallory")
    await _rotate(registry, registry_controller, member.team_did_key, forger.team_did_key)
    await registry.add_certificate(forger.certificate(), team_key=forger.team_key)

    forged = await _get(registry, team_cache(), forger)

    assert forged.status_code == 401, forged.text
    assert forged.json()["detail"]["code"] == "team_key_unverified"
    pinned = await pins_db.fetch_value(
        "SELECT team_did_key FROM {{tables.team_key_pins}} WHERE team_id = $1", TEAM_ID
    )
    assert pinned == member.team_did_key


async def test_before_enforcement_a_mismatch_is_logged_and_moves_the_pin(
    registry, team_cache, pins_db, caplog
):
    member = await _admitted(registry, team_cache)
    substituted = Member(team_id=TEAM_ID, alias="measured", certificate_id="measured-1")
    await registry.rotate_team_key(TEAM_ID, substituted.team_did_key)
    await registry.add_certificate(substituted.certificate(), team_key=substituted.team_key)

    with caplog.at_level(logging.WARNING, logger="awid.team_key_acts"):
        # The staged measuring mode serves the registry's key, as before pinning.
        response = await _get(registry, team_cache(enforce=False), substituted)

    assert response.status_code == 200, response.text
    pinned = await pins_db.fetch_value(
        "SELECT team_did_key FROM {{tables.team_key_pins}} WHERE team_id = $1", TEAM_ID
    )
    # The key certificates were verified under is the team's one current key here.
    assert pinned == substituted.team_did_key
    lines = [r.getMessage() for r in caplog.records if r.getMessage().startswith("team_key_pin_")]
    assert lines == [
        f"team_key_pin_mismatch team={TEAM_ID} pinned={member.team_did_key} "
        f"served={substituted.team_did_key} reason=no_act enforced=false",
        f"team_key_pin_moved_without_act team={TEAM_ID} from={member.team_did_key} to={substituted.team_did_key} reason=no_act",
    ]


class _CountingTransport(httpx.AsyncBaseTransport):
    """The registry transport, counting team-key act reads."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner
        self.act_reads = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/key-act"):
            self.act_reads += 1
        return await self._inner.handle_async_request(request)


async def test_a_served_key_the_act_does_not_name_keeps_the_pin_with_one_act_read(
    registry, pins_db, namespace_key
):
    await registry.ensure_namespace(domain="example.com", controller=bytes(namespace_key))
    first = Member(team_id=TEAM_ID)
    await registry.add_team(TEAM_ID, first.team_did_key, visibility="public")
    current = Member(team_id=TEAM_ID, alias="steady", certificate_id="steady-1")
    transport = _CountingTransport(registry.transport)
    # Team facts are re-read on every request, so each one sees the served key.
    cache = AWIDTeamCache(
        registry_url=REGISTRY_URL,
        ttl_seconds=0,
        transport=transport,
        team_key_pins=DatabaseTeamKeyPins(lambda: pins_db),
        txt_resolver=dns_naming("example.com", namespace_key),
        enforce_team_key_pins=True,
    )
    await _rotate(registry, namespace_key, first.team_did_key, current.team_did_key)
    await registry.add_certificate(current.certificate(), team_key=current.team_key)
    assert (await _get(registry, cache, current)).status_code == 200
    # The registry serves another key beside its genuine latest act, whose
    # signed bytes name the pinned key.
    substituted = Member(team_id=TEAM_ID, alias="other").team_did_key
    await registry.rotate_team_key(TEAM_ID, substituted)
    await registry.db.execute(
        "UPDATE {{tables.team_key_acts}} SET team_did_key = $1 WHERE team_did_key = $2",
        substituted,
        current.team_did_key,
    )
    reads_before = transport.act_reads

    statuses = [(await _get(registry, cache, current)).status_code for _ in range(5)]

    assert statuses == [200] * 5
    assert transport.act_reads - reads_before == 1
    pinned = await pins_db.fetch_value(
        "SELECT team_did_key FROM {{tables.team_key_pins}} WHERE team_id = $1", TEAM_ID
    )
    assert pinned == current.team_did_key


# A cold team: one this app has never pinned. Its key is the one the namespace
# controller that DNS names signed, read from the anonymous key act, never the
# key the registry serves alone.


async def _cold_get(registry, cache: AWIDTeamCache, member: Member):
    admitted: list[str] = []

    async def admit(_request, principal) -> None:
        admitted.append(principal.alias)

    async with relying_app(registry, public_origin=ORIGIN, cache=cache, on_principal=admit) as (
        client,
        _,
    ):
        response = await client.get(
            "/v1/items", headers=member.headers(aud=ORIGIN, method="GET", path="/v1/items")
        )
    return response, admitted


async def _private_team(registry, namespace_key: SigningKey) -> Member:
    member = Member(team_id=TEAM_ID)
    await registry.add_team(
        TEAM_ID, member.team_did_key, visibility="private", namespace_controller=namespace_key
    )
    await registry.add_certificate(member.certificate(), team_key=member.team_key)
    return member


async def _pin(pins_db) -> str | None:
    return await pins_db.fetch_value(
        "SELECT team_did_key FROM {{tables.team_key_pins}} WHERE team_id = $1", TEAM_ID
    )


async def test_a_cold_private_team_is_pinned_to_the_key_its_dns_controller_signed(
    registry, team_cache, pins_db, namespace_key
):
    member = await _private_team(registry, namespace_key)

    response, admitted = await _cold_get(registry, team_cache(), member)

    assert response.status_code == 200, response.text
    assert admitted == [member.alias]
    assert await _pin(pins_db) == member.team_did_key


async def test_a_creation_act_signed_by_a_key_dns_does_not_name_is_refused_before_any_effect(
    registry, team_cache, pins_db, namespace_key
):
    member = await _private_team(registry, namespace_key)
    cache = team_cache()
    # DNS names another controller than the one that signed the team's creation.
    cache._txt_resolver = dns_naming("example.com", SigningKey.generate())

    response, admitted = await _cold_get(registry, cache, member)

    assert response.status_code == 401, response.text
    assert response.json()["detail"]["code"] == "team_key_unverified"
    assert admitted == []
    assert await _pin(pins_db) is None


async def test_a_cold_team_key_no_act_names_is_refused_before_any_effect(
    registry, team_cache, pins_db, namespace_key
):
    created = await _private_team(registry, namespace_key)
    # The registry's operator replaces the key with no controller act behind it.
    served = Member(team_id=TEAM_ID, alias="mallory", certificate_id="served-mallory")
    await registry.rotate_team_key(TEAM_ID, served.team_did_key)
    await registry.add_certificate(served.certificate(), team_key=served.team_key)

    response, admitted = await _cold_get(registry, team_cache(), served)

    assert response.status_code == 401, response.text
    assert response.json()["detail"]["code"] == "team_key_unverified"
    assert admitted == []
    assert await _pin(pins_db) is None
    assert created.team_did_key != served.team_did_key


async def test_a_cold_cache_takes_the_key_the_latest_controller_act_moved_to(
    registry, team_cache, pins_db, namespace_key
):
    first = await _private_team(registry, namespace_key)
    moved = Member(team_id=TEAM_ID, alias="dave", certificate_id="moved-dave")
    await registry.rotate_team_key_by_controller(TEAM_ID, moved.team_did_key, namespace_key)
    await registry.add_certificate(moved.certificate(), team_key=moved.team_key)

    response, admitted = await _cold_get(registry, team_cache(), moved)
    stale, stale_admitted = await _cold_get(registry, team_cache(), first)

    assert response.status_code == 200, response.text
    assert admitted == [moved.alias]
    assert await _pin(pins_db) == moved.team_did_key
    assert stale.status_code == 401, stale.text
    assert stale_admitted == []


async def test_a_private_team_key_is_read_cold_without_a_registry_credential(
    registry, pins_db, namespace_key
):
    member = await _private_team(registry, namespace_key)
    cache = AWIDTeamCache(
        registry_url=REGISTRY_URL,
        ttl_seconds=60,
        transport=registry.transport,
        team_key_pins=DatabaseTeamKeyPins(lambda: pins_db),
        txt_resolver=dns_naming("example.com", namespace_key),
        enforce_team_key_pins=True,
    )

    assert await cache.current_team_did_key(TEAM_ID) == member.team_did_key
    assert (await cache.get(TEAM_ID)).team_did_key == member.team_did_key


async def test_a_pinned_teams_key_no_act_names_any_more_is_refused_by_name(
    registry, pins_db, namespace_key
):
    """The registry answers one 404 for an unknown team and for a key no act
    names. A team this app has pinned is not unknown: the registry has replaced
    its key without its controller, so the read is refused by name."""
    member = await _private_team(registry, namespace_key)
    cache = AWIDTeamCache(
        registry_url=REGISTRY_URL,
        ttl_seconds=60,
        transport=registry.transport,
        team_key_pins=DatabaseTeamKeyPins(lambda: pins_db),
        txt_resolver=dns_naming("example.com", namespace_key),
        enforce_team_key_pins=True,
    )
    assert await cache.current_team_did_key(TEAM_ID) == member.team_did_key
    await registry.rotate_team_key(TEAM_ID, Member(team_id=TEAM_ID, alias="mallory").team_did_key)

    with pytest.raises(HTTPException) as refused:
        await cache.current_team_did_key(TEAM_ID)

    assert (refused.value.status_code, refused.value.detail["code"]) == (401, "team_key_unverified")
    assert await _pin(pins_db) == member.team_did_key
