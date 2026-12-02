"""Tasks' member routes at the standing cutover, against the real AWID.

At the cutover every ordinary member request carries the registry-signed
standing statement in its v2 payload (docs/team-auth-envelope-v2.md,
"Ordinary member standing"), and a request whose statement does not prove
the member's standing is refused before it has any effect. The registry
issues the statement on the member's own signed certificate fetch, as
docs/awid-sot.md "Member standing statements" describes. The refusals are
the aweb server's: standing_required, standing_invalid, standing_denied and
standing_unavailable.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from aweb_naapp.runtime.event_emit import AppEvents
from aweb_naapp_testing import Member, did_key
from aweb_naapp_testing.redis_database import KeyRecordingRedis, redis_test_url
from awid.id_tree_requests import CONTROLLER_REQUEST_TYPE
from awid.signing import canonical_json_bytes, sign_message
from awid_service.testing import REGISTRY_URL, running_registry
from nacl.signing import SigningKey

from .test_app import ORIGIN, World, code
from .test_app import world_fixture as world_fixture
from .test_store import waiting_on_locks

STANDING_KEY = SigningKey.generate()


def configure_standing(monkeypatch, tmp_path, *, issue: bool = True) -> None:
    """The app past the cutover, with STANDING_KEY pinned for the registry's
    origin; the registry signs statements with it only when it ``issue``s."""
    if issue:
        key_file = tmp_path / "registry-standing-key.pem"
        key_file.write_bytes(
            b"-----BEGIN ED25519 PRIVATE KEY-----\n"
            + base64.b64encode(bytes(STANDING_KEY))
            + b"\n-----END ED25519 PRIVATE KEY-----\n"
        )
        monkeypatch.setenv("AWID_STANDING_SIGNING_KEY_FILE", str(key_file))
    monkeypatch.setenv("AWID_PUBLIC_ORIGINS", REGISTRY_URL)
    monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
    monkeypatch.setenv("AWEB_STANDING_KEY_PINS", json.dumps({REGISTRY_URL: did_key(STANDING_KEY)}))


@pytest.fixture(autouse=True)
def standing_cutover(monkeypatch, tmp_path):
    configure_standing(monkeypatch, tmp_path)


@pytest.fixture
async def coordination_registry(standing_cutover, test_db_factory):
    awid_db = await test_db_factory.create_db(suffix="standing_awid")
    async with KeyRecordingRedis.from_url(redis_test_url(), decode_responses=True) as redis:
        async with running_registry(awid_db.config.get_dsn(), redis=redis) as registry:
            yield registry


async def statement(world: World, member: Member) -> dict[str, Any]:
    """The member's standing statement, from its own signed certificate fetch."""
    name, domain = member.team_id.split(":", 1)
    path = f"/v1/namespaces/{domain}/teams/{name}/certificates/{member.certificate_id}"
    timestamp = datetime.now(UTC).isoformat()
    payload = canonical_json_bytes({
        "domain": domain, "operation": "read_team", "name": name, "timestamp": timestamp,
        "v": 2, "type": CONTROLLER_REQUEST_TYPE, "aud": REGISTRY_URL, "method": "GET",
        "path": path, "body_sha256": hashlib.sha256(b"").hexdigest(),
    })
    async with httpx.AsyncClient(
        transport=world.coordination.registry.transport, base_url=REGISTRY_URL
    ) as client:
        response = await client.get(path, headers={
            "Authorization": f"DIDKey {member.did_key} {sign_message(bytes(member.member_key), payload)}",
            "X-AWEB-Timestamp": timestamp,
            "X-AWEB-Signed-Payload": base64.urlsafe_b64encode(payload).rstrip(b"=").decode(),
        })
    assert response.status_code == 200, response.text
    issued = response.json().get("standing")
    assert issued is not None, response.text
    return issued


async def create(world: World, member: Member, standing: list[dict[str, Any]] | None) -> httpx.Response:
    data = json.dumps({"title": "Standing"}).encode()
    headers = member.headers(
        aud=ORIGIN, method="POST", path="/v1/tasks", body=data,
        payload_changes={"standing": standing},
    )
    headers["Content-Type"] = "application/json"
    return await world.client.post("/v1/tasks", content=data, headers=headers)


async def task_count(world: World) -> int:
    return await world.db.fetch_value("SELECT count(*) FROM {{tables.tasks}}")


async def test_a_member_request_without_a_statement_is_refused_before_any_effect(world: World) -> None:
    alice, _ = world.teams["ours"]

    response = await create(world, alice, None)

    assert (response.status_code, code(response)) == (401, "standing_required")
    assert await task_count(world) == 0


async def test_a_cold_app_admits_a_member_once_its_feed_reaches_the_statement(world: World) -> None:
    alice, _ = world.teams["ours"]
    issued = await statement(world, alice)

    # The first statement anchors the cold feed view; nothing is admitted on
    # a feed this process has not read.
    cold = await create(world, alice, [issued])
    assert (cold.status_code, code(cold)) == (503, "standing_unavailable")
    assert await task_count(world) == 0

    await world.runtime.member_standing().sync_once()
    admitted = await create(world, alice, [issued])

    assert admitted.status_code == 200, admitted.text
    assert await task_count(world) == 1


async def test_a_cold_app_anchors_only_a_statement_unexpired_at_its_latest_possible_time(
    world: World,
) -> None:
    alice, _ = world.teams["ours"]
    issued = await statement(world, alice)
    # True time may already be a day past now, beyond the statement's expiry.
    world.clock.uncertainty = timedelta(days=1)

    response = await create(world, alice, [issued])

    assert (response.status_code, code(response)) == (401, "standing_invalid")
    assert "expired" in response.text
    assert world.runtime.member_standing()._follower.view.resume_after() is None
    assert await task_count(world) == 0


async def test_another_members_statement_is_refused_before_any_effect(world: World) -> None:
    # A crossed binding: bob's statement on alice's signed request.
    alice, bob = world.teams["ours"]

    response = await create(world, alice, [await statement(world, bob)])

    assert (response.status_code, code(response)) == (401, "standing_invalid")
    assert await task_count(world) == 0


async def test_a_statement_signed_by_a_key_the_pin_does_not_name_is_refused(world: World) -> None:
    alice, _ = world.teams["ours"]
    issued = await statement(world, alice)
    claims = {name: value for name, value in issued.items() if name != "signature"}
    forged = {**claims, "signature": sign_message(bytes(SigningKey.generate()), canonical_json_bytes(claims))}

    response = await create(world, alice, [forged])

    assert (response.status_code, code(response)) == (401, "standing_invalid")
    assert await task_count(world) == 0


async def admitted_once(world: World, member: Member) -> dict[str, Any]:
    """The member's statement, admitted once its cold feed has been read."""
    issued = await statement(world, member)
    await create(world, member, [issued])
    await world.runtime.member_standing().sync_once()
    response = await create(world, member, [issued])
    assert response.status_code == 200, response.text
    return issued


async def test_a_revoked_member_is_denied_once_the_feed_shows_it(world: World) -> None:
    alice, _ = world.teams["ours"]
    issued = await admitted_once(world, alice)
    await world.coordination.registry.revoke(alice.certificate_id, team_id=alice.team_id)

    await world.runtime.member_standing().sync_once()
    response = await create(world, alice, [issued])

    assert (response.status_code, code(response)) == (403, "standing_denied")
    assert await task_count(world) == 1



async def effects(world: World) -> dict[str, int]:
    """Every row a create writes: its task, claim and history, the installation's
    next number and the emitted event's outbox row."""
    db = world.db
    return {
        "tasks": await db.fetch_value("SELECT count(*) FROM {{tables.tasks}}"),
        "claims": await db.fetch_value("SELECT count(*) FROM {{tables.claims}}"),
        "history": await db.fetch_value("SELECT count(*) FROM {{tables.events}}"),
        "next_number": await db.fetch_value("SELECT max(next_number) FROM {{tables.installations}}"),
        "outbox": await db.fetch_value("SELECT count(*) FROM {{tables.outbox_events}}"),
    }


async def test_standing_lost_while_a_write_waits_on_its_lock_refuses_the_write(
    world: World, monkeypatch,
) -> None:
    """Ingress admission is preliminary: a write re-decides standing after its
    lock waits and before it commits (aweb docs/awid-sot.md:1444-1451: already
    admitted work may finish only once its effect is admitted)."""
    # The deployment's emits, with an events origin and no drain, so a create's
    # event stays in the outbox to be counted.
    monkeypatch.setattr(world.runtime, "_app_events", AppEvents.from_settings(
        world.settings.model_copy(update={"app_events_origin": "https://aweb.example.test"}),
        world.runtime.manifest,
    ))
    alice, bob = world.teams["ours"]
    await admitted_once(world, alice)
    alices, bobs = await statement(world, alice), await statement(world, bob)
    before = await effects(world)

    async with world.db.transaction() as tx:
        await tx.execute("SELECT 1 FROM {{tables.installations}} FOR UPDATE")
        revoked = asyncio.ensure_future(create(world, alice, [alices]))
        neighbour = asyncio.ensure_future(create(world, bob, [bobs]))
        # Both requests passed ingress and wait on the installation row.
        await waiting_on_locks(world.db, 2)
        await world.coordination.registry.revoke(alice.certificate_id, team_id=alice.team_id)
        await world.runtime.member_standing().sync_once()
    refused, admitted = await revoked, await neighbour

    assert refused.status_code == 403, refused.text
    assert code(refused) == "standing_denied"
    assert admitted.status_code == 200, admitted.text
    # Only the neighbour's create took effect.
    assert await effects(world) == {
        "tasks": before["tasks"] + 1, "claims": before["claims"] + 1,
        "history": before["history"] + 1, "next_number": before["next_number"] + 1,
        "outbox": before["outbox"] + 1,
    }


async def test_a_feed_not_observed_within_its_freshness_is_unavailable(world: World) -> None:
    alice, _ = world.teams["ours"]
    issued = await admitted_once(world, alice)
    # The feed was last observed more than its 30 s freshness ago.
    world.clock.offset += timedelta(seconds=31)

    response = await create(world, alice, [issued])

    assert (response.status_code, code(response)) == (503, "standing_unavailable")
    assert await task_count(world) == 1


def test_standing_is_decided_at_the_qualified_clock_unless_one_is_injected(world: World) -> None:
    from awid.standing_clock import QualifiedClock

    from aweb_tasks.app import create_app

    app = create_app(world.settings, awid_transport=world.coordination.registry.transport)

    assert isinstance(app.state.runtime.member_standing().clock, QualifiedClock)
