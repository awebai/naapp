"""Logs' member routes at the standing cutover, on the app as production
composes it, against the real AWID.

At the cutover every ordinary member request carries the registry-signed
standing statement in its v2 payload (docs/team-auth-envelope-v2.md,
"Ordinary member standing"). Logs admits a member request on its agent
origin, the reader removal and the handoff start, only when the statement
proves the member's standing, before any effect. Ingress admission is
preliminary: each of those writes re-decides standing after its last lock
wait and before it commits (aweb docs/awid-sot.md: already admitted work may
finish only once its effect is admitted).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from aweb_naapp.roles import holding_scope
from aweb_naapp_testing import Member, did_key
from aweb_naapp_testing.human_members import HumanMember
from aweb_naapp_testing.redis_database import KeyRecordingRedis, redis_test_url
from awid.id_tree_requests import CONTROLLER_REQUEST_TYPE
from awid.signing import canonical_json_bytes, sign_message
from awid_service.testing import REGISTRY_URL, running_registry
from nacl.signing import SigningKey

from aweb_logs.readers import READER_ROLE

from .test_reader_routes import REMOVE_READER_TOOL
from .test_reader_service import (
    ORIGIN,
    Deployment,
    designate,
    human,
    live_credentials,
    log_in,
)
from .test_reader_service import deployment as deployment  # noqa: F401

STANDING_KEY = SigningKey.generate()
REMOVAL = REMOVE_READER_TOOL["path"]


@pytest.fixture(autouse=True)
def standing_cutover(monkeypatch, tmp_path):
    """Logs past the cutover, with STANDING_KEY pinned for the registry's
    origin, and the registry signing statements with it."""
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


@pytest.fixture
async def coordination_registry(standing_cutover, test_db_factory):
    awid_db = await test_db_factory.create_db(suffix="logs_standing_awid")
    async with KeyRecordingRedis.from_url(redis_test_url(), decode_responses=True) as redis:
        async with running_registry(awid_db.config.get_dsn(), redis=redis) as registry:
            yield registry


async def statement(coordination: Any, member: Member) -> dict[str, Any]:
    """The member's standing statement, from its own signed certificate fetch."""
    name, domain = member.team_id.split(":", 1)
    path = f"/v1/namespaces/{domain}/teams/{name}/certificates/{member.certificate_id}"
    timestamp = datetime.now(UTC).isoformat()
    payload = canonical_json_bytes(
        {
            "domain": domain,
            "operation": "read_team",
            "name": name,
            "timestamp": timestamp,
            "v": 2,
            "type": CONTROLLER_REQUEST_TYPE,
            "aud": REGISTRY_URL,
            "method": "GET",
            "path": path,
            "body_sha256": hashlib.sha256(b"").hexdigest(),
        }
    )
    async with httpx.AsyncClient(
        transport=coordination.registry.transport, base_url=REGISTRY_URL
    ) as client:
        response = await client.get(
            path,
            headers={
                "Authorization": f"DIDKey {member.did_key} {sign_message(bytes(member.member_key), payload)}",
                "X-AWEB-Timestamp": timestamp,
                "X-AWEB-Signed-Payload": base64.urlsafe_b64encode(payload).rstrip(b"=").decode(),
            },
        )
    assert response.status_code == 200, response.text
    issued = response.json().get("standing")
    assert issued is not None, response.text
    return issued


async def signed_post(
    deployment: Deployment,  # noqa: F811
    member: Member,
    path: str,
    value: dict,
    standing: list[dict[str, Any]] | None,
) -> httpx.Response:
    body = json.dumps(value).encode()
    headers = member.headers(
        aud=ORIGIN, method="POST", path=path, body=body, payload_changes={"standing": standing}
    )
    return await deployment.agent.post(
        path, content=body, headers={**headers, "Content-Type": "application/json"}
    )


def handoff_start(deployment: Deployment, reader: HumanMember, purpose: str) -> dict:  # noqa: F811
    """The body of the reader's aw start of a ``purpose`` handoff for its own holding."""
    return {
        "v": 1,
        "purpose": purpose,
        "client_key": did_key(SigningKey.generate()),
        "return": "loopback",
        "redirect_uri": "http://127.0.0.1:54321/callback",
        "verifier_sha256": hashlib.sha256(secrets.token_urlsafe(32).encode()).hexdigest(),
        "scope": {
            "installation_id": deployment.installation_id,
            "role": READER_ROLE,
            "principal": reader.principal,
        },
    }


def code(response: httpx.Response) -> str:
    return response.json()["detail"]["code"]


async def reader(deployment: Deployment, alias: str) -> tuple[HumanMember, str]:  # noqa: F811
    """A human member the owner designated as a reader, and its holding's scope."""
    member = await human(deployment, alias)
    designated = await designate(deployment, member)
    assert designated.status_code == 200, designated.text
    return member, holding_scope(
        deployment.installation_id, deployment.member.team_id, READER_ROLE, member.principal
    )


async def can_sign_in(deployment: Deployment, scope: str) -> bool:  # noqa: F811
    """Whether the reader of ``scope`` keeps its passkey: a removal retires it."""
    return await live_credentials(deployment, scope) == 1


async def handoffs(deployment: Deployment) -> int:  # noqa: F811
    return await deployment.db.fetch_value("SELECT count(*) FROM {{tables.console_handoffs}}")


async def admitted_once(deployment: Deployment, coordination: Any, member: Member) -> None:  # noqa: F811
    """The member's feed read, so its statements are admitted from now on."""
    issued = await statement(coordination, member)
    await signed_post(deployment, member, REMOVAL, {"scope": "unknown"}, [issued])
    await deployment.runtime.member_standing().sync_once()


async def waiting_on_locks(db: Any, count: int) -> None:
    """Until ``count`` backends of this database wait on a lock; at most 10 s."""
    for _ in range(200):
        waiting = await db.fetch_value(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()"
            " AND wait_event_type = 'Lock'"
        )
        if waiting >= count:
            return
        await asyncio.sleep(0.05)
    raise AssertionError(f"{count} requests never waited on the installation row")


async def test_a_removal_without_a_statement_is_refused_before_any_effect(
    deployment: Deployment,  # noqa: F811
) -> None:
    await reader(deployment, "kept")
    _, removed = await reader(deployment, "removed")

    response = await signed_post(deployment, deployment.member, REMOVAL, {"scope": removed}, None)

    assert (response.status_code, code(response)) == (401, "standing_required")
    assert await can_sign_in(deployment, removed)


async def test_a_removal_on_a_cold_feed_is_unavailable_until_the_feed_is_read(
    deployment: Deployment,  # noqa: F811
    coordination,
) -> None:
    await reader(deployment, "kept")
    _, removed = await reader(deployment, "removed")
    issued = await statement(coordination, deployment.member)

    cold = await signed_post(deployment, deployment.member, REMOVAL, {"scope": removed}, [issued])
    assert (cold.status_code, code(cold)) == (503, "standing_unavailable")
    assert await can_sign_in(deployment, removed)

    await deployment.runtime.member_standing().sync_once()
    admitted = await signed_post(
        deployment, deployment.member, REMOVAL, {"scope": removed}, [issued]
    )

    assert admitted.status_code == 200, admitted.text
    assert not await can_sign_in(deployment, removed)


async def test_another_members_statement_does_not_remove_a_reader(
    deployment: Deployment,  # noqa: F811
    coordination,
) -> None:
    # A crossed binding: a reader's statement on the member's signed removal.
    await reader(deployment, "kept")
    other, removed = await reader(deployment, "removed")
    await admitted_once(deployment, coordination, deployment.member)

    response = await signed_post(
        deployment,
        deployment.member,
        REMOVAL,
        {"scope": removed},
        [await statement(coordination, other.member)],
    )

    assert (response.status_code, code(response)) == (401, "standing_invalid")
    assert await can_sign_in(deployment, removed)


async def test_a_revoked_member_removes_no_reader_once_the_feed_shows_it(
    deployment: Deployment,  # noqa: F811
    coordination,
) -> None:
    await reader(deployment, "kept")
    _, removed = await reader(deployment, "removed")
    member = deployment.member
    await admitted_once(deployment, coordination, member)
    issued = await statement(coordination, member)
    await coordination.registry.revoke(member.certificate_id, team_id=member.team_id)
    await deployment.runtime.member_standing().sync_once()

    response = await signed_post(deployment, member, REMOVAL, {"scope": removed}, [issued])

    assert (response.status_code, code(response)) == (403, "standing_denied")
    assert await can_sign_in(deployment, removed)


async def test_standing_lost_while_a_removal_waits_on_its_lock_refuses_the_removal(
    deployment: Deployment,  # noqa: F811
    coordination,
) -> None:
    await reader(deployment, "kept")
    _, removed = await reader(deployment, "removed")
    member = deployment.member
    await admitted_once(deployment, coordination, member)
    issued = await statement(coordination, member)

    async with deployment.db.transaction() as tx:
        await tx.execute(
            "SELECT 1 FROM {{tables.installation_fences}} WHERE team_id = $1 FOR UPDATE",
            member.team_id,
        )
        removal = asyncio.ensure_future(
            signed_post(deployment, member, REMOVAL, {"scope": removed}, [issued])
        )
        # The removal passed ingress and waits on the installation row.
        await waiting_on_locks(deployment.db, 1)
        await coordination.registry.revoke(member.certificate_id, team_id=member.team_id)
        await deployment.runtime.member_standing().sync_once()
    refused = await removal

    assert refused.status_code == 403, refused.text
    assert code(refused) == "standing_denied"
    assert await can_sign_in(deployment, removed)


async def test_a_handoff_start_without_a_statement_is_refused_before_any_effect(
    deployment: Deployment,  # noqa: F811
) -> None:
    member, _ = await reader(deployment, "reader")

    response = await signed_post(
        deployment, member.member, "/handoffs", handoff_start(deployment, member, "session"), None
    )

    assert (response.status_code, code(response)) == (401, "standing_required")
    assert await handoffs(deployment) == 0


async def test_another_members_statement_starts_no_handoff(
    deployment: Deployment,  # noqa: F811
    coordination,
) -> None:
    member, _ = await reader(deployment, "reader")
    await admitted_once(deployment, coordination, member.member)

    response = await signed_post(
        deployment,
        member.member,
        "/handoffs",
        handoff_start(deployment, member, "session"),
        [await statement(coordination, deployment.member)],
    )

    assert (response.status_code, code(response)) == (401, "standing_invalid")
    assert await handoffs(deployment) == 0


@pytest.mark.parametrize("purpose", ["session", "credential"])
async def test_a_reader_with_standing_starts_a_handoff(
    deployment: Deployment,  # noqa: F811
    coordination,
    purpose: str,
) -> None:
    member, _ = await reader(deployment, "reader")
    await admitted_once(deployment, coordination, member.member)

    response = await signed_post(
        deployment,
        member.member,
        "/handoffs",
        handoff_start(deployment, member, purpose),
        [await statement(coordination, member.member)],
    )

    assert response.status_code == 201, response.text
    assert await handoffs(deployment) == 1


@pytest.mark.parametrize("purpose", ["session", "credential"])
async def test_standing_lost_while_a_handoff_start_waits_on_its_lock_starts_no_handoff(
    deployment: Deployment,  # noqa: F811
    coordination,
    purpose: str,
) -> None:
    member, scope = await reader(deployment, "reader")
    await admitted_once(deployment, coordination, member.member)
    issued = await statement(coordination, member.member)

    async with deployment.db.transaction() as tx:
        # The start's last wait: its holding row, which both starts lock.
        await tx.execute(
            "SELECT 1 FROM {{tables.role_holdings}} WHERE b3_scope = $1 FOR UPDATE", scope
        )
        start = asyncio.ensure_future(
            signed_post(
                deployment,
                member.member,
                "/handoffs",
                handoff_start(deployment, member, purpose),
                [issued],
            )
        )
        await waiting_on_locks(deployment.db, 1)
        await coordination.registry.revoke(
            member.member.certificate_id, team_id=member.member.team_id
        )
        await deployment.runtime.member_standing().sync_once()
    refused = await start

    assert refused.status_code == 403, refused.text
    assert code(refused) == "standing_denied"
    assert await handoffs(deployment) == 0


def test_standing_is_decided_at_the_qualified_clock_unless_one_is_injected(
    deployment: Deployment,  # noqa: F811
) -> None:
    from awid.standing_clock import QualifiedClock

    from aweb_logs.app import create_app

    service = create_app(deployment.settings, email=deployment.email)

    assert isinstance(service.api_app.state.runtime.member_standing().clock, QualifiedClock)


async def test_a_reader_still_signs_in_with_its_passkey_past_the_cutover(
    deployment: Deployment,  # noqa: F811
) -> None:
    # The console origin authenticates a reader's passkey, not a member's
    # signature: the cutover does not reach it.
    _, scope = await reader(deployment, "reader")

    assert (await log_in(deployment, scope)).status_code == 200
