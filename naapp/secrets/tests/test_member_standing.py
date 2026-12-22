"""Secrets' shared handoff start at the member standing cutover, on the
production root, against the real AWID.

At the cutover a member's signed start carries the registry-signed standing
statement in its v2 payload (docs/team-auth-envelope-v2.md, "Ordinary member
standing") and is admitted at ingress. Admission there is preliminary: the
start waits on its holding's lock and then commits, so it re-decides the
member's standing after its last wait and before it commits (aweb
docs/awid-sot.md: already admitted work may finish only once its effect is
admitted).
"""

import asyncio
import base64
import hashlib
import json
import secrets
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from aweb_naapp_testing import Member, did_key
from awid.id_tree_requests import CONTROLLER_REQUEST_TYPE
from awid.signing import canonical_json_bytes, sign_message
from awid_service.testing import REGISTRY_URL
from nacl.signing import SigningKey

from aweb_secrets.owners import OWNER_ROLE
from tests.human_owner import fixture_principal
from tests.test_production_bootstrap import root as root
from tests.test_production_bootstrap import signed_in_owner

STANDING_KEY = SigningKey.generate()


@pytest.fixture(autouse=True)
def standing_cutover(monkeypatch, tmp_path):
    """Secrets past the cutover, with STANDING_KEY pinned for the registry's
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


async def statement(registry, member: Member) -> dict[str, Any]:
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
    async with httpx.AsyncClient(transport=registry.transport, base_url=REGISTRY_URL) as client:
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


async def start(root, purpose: str, standing: list[dict[str, Any]] | None):
    """The owner's aw start of a ``purpose`` handoff for its own holding."""
    _, client, settings, member, installed, _, _, _ = root
    principal = fixture_principal(member.team_id, "alice").principal_did
    body = json.dumps(
        {
            "v": 1,
            "purpose": purpose,
            "client_key": did_key(SigningKey.generate()),
            "return": "loopback",
            "redirect_uri": "http://127.0.0.1:54321/callback",
            "verifier_sha256": hashlib.sha256(secrets.token_urlsafe(32).encode()).hexdigest(),
            "scope": {
                "installation_id": installed["installation_id"],
                "role": OWNER_ROLE,
                "principal": principal,
            },
        }
    ).encode()
    headers = {
        "Content-Type": "application/json",
        **member.headers(
            aud=settings.public_origin,
            method="POST",
            path="/handoffs",
            body=body,
            payload_changes={"standing": standing},
        ),
    }
    return await client.post(settings.public_origin + "/handoffs", content=body, headers=headers)


def code(response) -> str:
    return response.json()["detail"]["code"]


async def handoffs(root) -> int:
    service = root[0]
    return await service.runtime.db().fetch_value("SELECT count(*) FROM console_handoffs")


async def registered_owner(root, registry) -> None:
    """The owner signs with a certificate the registry holds that names its
    did:aw, as a holder's aw does; its statement attests exactly that one."""
    _, _, _, member, _, _, _, _ = root
    principal = await registry.register_did(member.member_key)
    assert principal == fixture_principal(member.team_id, "alice").principal_did
    # Re-certified under the same alias: the first certificate ends.
    await registry.revoke(member.certificate_id, team_id=member.team_id)
    member.certificate_id = "alice-standing"
    member.extra_cert_fields = {"member_did_aw": principal}
    await registry.add_certificate(member.certificate(), team_key=member.team_key)
    await signed_in_owner(root)


async def owner_admitted(root, registry) -> dict[str, Any]:
    """The owner holding its role, its feed read: its statement is admitted."""
    service, _, _, member, _, _, _, _ = root
    await registered_owner(root, registry)
    issued = await statement(registry, member)
    cold = await start(root, "session", [issued])
    assert (cold.status_code, code(cold)) == (503, "standing_unavailable"), cold.text
    await service.runtime.member_standing().sync_once()
    return issued


async def waiting_on_locks(db, count: int) -> None:
    """Until ``count`` backends of this database wait on a lock; at most 10 s."""
    for _ in range(200):
        waiting = await db.fetch_value(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()"
            " AND wait_event_type = 'Lock'"
        )
        if waiting >= count:
            return
        await asyncio.sleep(0.05)
    raise AssertionError(f"{count} starts never waited on the holding row")


async def test_a_start_without_a_statement_is_refused_before_any_effect(root, registry) -> None:
    await registered_owner(root, registry)

    response = await start(root, "session", None)

    assert (response.status_code, code(response)) == (401, "standing_required")
    assert await handoffs(root) == 0


@pytest.mark.parametrize("purpose", ["session", "credential"])
async def test_an_owner_with_standing_starts_a_handoff(root, registry, purpose) -> None:
    issued = await owner_admitted(root, registry)

    response = await start(root, purpose, [issued])

    assert response.status_code == 201, response.text
    assert await handoffs(root) == 1


@pytest.mark.parametrize("purpose", ["session", "credential"])
async def test_standing_lost_while_a_start_waits_on_its_holding_starts_no_handoff(
    root, registry, purpose
) -> None:
    service, _, _, member, _, _, _, _ = root
    issued = await owner_admitted(root, registry)
    db = service.runtime.db()

    async with db.transaction() as tx:
        # The start's last wait: the owner's holding row, which both starts lock.
        await tx.execute("SELECT 1 FROM role_holdings FOR UPDATE")
        started = asyncio.ensure_future(start(root, purpose, [issued]))
        await waiting_on_locks(db, 1)
        await registry.revoke(member.certificate_id, team_id=member.team_id)
        await service.runtime.member_standing().sync_once()
    refused = await started

    assert refused.status_code == 403, refused.text
    assert code(refused) == "standing_denied"
    assert await handoffs(root) == 0
