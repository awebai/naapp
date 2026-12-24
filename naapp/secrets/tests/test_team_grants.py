"""A grant to the whole team (aweb-aejx): any member admitted with a current
certificate of the installation's team may use the credential, ephemeral
agents included; a principal's own grants come first, then its roles', then the
team's.

Each request goes through the production root: B1 team-auth against the real
AWID registry, admission and the real PostgreSQL schema. A per-use approval
keeps every admitted request at ``awaiting_approval``, so nothing leaves the
process; a refusal never reaches that state.
"""

import json
import time
from uuid import uuid4

from aweb_naapp_testing import Member

from aweb_secrets import records
from aweb_secrets.grant import GrantRecord
from aweb_secrets.policy import Policy
from tests.test_production_bootstrap import approval_request
from tests.test_production_bootstrap import root as root
from tests.test_use_approvals import POLICY_BODY, SECRET

TEAM_GRANT = "grt_team_dispatch"


def _policy(member, **changes) -> Policy:
    return Policy.from_body(
        {
            **POLICY_BODY,
            "approvers": ["owner:" + member.extra_cert_fields["member_did_aw"]],
            "rate": [{"per": "secret", "capacity": 100, "window_s": 3600}],
            **changes,
        }
    )


def _grant(
    grant_id: str, subject: dict, policy: Policy, kind: str, job: tuple[str, str] | None = None
) -> GrantRecord:
    return GrantRecord.from_after(
        {
            "v": 1,
            "grant_id": grant_id,
            "secret_id": SECRET["secret_id"],
            "subject": subject,
            "capability": "use" if kind == "use" else "run",
            "operations": [],
            "open_request": kind == "use",
            "jobs": [] if job is None else [{"job_id": job[0], "digest": job[1]}],
            "policy_digest": policy.digest,
        }
    )


async def _to_the_team(root, kind: str = "use", **policy_changes):
    """Replace the fixture's grant to its member with a grant to the whole team."""
    pending = await approval_request(root, kind)
    service, _, _, member, installed, *_ = root
    installation_id = installed["installation_id"]
    db = service.runtime.db()
    job = None
    if kind == "run":
        job = (
            pending.job_id,
            await db.fetch_value(
                "SELECT digest FROM grant_jobs WHERE grant_id='grt_root_dispatch'"
            ),
        )
    policy = _policy(member, **policy_changes)
    async with db.transaction() as tx:
        await records.revoke_grant(tx, installation_id, "grt_root_dispatch")
        await records.create_policy(tx, installation_id, policy, team_id=member.team_id)
        await records.create_grant(
            tx,
            installation_id,
            member.team_id,
            _grant(TEAM_GRANT, {"team": member.team_id}, policy, kind, job),
        )
    return pending, policy


async def _agent(root, name: str, *, other_team: bool = False) -> Member:
    """An ephemeral agent: a fresh key, a certificate naming no did:aw. With
    ``other_team``, of a second team in the installing team's namespace."""
    _, client, _, member, *_ = root
    registry = client.owner_fixture_registry
    if other_team:
        agent = Member(
            team_id="strangers:" + member.team_id.split(":", 1)[1],
            certificate_id=name,
            alias=name,
            extra_cert_fields={"lifetime": "ephemeral"},
        )
        await registry.add_team(agent.team_id, agent.team_did_key)
    else:
        agent = Member(
            team_id=member.team_id,
            team_key=member.team_key,
            certificate_id=name,
            alias=name,
            extra_cert_fields={"lifetime": "ephemeral"},
        )
    await registry.add_certificate(
        agent.certificate(), team_key=agent.team_key
    )
    return agent


async def _post(root, who: Member, path: str, body: dict):
    _, client, configured, *_ = root
    origin = configured.public_origin
    raw = json.dumps(body).encode()
    return await client.post(
        origin + path,
        content=raw,
        headers=who.headers(aud=origin, method="POST", path=path, body=raw)
        | {"Content-Type": "application/json"},
    )


def _use() -> tuple[str, dict]:
    return "/v1/secrets/" + SECRET["ref"] + "/requests", {
        "request_id": uuid4().hex,
        "method": "POST",
        "url": "https://api.payments.example/v1/charge",
        "data": "hello",
    }


async def _intent_grants(root) -> list[str]:
    service, *_ = root
    rows = await service.runtime.db().fetch_all(
        "SELECT grant_id FROM intents ORDER BY created_at"
    )
    return [row["grant_id"] for row in rows]


async def test_a_member_with_no_grant_of_its_own_uses_a_team_credential(root):
    await _to_the_team(root)
    agent = await _agent(root, "ephemeral-1")
    path, body = _use()

    reply = await _post(root, agent, path, body)

    assert reply.status_code == 202, reply.text
    assert reply.json()["state"] == "awaiting_approval"
    assert (await _intent_grants(root))[-1] == TEAM_GRANT


async def test_a_member_of_another_team_is_refused(root):
    await _to_the_team(root)
    before = await _intent_grants(root)
    stranger = await _agent(root, "stranger-1", other_team=True)
    path, body = _use()

    reply = await _post(root, stranger, path, body)

    # Its team installed no Secrets, so the app cannot verify an installation for
    # it and fails closed before reading any grant.
    assert reply.status_code in (401, 403, 503), reply.text
    assert await _intent_grants(root) == before


async def test_a_revoked_certificate_is_refused_once_the_revocation_is_visible(
    root, monkeypatch
):
    await _to_the_team(root)
    _, client, *_ = root
    agent = await _agent(root, "ephemeral-revoked")
    path, body = _use()
    assert (await _post(root, agent, path, body)).status_code == 202
    before = await _intent_grants(root)

    await client.owner_fixture_registry.revoke(agent.certificate_id, team_id=agent.team_id)
    # Past the freshness window of the membership facts seen at admission.
    real_monotonic_ns = time.monotonic_ns
    monkeypatch.setattr(time, "monotonic_ns", lambda: real_monotonic_ns() + 61_000_000_000)
    _, again = _use()
    reply = await _post(root, agent, path, again)

    assert reply.status_code in (401, 403), reply.text
    assert await _intent_grants(root) == before


async def test_a_principals_own_grant_is_used_before_the_teams_and_only_its_buckets_charged(
    root,
):
    _, team_policy = await _to_the_team(root)
    service, _, _, member, installed, *_ = root
    installation_id = installed["installation_id"]
    db = service.runtime.db()
    own_policy = _policy(
        member, rate=[{"per": "principal_secret", "capacity": 50, "window_s": 3600}]
    )
    async with db.transaction() as tx:
        await records.create_policy(tx, installation_id, own_policy, team_id=member.team_id)
        await records.create_grant(
            tx,
            installation_id,
            member.team_id,
            _grant(
                # Sorts after the team grant by id, so only subject order puts it first.
                "grt_zz_own",
                {"principal": member.extra_cert_fields["member_did_aw"]},
                own_policy,
                "use",
            ),
        )
    await db.execute("DELETE FROM rate_buckets")
    path, body = _use()

    reply = await _post(root, member, path, body)

    assert reply.status_code == 202, reply.text
    assert (await _intent_grants(root))[-1] == "grt_zz_own"
    charged = [row["key"] for row in await db.fetch_all("SELECT key FROM rate_buckets")]
    assert charged and all(own_policy.digest in key for key in charged)
    assert not any(team_policy.digest in key for key in charged)


async def test_a_run_job_granted_to_the_team_is_admitted_for_a_member(root):
    pending, _ = await _to_the_team(root, "run")
    agent = await _agent(root, "ephemeral-runner")

    reply = await _post(
        root,
        agent,
        "/v1/jobs/" + pending.job_id + "/runs",
        {"request_id": uuid4().hex, "runner": pending.runner_id, "params": {"database": "orders"}},
    )

    assert reply.status_code == 202, reply.text
    assert reply.json()["state"] == "awaiting_approval"


async def test_the_per_credential_bucket_bounds_uses_across_ephemeral_identities(root):
    await _to_the_team(root, rate=[{"per": "secret", "capacity": 1, "window_s": 3600}])
    first = await _agent(root, "ephemeral-a")
    second = await _agent(root, "ephemeral-b")
    path, body = _use()
    assert (await _post(root, first, path, body)).status_code == 202
    _, other = _use()

    reply = await _post(root, second, path, other)

    assert reply.status_code == 429, reply.text
