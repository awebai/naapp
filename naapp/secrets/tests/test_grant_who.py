"""Who may use a credential, and where (aweb-aejy, head B).

Design-credentials-in-one-organisation.md s.4: "Who may use it: the whole
team, or named permanent agents", and "Where it may be used: hosts and paths,
or exact operations"; a sensitive credential takes named operations only.
The owner drafts through the grant form's route, confirms it in place with
their passkey, and an agent then uses the credential.

Each test runs the production root: team-auth against the AWID registry,
admission and B2 approvals on PostgreSQL. A per-use approval keeps an admitted
request at ``awaiting_approval``, so nothing leaves the process.
"""

from aweb_naapp_testing import Member

from aweb_secrets import records
from aweb_secrets.custody import Custody, LocalKeyFileProvider, encode_value
from aweb_secrets.secret import SecretRecord
from tests.test_production_bootstrap import approval_request, enrolled_owner
from tests.test_production_bootstrap import root as root
from tests.test_team_grants import _agent, _intent_grants, _post
from tests.test_use_approvals import SECRET

HOST = "api.billing.example"


def _form(**changes) -> dict:
    """The grant form's body: every field present, unused ones empty."""
    return {
        "secret_ref": SECRET["ref"],
        "who": "team",
        "agents": [],
        "role": None,
        "access": "requests",
        "destinations": [{"url": f"https://{HOST}/v2/**", "methods": ["POST"]}],
        "operation_id": None,
        "method": None,
        "url": None,
        "projection": None,
        "max_bytes": None,
        "side_effect": None,
        "approval": "per_use",
        "capacity": 30,
        "window_s": 3600,
        "reason": "Let agents bill",
        **changes,
    }


async def _installed(root):
    """The fixture's credential with its own grant revoked: nobody may use it yet."""
    service, _, _, member, installed, *_ = root
    await approval_request(root, "use")
    async with service.runtime.db().transaction() as tx:
        await records.revoke_grant(tx, installed["installation_id"], "grt_root_dispatch")
    return member


async def _draft_and_confirm(root, owner, body):
    _, client, configured, _, installed, *_ = root
    headers = {"X-CSRF-Token": owner.csrf_token}
    base = configured.console_origin + f"/installations/{installed['installation_id']}"
    drafted = await client.post(base + "/grants/drafts", json=body, headers=headers)
    assert drafted.status_code == 201, drafted.text
    path = base + "/change-sets/" + drafted.json()["change_id"]
    options = await client.post(path + "/approval-options", json={}, headers=headers)
    assert options.status_code == 200, options.text
    approved = await client.post(
        path + "/approve", json={"assertion": owner.device.get(options.json())}, headers=headers
    )
    assert approved.status_code == 200, approved.text
    confirmed = await client.post(path + "/confirm", json={}, headers=headers)
    assert confirmed.status_code == 200, confirmed.text


async def _grant_subjects(root) -> list[tuple]:
    service, *_ = root
    rows = await service.runtime.db().fetch_all(
        "SELECT subject_principal, subject_role, subject_team FROM grants"
        " WHERE revoked_at IS NULL ORDER BY grant_id"
    )
    return [
        (row["subject_principal"], row["subject_role"], row["subject_team"]) for row in rows
    ]


async def _permanent(root, name: str) -> Member:
    """A permanent agent of the installing team: a did:aw registered for its key."""
    _, client, _, member, *_ = root
    registry = client.owner_fixture_registry
    agent = Member(
        team_id=member.team_id, team_key=member.team_key, certificate_id=name, alias=name
    )
    agent.extra_cert_fields = {"member_did_aw": await registry.register_did(agent.member_key)}
    await registry.add_certificate(agent.certificate(), team_key=agent.team_key)
    return agent


def _billing(request_id: str) -> tuple[str, dict]:
    return "/v1/secrets/" + SECRET["ref"] + "/requests", {
        "request_id": request_id,
        "method": "POST",
        "url": f"https://{HOST}/v2/charge",
        "data": "hello",
    }


async def test_the_whole_team_may_send_requests_to_the_declared_host(root):
    member = await _installed(root)
    owner = await enrolled_owner(root)

    await _draft_and_confirm(root, owner, _form())
    agent = await _agent(root, "ephemeral-billing")
    reply = await _post(root, agent, *_billing("a" * 32))

    assert reply.status_code == 202, reply.text
    assert reply.json()["state"] == "awaiting_approval"
    assert await _grant_subjects(root) == [(None, None, member.team_id)]


async def test_a_named_permanent_agent_may_use_it_and_no_other_agent(root):
    await _installed(root)
    owner = await enrolled_owner(root)
    # Not the owner: the owner approves each use and may not approve its own.
    deployer = await _permanent(root, "deployer")
    named = deployer.extra_cert_fields["member_did_aw"]

    await _draft_and_confirm(root, owner, _form(who="agents", agents=[named]))
    used = await _post(root, deployer, *_billing("b" * 32))
    before = await _intent_grants(root)
    other = await _post(root, await _agent(root, "ephemeral-other"), *_billing("c" * 32))

    assert used.status_code == 202, used.text
    assert await _grant_subjects(root) == [(named, None, None)]
    assert other.status_code in (403, 404)
    assert await _intent_grants(root) == before


async def test_a_sensitive_credential_offers_named_operations_only(root):
    service, client, configured, member, installed, *_ = root
    await _installed(root)
    owner = await enrolled_owner(root)
    sensitive = SecretRecord.from_after(
        {**SECRET, "secret_id": "sec_sensitive01", "ref": "payroll-api", "sensitivity": "sensitive"}
    )
    db = service.runtime.db()
    custody = Custody(LocalKeyFileProvider(configured.custody_key_file), db)
    async with db.transaction() as tx:
        await records.create_secret(tx, installed["installation_id"], member.team_id, sensitive)
        version = await custody.sealer.ingest(
            tx, installation_id=installed["installation_id"], team_id=member.team_id,
            secret_id=sensitive.secret_id, value=encode_value("bearer", {"value": "x" * 24}),
        )
        await records.set_active_version(
            tx, installed["installation_id"], member.team_id, sensitive.secret_id, version
        )

    refused = await client.post(
        configured.console_origin + f"/installations/{installed['installation_id']}/grants/drafts",
        json=_form(secret_ref="payroll-api"),
        headers={"X-CSRF-Token": owner.csrf_token},
    )

    assert refused.status_code == 400
    assert refused.json()["detail"]["field"] == "access"
    assert await db.fetch_value("SELECT count(*) FROM change_sets") == 0


async def test_a_typed_agent_id_must_be_a_permanent_id(root):
    service, client, configured, _, installed, *_ = root
    await _installed(root)
    owner = await enrolled_owner(root)
    typed = "did:key:z6MkNotAPermanentAgentIdentityAtAll"

    refused = await client.post(
        configured.console_origin + f"/installations/{installed['installation_id']}/grants/drafts",
        json=_form(who="agents", agents=[typed]),
        headers={"X-CSRF-Token": owner.csrf_token},
    )

    assert refused.status_code == 400
    assert refused.json()["detail"]["field"] == "agents"
    assert typed not in refused.text
    assert await service.runtime.db().fetch_value("SELECT count(*) FROM change_sets") == 0


async def test_the_grant_page_offers_the_whole_team_first_and_seen_agents_by_name(root):
    _, client, configured, member, *_ = root
    await _installed(root)
    owner = await enrolled_owner(root)

    page = await client.get(
        configured.console_origin + "/grants/new", headers={"X-CSRF-Token": owner.csrf_token}
    )

    assert page.status_code == 200
    html = page.text
    team = html.index('name="who" value="team"')
    agents = html.index('name="who" value="agents"')
    assert team < agents
    assert 'value="team" checked' in html
    named = member.extra_cert_fields["member_did_aw"]
    assert f'name="agents" value="{named}"' in html
