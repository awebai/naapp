"""Root composition with real stores and an external SDK-boundary double.

This is not a live-vault proof. The original production opener, reconciler,
fences and dispatch services run unchanged; only 1Password's Client boundary
returns generated SDK Items. Live broker and runner journeys remain owed.
"""

import json
import secrets
from uuid import uuid4

from onepassword import Client

from aweb_secrets import records
from aweb_secrets.grant import GrantRecord
from aweb_secrets.policy import Policy
from tests.custody.test_onepassword import ITEM, VAULT, field, sdk_item
from tests.test_production_bootstrap import approval_request, envelopes
from tests.test_production_bootstrap import root as root
from tests.test_production_dispatch import admitted_run
from tests.test_production_runner_dispatch import runner_headers
from tests.test_use_approvals import POLICY_BODY, SECRET


class Provider:
    """External SDK boundary only; no product service or store is replaced."""

    def __init__(self):
        self.version = 7
        self.value = secrets.token_urlsafe(32)
        self.token = None
        self.reads = 0
        self.items = self

    def rotate(self):
        self.version += 1
        self.value = secrets.token_urlsafe(32)

    def item(self):
        return sdk_item([field("credential", self.value)], version=self.version)

    async def authenticate(self, *, auth, integration_name, integration_version):
        if self.token is None or auth != self.token:
            raise AssertionError("SDK did not receive the sealed test account token")
        return self

    async def get(self, vault_id, item_id):
        assert (vault_id, item_id) == (VAULT, ITEM)
        self.reads += 1
        return self.item()


async def unapproved_broker_request(root, pending):
    """Replace only fixture grant configuration; submit through actual B1/S2/S3."""
    service, client, settings, member, installed, *_ = root
    policy = Policy.from_body({**POLICY_BODY, "approval": "none", "approvers": []})
    async with service.runtime.db().transaction() as tx:
        await records.revoke_grant(tx, installed["installation_id"], "grt_root_dispatch")
        await records.create_policy(tx, installed["installation_id"], policy, team_id=member.team_id)
        await records.create_grant(
            tx, installed["installation_id"], member.team_id,
            GrantRecord.from_after({
                "v": 1, "grant_id": "grt_observation",
                "secret_id": SECRET["secret_id"],
                "subject": {"principal": member.extra_cert_fields["member_did_aw"]},
                "capability": "use", "operations": [], "open_request": True,
                "jobs": [], "policy_digest": policy.digest,
            }),
        )
    raw = json.dumps({**json.loads(pending.raw), "request_id": uuid4().hex}).encode()
    return await client.post(
        settings.public_origin + pending.path, content=raw,
        headers=member.headers(
            aud=settings.public_origin, method="POST", path=pending.path, body=raw
        ) | {"Content-Type": "application/json"},
    )


async def assert_observed_version(service, member):
    db = service.runtime.db()
    assert await db.fetch_value("SELECT active_version FROM secrets") == 2
    assert await db.fetch_value(
        "SELECT binding->>'item_version' FROM onepassword_versions WHERE version=2"
    ) == "8"
    assert await db.fetch_value(
        "SELECT destroyed_at IS NOT NULL FROM onepassword_versions WHERE version=1"
    )
    observed = [
        event for event in await envelopes(db, member.team_id)
        if event["payload"].get("act") == "resource.version_observed"
    ]
    assert len(observed) == 1
    assert observed[0]["payload"]["reason_code"] == "external_version_changed"


async def test_broker_composition_reconciles_rotation_before_refusing_the_original_use(
    root, monkeypatch
):
    provider = Provider()
    monkeypatch.setattr(Client, "authenticate", provider.authenticate)
    pending = await approval_request(root, "use", backend_item=provider.item())
    provider.token = pending.credential
    provider.rotate()
    reply = await unapproved_broker_request(root, pending)
    assert provider.reads == 1
    assert reply.json().get("code") == "secret_version_changed"
    assert reply.json()["state"] == "refused"
    await assert_observed_version(root[0], root[3])


async def test_runner_composition_reconciles_rotation_without_publishing_an_assignment(
    root, monkeypatch
):
    provider = Provider()
    monkeypatch.setattr(Client, "authenticate", provider.authenticate)
    pending = await admitted_run(root, backend_item=provider.item())
    provider.token = pending.credential
    provider.rotate()
    service, client, settings, member, *_ = root
    path = "/runner/v1/claim"
    claimed = await client.post(
        settings.public_origin + path, content=b"{}",
        headers=runner_headers(pending, settings.public_origin, path),
    )
    assert claimed.status_code == 503
    assert provider.reads > 0
    assert await service.runtime.db().fetch_value(
        "SELECT count(*) FROM run_deliveries WHERE assignment IS NOT NULL"
    ) == 0
    status_path = "/v1/status/" + pending.reply["request_ref"]
    status = await client.get(
        settings.public_origin + status_path,
        headers=member.headers(aud=settings.public_origin, method="GET", path=status_path),
    )
    assert status.json().get("code") == "secret_version_changed"
    await assert_observed_version(service, member)
