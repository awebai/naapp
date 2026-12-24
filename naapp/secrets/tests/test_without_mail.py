"""Secrets runs without mail (aweb-aekf).

A deployment that sets no mail starts, and says so on its health label. A
single owner, designated with the notice contact the owner role declares (it
is stored, and nothing is sent), stores a credential and confirms their own
draft in place, with nothing mailed. Each test runs the production root.
"""

import pytest

from aweb_secrets.change_policy import require_four_eyes
from tests.human_owner import apply_holder, fixture_principal
from tests.test_change_sets import SECRET, designate_approver
from tests.test_console_own_draft import _draft, _state
from tests.test_owner_delivery import PATH, delivery, effects
from tests.test_production_bootstrap import enrolled_owner, native_value_entry, submitted_request
from tests.test_production_bootstrap import root as root

NO_MAIL = {
    "settings": {
        "email_smtp_host": None,
        "email_username": None,
        "email_password_file": None,
        "email_from": None,
    }
}
without_mail = pytest.mark.parametrize("root", [NO_MAIL], indirect=True)


@without_mail
async def test_secrets_starts_without_mail_and_reports_it(root):
    _, client, configured, *_ = root

    for origin in (configured.public_origin, configured.console_origin):
        live = await client.get(origin + "/live")
        assert live.status_code == 200, live.text
        assert live.json()["labels"]["mail"] == "not_configured"


@without_mail
async def test_a_single_owner_stores_a_credential_and_confirms_in_place_without_mail(root):
    _, client, _, _, _, smtp, *_ = root
    owner = await enrolled_owner(root)
    headers = {"X-CSRF-Token": owner.csrf_token}

    path = await _draft(root, owner)
    options = await client.post(path + "/approval-options", json={}, headers=headers)
    assert options.status_code == 200, options.text
    approved = await client.post(
        path + "/approve", json={"assertion": owner.device.get(options.json())}, headers=headers
    )
    assert approved.status_code == 200, approved.text
    confirmed = await client.post(path + "/confirm", json={}, headers=headers)

    assert confirmed.status_code == 200, confirmed.text
    assert await _state(root) == "applied"
    assert smtp.received == []


@pytest.mark.parametrize("root", [{**NO_MAIL, "manifest_version": 3}], indirect=True)
async def test_an_owner_cannot_recover_a_lost_credential_until_mail_is_set(root, registry):
    service, client, settings, member, installed, smtp, *_ = root
    # Designation carries the owner role's notice contact: accepted, stored, not sent.
    first, _, _ = await delivery(root, registry)
    designated = await client.post(settings.console_origin + PATH, json=first)
    assert designated.status_code == 200, designated.text
    before = await effects(service, installed["installation_id"], member.team_id)

    replacement, _, _ = await delivery(root, registry, act="human-credential.replace")
    refused = await client.post(settings.console_origin + PATH, json=replacement)

    assert refused.status_code == 409, refused.text
    assert refused.json()["detail"] == "mail_not_configured"
    assert "configure" in refused.json()["remedy"].lower()
    assert await effects(service, installed["installation_id"], member.team_id) == before
    assert smtp.received == []


@without_mail
async def test_designating_an_approver_is_refused_by_name_without_mail(root):
    _, client, configured, _, installed, smtp, *_ = root
    owner = await enrolled_owner(root)
    headers = {"X-CSRF-Token": owner.csrf_token}
    changes = configured.console_origin + (
        f"/installations/{installed['installation_id']}/change-sets"
    )
    drafted = await client.post(
        changes,
        headers=headers,
        json={
            "changes": [
                {"kind": "secret", "op": "create", "ref": SECRET["ref"], "after": SECRET},
                designate_approver("finance", "finance@example.com", [SECRET["secret_id"]]),
            ],
            "sealed": [],
            "reason": "Add the finance approver",
        },
    )
    assert drafted.status_code == 201, drafted.text
    path = changes + "/" + drafted.json()["change_id"]
    options = await client.post(path + "/approval-options", json={}, headers=headers)
    approved = await client.post(
        path + "/approve", json={"assertion": owner.device.get(options.json())}, headers=headers
    )
    assert approved.status_code == 200, approved.text

    # The designation owes the approver an enrolment link.
    confirmed = await client.post(path + "/confirm", json={}, headers=headers)

    assert confirmed.status_code == 409, confirmed.text
    assert confirmed.json()["detail"] == "mail_not_configured"
    assert await _state(root) != "applied"
    assert smtp.received == []


@without_mail
@pytest.mark.parametrize("kind", ["use", "run"])
async def test_a_request_that_waits_for_a_mailed_approval_is_refused_by_name(root, kind):
    service, _, _, _, _, smtp, *_ = root
    db = service.runtime.db()

    reply, _ = await submitted_request(root, kind)

    assert reply.status_code == 403, reply.text
    assert reply.json()["state"] == "refused"
    assert reply.json()["code"] == "mail_not_configured"
    assert await db.fetch_value("SELECT count(*) FROM approvals") == 0
    assert smtp.received == []


@without_mail
async def test_a_value_draft_that_would_mail_is_refused_before_custody_reads_the_value(root):
    service, client, configured, member, installed, smtp, *_ = root
    owner = await enrolled_owner(root)
    # A second owner, designated with a contact: accepted without mail.
    await apply_holder(
        client.owner_fixture,
        "human-role.designate",
        fixture_principal(member.team_id, "bob"),
        "bob@example.com",
    )
    db = service.runtime.db()
    # With four eyes required, the drafter's change goes to the other owner by mail.
    async with db.transaction() as tx:
        await require_four_eyes(
            tx,
            installation_id=installed["installation_id"],
            team_id=member.team_id,
            directory=client.owner_fixture.console.directory,
        )
    path = f"/installations/{installed['installation_id']}/native-values"
    # The value's shape is refused just before custody seals it, so the mail
    # refusal must come before both.
    entry = {**native_value_entry("unused"), "value": {"not_a_field": "x"}}

    refused = await client.post(
        configured.console_origin + path, json=entry, headers={"X-CSRF-Token": owner.csrf_token}
    )

    assert (refused.status_code, refused.json()) == (409, {"detail": "mail_not_configured"})
    assert await db.fetch_value("SELECT count(*) FROM sealed_versions") == 0
    assert await db.fetch_value("SELECT count(*) FROM change_sets") == 0
    assert smtp.received == []
