"""An owner confirms their own console draft in place (aweb-aejz).

The signed-in owner who drafted a change confirms it on the same page with a
fresh passkey assertion over the frozen request, without the mailed link
(design-credentials-in-one-organisation.md s.8.2). The authority is the
assertion bound to the request, never the mailbox. Another owner's session, an
expired session, or the session cookie without the owner's passkey cannot use
the in-place presentation.

Each test runs the production root: the console's real sign-in, B2 approvals
on PostgreSQL and its real SMTP delivery.
"""

from tests.human_owner import apply_holder, fixture_principal, holder_credential
from tests.test_change_sets import SECRET
from tests.test_production_bootstrap import enrolled_owner
from tests.test_production_bootstrap import root as root


async def _draft(root, owner) -> str:
    _, client, configured, _, installed, *_ = root
    changes = configured.console_origin + (
        f"/installations/{installed['installation_id']}/change-sets"
    )
    drafted = await client.post(
        changes,
        headers={"X-CSRF-Token": owner.csrf_token},
        json={
            "changes": [
                {"kind": "secret", "op": "create", "ref": SECRET["ref"], "after": SECRET}
            ],
            "sealed": [],
            "reason": "Add the payments credential",
        },
    )
    assert drafted.status_code == 201, drafted.text
    return changes + "/" + drafted.json()["change_id"]


async def _state(root) -> str:
    service, *_ = root
    return await service.runtime.db().fetch_value("SELECT state FROM change_sets")


async def test_the_drafting_owner_confirms_in_place(root):
    _, client, *_ = root
    owner = await enrolled_owner(root)
    headers = {"X-CSRF-Token": owner.csrf_token}

    path = await _draft(root, owner)
    options = await client.post(path + "/approval-options", json={}, headers=headers)
    assert options.status_code == 200, options.text
    approved = await client.post(
        path + "/approve",
        json={"assertion": owner.device.get(options.json())},
        headers=headers,
    )
    assert approved.status_code == 200, approved.text
    confirmed = await client.post(path + "/confirm", json={}, headers=headers)

    assert confirmed.status_code == 200, confirmed.text
    assert await _state(root) == "applied"


async def test_no_link_is_mailed_for_the_owners_own_draft(root):
    _, _, _, _, _, smtp, *_ = root
    owner = await enrolled_owner(root)
    before = [r for r in smtp.received if r.rcpt_tos == [owner.body["contact"]]]

    await _draft(root, owner)

    after = [r for r in smtp.received if r.rcpt_tos == [owner.body["contact"]]]
    assert after == before


async def test_the_session_cookie_without_the_owners_passkey_cannot_confirm(root):
    _, client, configured, *_ = root
    owner = await enrolled_owner(root)
    headers = {"X-CSRF-Token": owner.csrf_token}
    path = await _draft(root, owner)
    options = await client.post(path + "/approval-options", json={}, headers=headers)
    assert options.status_code == 200, options.text
    # Whoever holds the cookie has some authenticator, never the owner's credential.
    stranger, _ = holder_credential(configured.console_origin)

    approved = await client.post(
        path + "/approve",
        json={"assertion": stranger.get(options.json())},
        headers=headers,
    )

    assert approved.status_code in (401, 403, 409), approved.text
    assert (await client.post(path + "/confirm", json={}, headers=headers)).status_code == 409
    assert await _state(root) != "applied"


async def test_an_expired_session_cannot_use_the_in_place_presentation(root):
    service, client, *_ = root
    owner = await enrolled_owner(root)
    headers = {"X-CSRF-Token": owner.csrf_token}
    path = await _draft(root, owner)
    await service.runtime.db().execute(
        "UPDATE console_sessions SET expires_at = NOW() - interval '1 second'"
    )

    options = await client.post(path + "/approval-options", json={}, headers=headers)

    assert options.status_code == 401, options.text
    assert await _state(root) != "applied"


async def test_another_owners_session_cannot_confirm_a_draft_in_place(root):
    _, client, configured, member, *_ = root
    alice = await enrolled_owner(root)
    path = await _draft(root, alice)
    fixture = client.owner_fixture
    bob = fixture_principal(member.team_id, "bob")
    designation = await apply_holder(fixture, "human-role.designate", bob, "bob@example.com")
    assert designation is not None
    human = configured.console_origin
    scope = designation.approver.scope
    login = await client.post(human + "/login/options", json={"scope": scope})
    assert login.status_code == 200
    logged = await client.post(
        human + "/login",
        json={"scope": scope, "assertion": fixture.devices["bob@example.com"].get(login.json())},
    )
    assert logged.status_code == 200, logged.text
    headers = {"X-CSRF-Token": logged.json()["csrf_token"]}

    options = await client.post(path + "/approval-options", json={}, headers=headers)

    assert options.status_code == 403, options.text
    assert await _state(root) != "applied"
