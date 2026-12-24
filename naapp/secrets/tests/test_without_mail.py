"""Secrets runs without mail (aweb-aekf).

A deployment that sets no mail starts, and says so on its health label. A
single owner, designated with the notice contact the owner role declares (it
is stored, and nothing is sent), stores a credential and confirms their own
draft in place, with nothing mailed. Each test runs the production root.
"""

import pytest

from tests.test_console_own_draft import _draft, _state
from tests.test_production_bootstrap import enrolled_owner
from tests.test_production_bootstrap import root as root

NO_MAIL = {
    "settings": {
        "email_smtp_host": None,
        "email_username": None,
        "email_password_file": None,
        "email_from": None,
    }
}
pytestmark = pytest.mark.parametrize("root", [NO_MAIL], indirect=True)


async def test_secrets_starts_without_mail_and_reports_it(root):
    _, client, configured, *_ = root

    for origin in (configured.public_origin, configured.console_origin):
        live = await client.get(origin + "/live")
        assert live.status_code == 200, live.text
        assert live.json()["labels"]["mail"] == "not_configured"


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
