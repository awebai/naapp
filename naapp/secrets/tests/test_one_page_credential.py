"""Adding a credential on one page, confirmed once (aweb-aejy, head C).

Design-credentials-in-one-organisation.md s.8.2: "name and kind; where the
value lives; where it may be used; who (the whole team, or named permanent
agents picked from the team); approval; review the frozen change and confirm
with the passkey on the same page", composing one change set.

Each test runs the production root: the owner's console session, B2 in-place
approval, team-auth against the AWID registry and admission on PostgreSQL. A
per-use approval keeps an admitted request at ``awaiting_approval``, so nothing
leaves the process.
"""

import secrets

from tests.test_production_bootstrap import enrolled_owner
from tests.test_production_bootstrap import root as root
from tests.test_team_grants import _agent, _post

HOST = "api.billing.example"


def _page(**changes) -> dict:
    """The one page's body: the credential, its value, where and who."""
    return {
        "secret": {
            "v": 1,
            "secret_id": "sec_" + secrets.token_urlsafe(9),
            "ref": "billing-api",
            "description": "",
            "kind": "bearer",
            "kind_params": {},
            "sensitivity": "standard",
            "approve_only": False,
            "backend": "native",
        },
        "value": {"value": secrets.token_hex(16)},
        "binding": None,
        "who": "team",
        "agents": [],
        "role": None,
        "access": "requests",
        "destinations": [{"url": f"https://{HOST}/v2/**", "methods": ["GET"]}],
        "operation_id": None,
        "method": None,
        "url": None,
        "projection": None,
        "max_bytes": None,
        "side_effect": None,
        "approval": "per_use",
        "capacity": 30,
        "window_s": 3600,
        "reason": "Add the billing-api credential",
        **changes,
    }


def payload(body: dict) -> dict:
    """The page's body with its random parts (the minted secret id, the typed
    value) set aside, so the browser's and this module's can be compared."""
    return {
        **body,
        "secret": {**body["secret"], "secret_id": "minted"},
        "value": None if body["value"] is None else "typed",
    }


def shape(change: dict) -> list[tuple]:
    """What a drafted change set grants, without its ids, team or digests."""
    def summary(item: dict) -> tuple:
        after = item["after"]
        return {
            "secret": lambda: (after["kind"], after["backend"], after["sensitivity"]),
            "secret_value": lambda: (),
            "onepassword_binding": lambda: (),
            "destination": lambda: (after["host"], after["path"], tuple(after["methods"])),
            "policy": lambda: (
                after["approval"], after["open_request"], tuple(b["per"] for b in after["rate"])
            ),
            "grant": lambda: (tuple(after["subject"]), after["open_request"]),
        }[item["kind"]]()

    return sorted((item["kind"], item["op"], summary(item)) for item in change["changes"])


# The page's defaults, for a typed bearer value, any GET below /v2 on the host,
# the whole team and a per-use approval: the change set both the browser
# journey and the production-root test must draft.
TEAM_SHAPE = sorted([
    ("destination", "create", (HOST, "/v2/**", ("GET",))),
    ("grant", "create", (("team",), True)),
    ("policy", "create", ("per_use", True, ("secret",))),
    ("secret", "create", ("bearer", "native", "standard")),
    ("secret_value", "create", ()),
])


def _drafts(root) -> str:
    _, _, configured, _, installed, *_ = root
    return configured.console_origin + f"/installations/{installed['installation_id']}/credentials/drafts"


async def _counts(root) -> dict[str, int]:
    service, *_ = root
    db = service.runtime.db()
    return {
        table: await db.fetch_value(f"SELECT count(*) FROM {table}")
        for table in ("change_sets", "secrets", "grants", "sealed_versions")
    }


async def test_one_change_set_confirmed_in_place_lets_the_team_use_the_credential(root):
    _, client, configured, _, installed, *_ = root
    owner = await enrolled_owner(root)
    headers = {"X-CSRF-Token": owner.csrf_token}
    body = _page()
    before = await _counts(root)

    drafted = await client.post(_drafts(root), json=body, headers=headers)

    assert drafted.status_code == 201, drafted.text
    after = await _counts(root)
    assert after["change_sets"] == before["change_sets"] + 1
    assert after["secrets"] == before["secrets"] and after["grants"] == before["grants"]
    assert body["value"]["value"] not in drafted.text
    path = (
        configured.console_origin
        + f"/installations/{installed['installation_id']}/change-sets/"
        + drafted.json()["change_id"]
    )
    frozen = await client.get(path, headers=headers)
    assert shape(frozen.json()["change"]) == TEAM_SHAPE
    assert frozen.json()["in_place"] is True

    options = await client.post(path + "/approval-options", json={}, headers=headers)
    approved = await client.post(
        path + "/approve", json={"assertion": owner.device.get(options.json())}, headers=headers
    )
    confirmed = await client.post(path + "/confirm", json={}, headers=headers)
    assert (options.status_code, approved.status_code, confirmed.status_code) == (200, 200, 200)

    agent = await _agent(root, "ephemeral-billing")
    reply = await _post(
        root,
        agent,
        "/v1/secrets/billing-api/requests",
        {
            "request_id": secrets.token_hex(16),
            "method": "GET",
            "url": f"https://{HOST}/v2/charges",
        },
    )
    assert reply.status_code == 202, reply.text
    assert reply.json()["state"] == "awaiting_approval"


async def test_a_refused_page_names_the_field_and_leaves_nothing_behind(root):
    _, client, *_ = root
    owner = await enrolled_owner(root)
    before = await _counts(root)
    typed = "https://user:hunter2@" + HOST + "/v2/**"

    refused = await client.post(
        _drafts(root),
        json=_page(destinations=[{"url": typed, "methods": ["POST"]}]),
        headers={"X-CSRF-Token": owner.csrf_token},
    )

    assert refused.status_code == 400
    assert refused.json()["detail"]["field"] == "destinations"
    assert "hunter2" not in refused.text
    assert await _counts(root) == before


async def test_a_sensitive_credential_is_refused_open_requests_before_its_value_is_sealed(root):
    _, client, *_ = root
    owner = await enrolled_owner(root)
    before = await _counts(root)
    body = _page()
    body["secret"]["sensitivity"] = "sensitive"

    refused = await client.post(
        _drafts(root), json=body, headers={"X-CSRF-Token": owner.csrf_token}
    )

    assert refused.status_code == 400
    assert refused.json()["detail"]["field"] == "access"
    assert await _counts(root) == before


async def test_the_page_needs_the_owners_session(root):
    _, client, *_ = root
    before = await _counts(root)

    refused = await client.post(_drafts(root), json=_page())

    assert refused.status_code in (401, 403)
    assert await _counts(root) == before


async def test_an_own_draft_barred_by_four_eyes_says_it_cannot_be_confirmed(root):
    service, client, configured, member, installed, *_ = root
    owner = await enrolled_owner(root)
    headers = {"X-CSRF-Token": owner.csrf_token}
    drafted = await client.post(_drafts(root), json=_page(), headers=headers)
    assert drafted.status_code == 201, drafted.text
    # After the draft, the installation starts requiring a second owner.
    await service.runtime.db().execute(
        "INSERT INTO change_set_settings (installation_id, team_id, distinct_approver)"
        " VALUES ($1, $2, 'required') ON CONFLICT (installation_id, team_id)"
        " DO UPDATE SET distinct_approver = 'required'",
        installed["installation_id"],
        member.team_id,
    )
    before = await _counts(root)
    path = (
        configured.console_origin
        + f"/installations/{installed['installation_id']}/change-sets/"
        + drafted.json()["change_id"]
    )

    frozen = (await client.get(path, headers=headers)).json()
    options = await client.post(path + "/approval-options", json={}, headers=headers)

    assert frozen["state"] == "pending"
    assert frozen["in_place"] is False
    assert frozen["own_draft_unconfirmable"] is True
    assert options.status_code >= 400
    assert await _counts(root) == before


async def test_a_1password_credential_added_on_the_page_is_used_by_a_team_agent(root, monkeypatch):
    from onepassword import Client

    from tests.custody.test_onepassword import ITEM, VAULT
    from tests.test_console_reference_forms import Picker
    from tests.test_onepassword_picker import _connected

    _, client, configured, _, installed, *_ = root
    owner = await enrolled_owner(root)
    headers = {"X-CSRF-Token": owner.csrf_token}
    await _connected(root)
    version = await root[0].runtime.db().fetch_value(
        "SELECT active_version FROM onepassword_credentials WHERE installation_id=$1",
        installed["installation_id"],
    )

    async def picker(*, auth, integration_name, integration_version):
        return Picker()

    monkeypatch.setattr(Client, "authenticate", picker)
    body = _page()
    body["secret"].update(ref="payments-api", backend="onepassword")
    body["value"] = None
    origin = configured.console_origin + f"/installations/{installed['installation_id']}"
    staged = await client.post(
        origin + "/onepassword/references",
        json={
            "secret": body["secret"],
            "reference": {"vault_id": VAULT, "item_id": ITEM, "fields": {"value": "value-id"}},
            "credential_version": version,
        },
        headers=headers,
    )
    assert staged.status_code == 201, staged.text
    body["binding"] = staged.json()

    drafted = await client.post(_drafts(root), json=body, headers=headers)

    assert drafted.status_code == 201, drafted.text
    path = origin + "/change-sets/" + drafted.json()["change_id"]
    kinds = sorted(
        item["kind"] for item in (await client.get(path, headers=headers)).json()["change"]["changes"]
    )
    assert kinds == ["destination", "grant", "onepassword_binding", "policy", "secret"]
    options = await client.post(path + "/approval-options", json={}, headers=headers)
    await client.post(
        path + "/approve", json={"assertion": owner.device.get(options.json())}, headers=headers
    )
    assert (await client.post(path + "/confirm", json={}, headers=headers)).status_code == 200

    agent = await _agent(root, "ephemeral-payments")
    reply = await _post(
        root,
        agent,
        "/v1/secrets/payments-api/requests",
        {
            "request_id": secrets.token_hex(16),
            "method": "GET",
            "url": f"https://{HOST}/v2/charges",
        },
    )
    assert reply.status_code == 202, reply.text
    assert reply.json()["state"] == "awaiting_approval"
