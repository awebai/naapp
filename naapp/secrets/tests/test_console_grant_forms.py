"""Owner configuration drafts use the existing real PG/B2/B3 writer.

The pre-existing secret is fixture state. This is component/browser proof;
HO6's complete vault-backed configuration journey remains separate.
"""

from copy import deepcopy

import pytest
from aweb_naapp.console import CONSOLE_HEADERS
from aweb_naapp.restore_ledger import NO_RESTORE_LEDGER
from aweb_naapp.roles import unassign
from aweb_naapp_testing.owner_acts import INSTALLATION_ID
from playwright.async_api import expect

from aweb_secrets import records
from aweb_secrets.grant import GrantRecord
from aweb_secrets.operation import OperationTemplate
from aweb_secrets.owners import OWNER_ROLE
from aweb_secrets.policy import Policy
from aweb_secrets.secret import SecretRecord
from tests.test_change_records import SECRET
from tests.test_change_sets import ALICE, TEAM, enrol_owner
from tests.test_change_sets import world as _world
from tests.test_console_changes import ROOT, approve, clients, sign_in
from tests.test_console_forms import enrolled_page
from tests.test_console_forms import service as _service
from tests.test_console_ui_browser import browser as _browser
from tests.test_graph_mailbox import MAILBOX, SENDER, graph_secret

world = _world
service = _service
browser = _browser
PAGE = "/grants/new"
DRAFT = f"/installations/{INSTALLATION_ID}/grants/drafts"


@pytest.mark.parametrize("include_writes", [False, True], ids=["read-only", "send-and-reply"])
async def test_owner_confirms_a_graph_mailbox_draft_in_the_browser(
    world, service, browser, include_writes,
):
    from tests.test_admission import BOB

    record = graph_secret()
    async with world.db.transaction() as tx:
        await records.create_secret(tx, INSTALLATION_ID, TEAM, record)
    async with await browser.new_context() as context:
        page, _, _ = await enrolled_page(world, context, service)
        await page.goto(service + PAGE)
        await page.get_by_role("link", name="Grant access to a Microsoft 365 mailbox").click()
        await page.get_by_label("Certificate secret name").fill(record.ref)
        await page.get_by_label("Mailbox object ID").fill(MAILBOX)
        await page.get_by_label("Mailbox email address").fill(SENDER)
        await page.get_by_label("Vault member DIDs, one per line").fill(BOB.did_key)
        writes = page.get_by_role("checkbox", name="Allow sending and replying")
        await expect(writes).not_to_be_checked()
        await expect(page.get_by_role("checkbox", name="Allow moving to Archive")).not_to_be_checked()
        if include_writes:
            await writes.check()
        url = service + f"/installations/{INSTALLATION_ID}/grants/graph-mailbox/drafts"
        async with page.expect_response(url) as submitted:
            await page.get_by_role("button", name="Save a draft for review", exact=True).click()
        response = await submitted.value
        assert response.status == 201
        draft = await response.json()
        assert await world.db.fetch_value("SELECT count(*) FROM {{tables.grants}}") == 0
        await page.goto(service + ROOT + "/" + draft["change_id"] + "/review")
        await page.get_by_role("button", name="Confirm with your passkey").click()
        await expect(page.locator("#form-status")).to_have_attribute("data-state", "applied")

    async with world.db.transaction() as tx:
        grants = await records.active_grants(
            tx, INSTALLATION_ID, record.secret_id,
            principal_did=BOB.did_key, roles=[],
        )
    expected = {"list-messages", "get-message"}
    if include_writes:
        expected.update({"send-mail", "reply"})
    assert len(grants) == (2 if include_writes else 1)
    assert {operation for grant in grants for operation, _ in grant.operations} == expected


@pytest.mark.parametrize("grant_state", ["open-use", "run", "revoked-use"])
async def test_mailbox_confirmation_refuses_a_secret_with_any_prior_grant(world, grant_state):
    from tests.test_admission import BOB
    from tests.test_use_approvals import POLICY_BODY

    record = graph_secret()
    is_run = grant_state == "run"
    policy = Policy.from_body({**POLICY_BODY, "open_request": not is_run})
    existing = GrantRecord.from_after({
        "v": 1, "grant_id": "grt_existing", "secret_id": record.secret_id,
        "subject": {"role": "secrets.role.finance"}, "capability": "run" if is_run else "use",
        "operations": [], "open_request": not is_run,
        "jobs": [{"job_id": "deploy", "digest": "a" * 64}] if is_run else [],
        "policy_digest": policy.digest,
    })
    async with world.db.transaction() as tx:
        await records.create_secret(tx, INSTALLATION_ID, TEAM, record)
        await records.create_policy(tx, INSTALLATION_ID, policy, team_id=TEAM)
        await records.create_grant(tx, INSTALLATION_ID, TEAM, existing)
        if grant_state == "revoked-use":
            await records.revoke_grant(tx, INSTALLATION_ID, existing.grant_id)

    scope = await enrol_owner(world, ALICE, "alice@acme.com")
    async with clients(world, forms=True) as (human, _):
        headers = await sign_in(world, human, scope)
        response = await human.post(
            f"/installations/{INSTALLATION_ID}/grants/graph-mailbox/drafts",
            json={
                "secret_ref": record.ref, "mailbox": MAILBOX, "mailbox_address": SENDER,
                "vault_agents": [BOB.did_key],
                "include_writes": False, "include_archive": False, "reason": "",
            },
            headers=headers,
        )
        assert response.status_code == 201, response.text
        draft = response.json()
        await approve(world, human, headers, draft)
        confirmation = await human.post(
            ROOT + "/" + draft["change_id"] + "/confirm", json={}, headers=headers,
        )
        assert confirmation.status_code == 409, confirmation.text
        assert confirmation.json()["detail"] == "broker_secret_in_use"

    assert await world.db.fetch_value("SELECT count(*) FROM {{tables.destinations}}") == 0
    assert await world.db.fetch_value("SELECT count(*) FROM {{tables.operation_templates}}") == 0
    assert await world.db.fetch_value("SELECT count(*) FROM {{tables.grants}}") == 1
    assert await world.db.fetch_value("SELECT count(*) FROM {{tables.policies}}") == 1


@pytest.fixture
async def secret(world):
    record = SecretRecord.from_after(deepcopy(SECRET))
    async with world.db.transaction() as tx:
        await records.create_secret(tx, INSTALLATION_ID, TEAM, record)
    return record


def configuration(secret):
    return {
        "secret_ref": secret.ref,
        "who": "role",
        "agents": [],
        "role": "secrets.role.deployers",
        "access": "operation",
        "destinations": [],
        "operation_id": "read-status",
        "method": "GET",
        "url": "https://api.payments.example/v1/status",
        "projection": ["/status"],
        "max_bytes": 4096,
        "side_effect": "none",
        "approval": "none",
        "capacity": 30,
        "window_s": 3600,
        "reason": "Allow the deployment role to read status",
    }


async def test_grant_page_and_draft_require_the_current_owner_session(world, secret):
    scope = await enrol_owner(world, ALICE, "alice@acme.com")
    async with clients(world, forms=True) as (human, agent):
        assert (await human.get(PAGE)).status_code == 303
        assert (await human.post(DRAFT, json=configuration(secret))).status_code == 401
        headers = await sign_in(world, human, scope)
        response = await human.get(PAGE)
        assert response.status_code == 200
        for name, value in CONSOLE_HEADERS.items():
            assert response.headers[name] == value
        assert (await agent.get(PAGE)).status_code == 404
        assert (await agent.post(DRAFT, json=configuration(secret))).status_code == 404
        assert (await human.post(DRAFT, json=configuration(secret))).status_code == 403
        async with world.db.transaction() as tx:
            await unassign(tx, ALICE, OWNER_ROLE, reductions=NO_RESTORE_LEDGER)
        assert (await human.get(PAGE)).status_code == 303
        assert (
            await human.post(DRAFT, json=configuration(secret), headers=headers)
        ).status_code in {401, 403}
    assert await world.db.fetch_value("SELECT count(*) FROM {{tables.change_sets}}") == 0


@pytest.mark.parametrize("approval", ["none", "per_use"])
async def test_configuration_stays_inert_until_fresh_owner_confirmation(world, secret, approval):
    scope = await enrol_owner(world, ALICE, "alice@acme.com")
    body = {**configuration(secret), "approval": approval}
    async with clients(world, forms=True) as (human, _):
        headers = await sign_in(world, human, scope)
        response = await human.post(DRAFT, json=body, headers=headers)
        assert response.status_code == 201
        draft = response.json()
        frozen = await human.get(ROOT + "/" + draft["change_id"])
        items = {item["kind"]: item["after"] for item in frozen.json()["change"]["changes"]}
        assert set(items) == {"destination", "operation", "policy", "grant"}
        assert items["destination"]["path"] == "/v1/status"
        assert items["destination"]["methods"] == ["GET"]
        operation = OperationTemplate.from_after(items["operation"])
        assert operation.after["response"]["projection"] == ["/status"]
        policy = Policy.from_body({k: v for k, v in items["policy"].items() if k != "v"})
        pin = {"operation_id": "read-status", "digest": operation.digest}
        assert items["grant"]["subject"] == {"role": body["role"]}
        assert items["grant"]["operations"] == [pin]
        assert policy.body["operations"] == [pin]
        assert items["grant"]["policy_digest"] == policy.digest
        assert policy.body["approval"] == approval
        # An approve_only secret still needs a live owner approver when the
        # grant adds no further requirement. Keep that route for later rotation too.
        assert policy.body["approvers"] == ["owner:" + ALICE.principal_did]
        for table in ("destinations", "operation_templates", "grants", "policies"):
            assert await world.db.fetch_value(f"SELECT count(*) FROM {{{{tables.{table}}}}}") == 0
        path = ROOT + "/" + draft["change_id"]
        assert (await human.post(path + "/confirm", json={}, headers=headers)).status_code == 409
        await approve(world, human, headers, draft)
        assert (await human.post(path + "/confirm", json={}, headers=headers)).status_code == 200
    async with world.db.transaction() as tx:
        grants = await records.active_grants(
            tx,
            INSTALLATION_ID,
            secret.secret_id,
            principal_did=ALICE.principal_did,
            roles=[body["role"]],
        )
        assert len(grants) == 1
        assert grants[0].subject_role == body["role"]
        assert grants[0].covers_operation("read-status", operation.digest)


@pytest.mark.parametrize(
    "invalid",
    [
        {"url": "http://api.payments.example/v1/status"},
        {"url": "https://api.payments.example/v1/status?token=hidden"},
        {"url": "https://user:password@api.payments.example/v1/status"},
        {"url": "https://api.payments.example/v1/status#fragment"},
        {"role": "secrets.owner"},
        {"capacity": True},
        {"secret_ref": "unknown"},
        {"projection": None},
        {"unexpected": "field"},
    ],
)
async def test_invalid_configuration_creates_no_draft(world, secret, invalid):
    scope = await enrol_owner(world, ALICE, "alice@acme.com")
    async with clients(world, forms=True) as (human, _):
        headers = await sign_in(world, human, scope)
        response = await human.post(
            DRAFT, json={**configuration(secret), **invalid}, headers=headers
        )
        assert response.status_code in {400, 404, 409}
    assert await world.db.fetch_value("SELECT count(*) FROM {{tables.change_sets}}") == 0


@pytest.mark.parametrize("width", [375, 1440])
@pytest.mark.parametrize("scheme", ["light", "dark"])
async def test_owner_creates_and_confirms_role_access_in_browser(
    world, secret, service, browser, width, scheme, tmp_path
):
    async with await browser.new_context(
        viewport={"width": width, "height": 1000}, color_scheme=scheme
    ) as context:
        page, _, _ = await enrolled_page(world, context, service)
        await page.goto(service + PAGE)
        await page.get_by_label("Secret name", exact=True).fill(secret.ref)
        await page.get_by_role("radio", name="A Secrets role").check()
        await page.get_by_label("Role", exact=True).fill("secrets.role.deployers")
        await page.get_by_role("radio", name="One exact operation").check()
        await page.get_by_label("Operation name", exact=True).fill("read-status")
        await page.get_by_label("Destination URL", exact=True).fill(
            "https://api.payments.example/v1/status"
        )
        await page.get_by_label("Response fields", exact=True).fill("/status")
        assert await page.locator("html").evaluate("e => e.scrollWidth <= e.clientWidth")
        assert await page.locator("#grant-secret_ref").evaluate(
            "e => getComputedStyle(e).fontFamily === getComputedStyle(document.body).fontFamily"
        )
        ratios = await page.locator("#role-grant").evaluate("""form => {
          function luminance(rgb) {
            const values = rgb.match(/[\\d.]+/g).slice(0, 3).map(Number).map(v => {
              v /= 255; return v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4;
            });
            return values[0] * .2126 + values[1] * .7152 + values[2] * .0722;
          }
          return [...form.querySelectorAll('input,select,textarea')].map(control => {
            const style = getComputedStyle(control);
            const a = luminance(style.borderTopColor), b = luminance(style.backgroundColor);
            return (Math.max(a,b) + .05) / (Math.min(a,b) + .05);
          });
        }""")
        assert all(ratio >= 3 for ratio in ratios), ratios
        await page.screenshot(path=tmp_path / f"form-{width}-{scheme}.png", full_page=True)
        async with page.expect_response(service + DRAFT) as submitted:
            await page.get_by_role("button", name="Save a draft for review", exact=True).click()
        response = await submitted.value
        assert response.status == 201
        draft = await response.json()
        assert await world.db.fetch_value("SELECT count(*) FROM {{tables.grants}}") == 0
        await page.goto(service + ROOT + "/" + draft["change_id"] + "/review")
        await expect(page.get_by_role("button", name="Confirm with your passkey")).to_be_enabled()
        await page.screenshot(path=tmp_path / f"review-{width}-{scheme}.png", full_page=True)
        await page.get_by_role("button", name="Confirm with your passkey").click()
        await expect(page.locator("#form-status")).to_have_attribute("data-state", "applied")
        assert await world.db.fetch_value("SELECT count(*) FROM {{tables.grants}}") == 1
        await page.screenshot(path=tmp_path / f"applied-{width}-{scheme}.png", full_page=True)


async def fill_grant(page, secret, *, invalid=None):
    values = {
        "secret_ref": secret.ref,
        "role": "secrets.role.deployers",
        "operation_id": "read-status",
        "url": "https://api.payments.example/v1/status",
        "projection": "/status",
        **(invalid or {}),
    }
    await page.get_by_role("radio", name="A Secrets role").check()
    await page.get_by_role("radio", name="One exact operation").check()
    for name, value in values.items():
        await page.locator("#grant-" + name).fill(value)


@pytest.mark.parametrize("scheme", ["light", "dark"])
@pytest.mark.parametrize(
    "field,value,status",
    [
        ("url", "https://api.payments.example/v1/status?unsupported=1", 400),
        ("secret_ref", "unknown", 404),
    ],
)
async def test_refused_grant_can_be_corrected_into_exactly_one_inert_draft(
    world, secret, service, browser, scheme, field, value, status
):
    async with await browser.new_context(color_scheme=scheme) as context:
        page, _, _ = await enrolled_page(world, context, service)
        await page.goto(service + PAGE)
        await fill_grant(page, secret, invalid={field: value})
        assert await page.locator("#role-grant").evaluate("f => f.checkValidity()")
        button = page.get_by_role("button", name="Save a draft for review", exact=True)
        async with page.expect_response(service + DRAFT) as refused:
            await button.click()
        assert (await refused.value).status == status
        assert await world.db.fetch_value("SELECT count(*) FROM {{tables.change_sets}}") == 0
        control = page.locator("#grant-" + field)
        await expect(control).to_have_attribute("aria-invalid", "true")
        await expect(control).to_be_focused()
        await expect(button).to_be_enabled()
        await expect(page.locator("#grant-role")).to_have_value("secrets.role.deployers")
        await control.fill(configuration(secret)[field])
        async with page.expect_response(service + DRAFT) as corrected:
            await button.click()
        assert (await corrected.value).status == 201
        await expect(button).to_be_disabled()
        assert await world.db.fetch_value("SELECT count(*) FROM {{tables.change_sets}}") == 1
        assert await world.db.fetch_value("SELECT count(*) FROM {{tables.grants}}") == 0


async def test_lost_committed_response_keeps_grant_resubmission_guarded(
    world, secret, service, browser
):
    async with await browser.new_context() as context:
        page, _, _ = await enrolled_page(world, context, service)
        await page.goto(service + PAGE)
        await fill_grant(page, secret)
        reached_server = []

        async def lose_response(route):
            response = await route.fetch()
            reached_server.append(response.status)
            await route.abort("failed")

        await page.route(service + DRAFT, lose_response)
        button = page.get_by_role("button", name="Save a draft for review", exact=True)
        await button.click()
        await expect(page.locator("#form-status")).to_have_attribute("data-state", "uncertain")
        await expect(page.locator("#form-status")).to_be_visible()
        await expect(page.locator("#role-grant [aria-invalid=true]")).to_have_count(0)
        await expect(button).to_be_disabled()
        await page.locator("#grant-url").fill("https://api.payments.example/v1/other")
        await page.locator("#role-grant").evaluate("f => f.requestSubmit()")
        await expect(button).to_be_disabled()
        assert reached_server == [201]
        assert await world.db.fetch_value("SELECT count(*) FROM {{tables.change_sets}}") == 1
        assert await world.db.fetch_value("SELECT count(*) FROM {{tables.grants}}") == 0
