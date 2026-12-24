"""The one page in a browser (aweb-aejy, head C): the owner adds a credential
and confirms it on the same page with their passkey, in a counted number of
steps (design s.8.2: "one page, one passkey confirmation").

Real PostgreSQL, the console's WebAuthn with Chromium's virtual authenticator,
and the 1Password SDK's Client boundary standing in for the vault. An agent's
use of credentials made this way runs through the production root in
tests/test_one_page_credential.py.
"""

import pytest
from onepassword import Client
from playwright.async_api import expect

from tests.test_change_sets import world as _world
from tests.test_console_forms import enrolled_page
from tests.test_console_forms import service as _service
from tests.test_console_reference_forms import Picker, connect_backend
from tests.test_console_ui_browser import browser as _browser

world = _world
service = _service
browser = _browser
PAGE = "/credentials/new"


class Steps:
    """Every action the owner takes on the page, counted."""

    def __init__(self, page):
        self.page, self.count = page, 0

    async def fill(self, label: str, value: str) -> None:
        self.count += 1
        await self.page.get_by_label(label, exact=True).filter(visible=True).fill(value)

    async def pick(self, label: str, option: str) -> None:
        self.count += 1
        await self.page.get_by_label(label, exact=True).filter(visible=True).select_option(
            label=option
        )

    async def click(self, name: str) -> None:
        self.count += 1
        await self.page.get_by_role("button", name=name).click()


async def _applied(world) -> dict:
    db = world.db
    return {
        "change_sets": await db.fetch_value(
            "SELECT count(*) FROM {{tables.change_sets}} WHERE state = 'applied'"
        ),
        "team_grants": await db.fetch_value(
            "SELECT count(*) FROM {{tables.grants}} WHERE subject_team IS NOT NULL"
        ),
        "secrets": await db.fetch_value("SELECT count(*) FROM {{tables.secrets}}"),
    }


async def _confirmed_here(page, service) -> None:
    await expect(page.locator("#form-status")).to_have_attribute("data-state", "applied")
    assert page.url == service + PAGE


@pytest.mark.parametrize("width", [375, 1440])
async def test_a_typed_value_for_the_team_takes_five_steps(world, browser, service, width):
    async with await browser.new_context(viewport={"width": width, "height": 1000}) as context:
        page, _, _ = await enrolled_page(world, context, service)
        await page.goto(service + PAGE)
        steps = Steps(page)
        await steps.fill("Secret name", "billing-api")
        await steps.fill("Value", "a-typed-credential-value")
        await steps.fill("Hosts and paths, one per line", "https://api.billing.example/v2/**")
        await steps.click("Review this change")
        await expect(page.locator("#credential-review")).to_be_visible()
        await steps.click("Confirm with your passkey")

        await _confirmed_here(page, service)
        assert steps.count == 5
        assert await page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    assert await _applied(world) == {"change_sets": 1, "team_grants": 1, "secrets": 1}


async def test_a_1password_value_for_the_team_takes_seven_steps(world, browser, service, monkeypatch):
    monkeypatch.setattr(Client, "authenticate", Picker().authenticate)
    async with await browser.new_context() as context:
        page, _, _ = await enrolled_page(world, context, service)
        await connect_backend(world, page, service)
        before = await _applied(world)
        await page.goto(service + PAGE)
        steps = Steps(page)
        await steps.fill("Secret name", "payments-api")
        await steps.pick("Vault", "Agents")
        await steps.pick("Item", "Deployment")
        await steps.pick("Value field", "value")
        await steps.fill("Hosts and paths, one per line", "https://api.payments.example/v1/**")
        await steps.click("Review this change")
        await expect(page.locator("#credential-review")).to_be_visible()
        await steps.click("Confirm with your passkey")

        await _confirmed_here(page, service)
        assert steps.count == 7
    after = await _applied(world)
    assert after["change_sets"] == before["change_sets"] + 1
    assert after["team_grants"] == before["team_grants"] + 1
    assert after["secrets"] == before["secrets"] + 1


async def test_a_refused_field_is_named_and_the_owner_corrects_it(world, browser, service):
    async with await browser.new_context() as context:
        page, _, _ = await enrolled_page(world, context, service)
        await page.goto(service + PAGE)
        await page.get_by_label("Secret name", exact=True).fill("billing-api")
        await page.get_by_label("Value", exact=True).filter(visible=True).fill("a-typed-credential-value")
        hosts = page.get_by_label("Hosts and paths, one per line", exact=True)
        await hosts.fill("http://api.billing.example/v2/**")
        await page.get_by_role("button", name="Review this change").click()

        await expect(page.locator("#form-status")).to_have_attribute("data-state", "invalid")
        await expect(hosts).to_have_attribute("aria-invalid", "true")
        assert "http://api.billing.example" not in await page.locator("#form-status").inner_text()
        assert await world.db.fetch_value("SELECT count(*) FROM {{tables.change_sets}}") == 0

        await page.get_by_label("Value", exact=True).filter(visible=True).fill("a-typed-credential-value")
        await hosts.fill("https://api.billing.example/v2/**")
        await page.get_by_role("button", name="Review this change").click()
        await page.get_by_role("button", name="Confirm with your passkey").click()
        await _confirmed_here(page, service)


async def test_an_own_draft_barred_by_four_eyes_offers_no_confirmation(world, browser, service):
    from aweb_naapp_testing.owner_acts import INSTALLATION_ID

    from tests.test_change_sets import TEAM

    async with await browser.new_context() as context:
        page, _, _ = await enrolled_page(world, context, service)
        await page.goto(service + PAGE)
        await page.get_by_label("Secret name", exact=True).fill("billing-api")
        await page.get_by_label("Value", exact=True).filter(visible=True).fill("a-typed-value")
        await page.get_by_label("Hosts and paths, one per line", exact=True).fill(
            "https://api.billing.example/v2/**"
        )
        await page.get_by_role("button", name="Review this change").click()
        await expect(page.locator("#credential-review")).to_be_visible()
        change_id = await world.db.fetch_value("SELECT change_id FROM {{tables.change_sets}}")
        # After the draft, the installation starts requiring a second owner.
        await world.db.execute(
            "INSERT INTO {{tables.change_set_settings}} (installation_id, team_id, distinct_approver)"
            " VALUES ($1, $2, 'required') ON CONFLICT (installation_id, team_id)"
            " DO UPDATE SET distinct_approver = 'required'",
            INSTALLATION_ID,
            TEAM,
        )

        await page.goto(service + f"/installations/{INSTALLATION_ID}/change-sets/{change_id}/review")

        await expect(page.locator("#change-summary")).to_be_visible()
        await expect(page.get_by_role("button", name="Confirm with your passkey")).to_be_disabled()
        instructions = await page.locator("#approval-instructions").inner_text()
        assert "approval link sent" not in instructions
    assert await world.db.fetch_value("SELECT count(*) FROM {{tables.grants}}") == 0


async def test_the_page_drafts_what_the_production_root_test_drafts(world, browser, service):
    """The seam between the two tests: for the same inputs, the page submits the
    production-root test's payload and drafts a change set of the same shape."""
    import json

    from tests.test_one_page_credential import TEAM_SHAPE, _page, payload, shape

    async with await browser.new_context() as context:
        page, _, _ = await enrolled_page(world, context, service)
        await page.goto(service + PAGE)
        await page.get_by_label("Secret name", exact=True).fill("billing-api")
        await page.get_by_label("Value", exact=True).filter(visible=True).fill("a-typed-value")
        await page.get_by_label("Hosts and paths, one per line", exact=True).fill(
            "https://api.billing.example/v2/**"
        )
        await page.get_by_label("Approval", exact=True).select_option("per_use")
        async with page.expect_request(lambda r: r.url.endswith("/credentials/drafts")) as sent:
            await page.get_by_role("button", name="Review this change").click()
        submitted = (await sent.value).post_data_json
        await expect(page.locator("#credential-review")).to_be_visible()

    assert payload(submitted) == payload(_page())
    stored = await world.db.fetch_value("SELECT request FROM {{tables.change_sets}}")
    change = json.loads(stored) if isinstance(stored, str) else stored
    assert shape(change) == TEAM_SHAPE
