"""The lane's Chromium reaches the lane and nothing else.

Its container needs a network with a route out to publish the Playwright
port, so the browser itself is held to the lane's names: a browser journey
cannot quietly come to depend on the internet.
"""

from __future__ import annotations

import pytest
from aweb_naapp_testing.lane_team import LaneApp
from playwright.sync_api import Error, sync_playwright

pytestmark = pytest.mark.e2e


def test_the_lane_browser_loads_lane_names_and_resolves_no_outside_name(
    folio: LaneApp, lane_browser: str
) -> None:
    with sync_playwright() as playwright:
        browser = playwright.chromium.connect(lane_browser)
        try:
            page = browser.new_page(ignore_https_errors=True)
            lane = page.goto(f"{folio.origin}/live")
            assert lane is not None and lane.status == 200
            with pytest.raises(Error, match="ERR_NAME_NOT_RESOLVED"):
                page.goto("https://example.com/")
        finally:
            browser.close()
