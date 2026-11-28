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

# A public address: no name to resolve, so only the browser's proxy stands
# between it and the container's route out. It answers https with a redirect.
OUTSIDE_ADDRESS = "https://1.1.1.1/"


def test_the_lane_browser_loads_lane_names_and_reaches_nothing_outside(
    folio: LaneApp, lane_browser: str
) -> None:
    with sync_playwright() as playwright:
        browser = playwright.chromium.connect(lane_browser)
        try:
            page = browser.new_page(ignore_https_errors=True)
            lane = page.goto(f"{folio.origin}/live")
            assert lane is not None and lane.status == 200

            with pytest.raises(Error):
                page.goto("https://example.com/")

            answered: list[str] = []
            page.on("response", lambda response: answered.append(response.url))
            with pytest.raises(Error):
                page.goto(OUTSIDE_ADDRESS)
            assert not [url for url in answered if url.startswith(OUTSIDE_ADDRESS)], answered
        finally:
            browser.close()
