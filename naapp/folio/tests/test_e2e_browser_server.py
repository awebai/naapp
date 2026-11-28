"""The lane's browser server starts on any Docker host.

It is the locked playwright wheel's JavaScript package, run by the image's own
Node, so a runner of another platform (a Mac under Docker Desktop, whose wheel
carries a Mach-O Node) starts it as well as Linux CI does. The check starts only
the browser service, from the same Compose file, mount and command the lane
uses, on a lane of its own.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from folio_lane import browser_endpoint, folio_compose_lane, require_e2e_enabled
from playwright.sync_api import sync_playwright

pytestmark = pytest.mark.e2e

# Not the session lane's subnet, so the check runs beside it.
CHECK_SUBNET = "172.31.241.0/24"


def test_the_browser_server_starts_from_the_locked_package_on_this_host(tmp_path: Path) -> None:
    require_e2e_enabled()
    lane = folio_compose_lane(
        f"folio-browser-check-{uuid.uuid4().hex[:8]}", tmp_path, subnet=CHECK_SUBNET
    )
    try:
        lane.up("playwright")
        endpoint = browser_endpoint(lane)
        with sync_playwright() as playwright:
            browser = playwright.chromium.connect(endpoint)
            try:
                assert browser.version
            finally:
                browser.close()
    finally:
        lane.close()
