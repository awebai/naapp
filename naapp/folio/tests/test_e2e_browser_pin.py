"""The lane's browser image is the Playwright release Folio's lock pins.

The Playwright server is the locked wheel's driver and the browsers are the
image's, so the two must be one release: a lock bump that leaves the image
behind gives the server browsers it cannot drive.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

APP_DIR = Path(__file__).resolve().parents[1]


def locked_playwright() -> str:
    lock = tomllib.loads((APP_DIR / "uv.lock").read_text(encoding="utf-8"))
    [version] = [package["version"] for package in lock["package"] if package["name"] == "playwright"]
    return version


def browser_image() -> str:
    """The image of the lane's browser service: the one Playwright image the
    Compose file names."""
    compose = (APP_DIR / "docker-compose.e2e.yml").read_text(encoding="utf-8")
    [image] = re.findall(r"^\s+image: (mcr\.microsoft\.com/playwright\S*)$", compose, re.MULTILINE)
    return image


def test_the_browser_image_is_the_locked_playwright_release_by_digest() -> None:
    image = browser_image()
    match = re.fullmatch(
        r"mcr\.microsoft\.com/playwright:v(?P<version>[0-9.]+)-noble@sha256:[0-9a-f]{64}", image
    )
    assert match, f"the lane's browser image is not a Playwright release pinned by digest: {image}"
    assert match["version"] == locked_playwright(), (
        f"uv.lock pins playwright {locked_playwright()}, the lane's browser image is {image}"
    )
