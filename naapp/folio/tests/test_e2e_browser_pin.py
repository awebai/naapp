"""The lane's browser image is the Playwright release Folio's lock pins.

The Playwright server is the locked wheel's driver and the browsers are the
image's, so the two must be one release: a lock bump that leaves the image
behind gives the server browsers it cannot drive. The image's digest for each
release is reviewed into e2e-browser-images.toml, so a tag moved without its
digest, or a lock bumped without a reviewed image, fails here.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

APP_DIR = Path(__file__).resolve().parents[1]
IMAGE = re.compile(
    r"mcr\.microsoft\.com/playwright:v(?P<version>[0-9.]+)-noble@(?P<digest>sha256:[0-9a-f]{64})"
)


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


def reviewed_images() -> dict[str, str]:
    table = tomllib.loads((APP_DIR / "e2e-browser-images.toml").read_text(encoding="utf-8"))
    return table["images"]


def pin_problem(locked: str, image: str, reviewed: dict[str, str]) -> str | None:
    """Why ``image`` is not the reviewed image of the ``locked`` Playwright
    release, or None when it is."""
    match = IMAGE.fullmatch(image)
    if match is None:
        return f"{image} is not a Playwright release pinned by digest"
    if match["version"] != locked:
        return f"uv.lock pins playwright {locked}, the image is {image}"
    if locked not in reviewed:
        return f"no reviewed image digest for playwright {locked} in e2e-browser-images.toml"
    if match["digest"] != reviewed[locked]:
        return f"{image} is not the reviewed image of playwright {locked}, {reviewed[locked]}"
    return None


def test_the_browser_image_is_the_reviewed_image_of_the_locked_release() -> None:
    assert pin_problem(locked_playwright(), browser_image(), reviewed_images()) is None


OLD = "sha256:" + "a" * 64
NEW = "sha256:" + "b" * 64


@pytest.mark.parametrize(
    ("locked", "image", "reviewed", "problem"),
    [
        # The tag and the lock moved together, the digest stayed behind.
        ("1.63.1", f"mcr.microsoft.com/playwright:v1.63.1-noble@{OLD}",
         {"1.63.0": OLD, "1.63.1": NEW}, "is not the reviewed image of playwright 1.63.1"),
        # The lock moved, and no image of the new release was reviewed.
        ("1.63.1", f"mcr.microsoft.com/playwright:v1.63.1-noble@{OLD}",
         {"1.63.0": OLD}, "no reviewed image digest for playwright 1.63.1"),
        # The lock moved and the image did not.
        ("1.63.1", f"mcr.microsoft.com/playwright:v1.63.0-noble@{OLD}",
         {"1.63.0": OLD, "1.63.1": NEW}, "uv.lock pins playwright 1.63.1"),
        # A tag without a digest.
        ("1.63.0", "mcr.microsoft.com/playwright:v1.63.0-noble",
         {"1.63.0": OLD}, "is not a Playwright release pinned by digest"),
    ],
)
def test_a_stale_or_unreviewed_browser_image_is_refused(
    locked: str, image: str, reviewed: dict[str, str], problem: str
) -> None:
    found = pin_problem(locked, image, reviewed)
    assert found is not None and problem in found, found
