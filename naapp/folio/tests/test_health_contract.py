"""The deploy tool's health check accepts what this app's health path really answers.

Folio's own app answers its configured health path, and that answer goes
through the shared tool's check (aweb_naapp.ops.render), so a change to either
side fails here rather than at a production deploy."""

from __future__ import annotations

from pathlib import Path

import pytest
from aweb_naapp.ops import render
from aweb_naapp_testing.render_deploy import deployed_environment
from fastapi.testclient import TestClient

import folio.api as folio_api
from folio.config import Settings

_CONFIG = render.ProductionConfig.load(
    Path(__file__).resolve().parents[1] / "ops" / "render-production.json"
)
_COMMIT = "c" * 40


def test_the_deploy_tool_accepts_folio_s_own_health_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in deployed_environment(_CONFIG, _COMMIT).items():
        monkeypatch.setenv(name, value)

    answer = TestClient(folio_api.create_app(Settings(public_origin=_CONFIG.public_url))).get(
        _CONFIG.health_path
    )

    assert "deployment" in answer.json()
    url = f"{_CONFIG.origin_url}{_CONFIG.health_path}"
    identity = render.health_identity(_CONFIG, url, _COMMIT, answer.status_code, answer.content)
    assert identity == {"service": _CONFIG.app_id, "git_sha": _COMMIT}
