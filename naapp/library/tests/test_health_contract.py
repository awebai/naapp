"""The deploy tool's health check accepts what this app's /health really answers.

Library's own app, started on a real database, answers its health path, and that
answer goes through the shared tool's check (aweb_naapp.ops.render), so a change
to either side fails here rather than at a production deploy."""

from __future__ import annotations

from pathlib import Path

import pytest
from aweb_naapp.ops import render
from aweb_naapp_testing.databases import TEST_SCHEMA
from aweb_naapp_testing.render_deploy import deployed_environment
from fastapi.testclient import TestClient

_CONFIG = render.ProductionConfig.load(
    Path(__file__).resolve().parents[1] / "ops" / "render-production.json"
)
_COMMIT = "c" * 40


def test_the_deploy_tool_accepts_library_s_own_health_answer(
    monkeypatch: pytest.MonkeyPatch, database_url: str
) -> None:
    from library.api import create_app
    from library.config import Settings

    for name, value in deployed_environment(_CONFIG, _COMMIT).items():
        monkeypatch.setenv(name, value)
    settings = Settings(
        _env_file=None,
        database_url=database_url,
        db_schema=TEST_SCHEMA,
        public_origin=_CONFIG.public_url,
    )
    with TestClient(create_app(settings)) as client:
        answer = client.get(_CONFIG.health_path)

    # The shape the production deploy met: identity plus the app's own checks.
    assert {"deployment", "checks", "details"} <= set(answer.json())
    url = f"{_CONFIG.origin_url}{_CONFIG.health_path}"
    identity = render.health_identity(_CONFIG, url, _COMMIT, answer.status_code, answer.content)
    assert identity == {"service": _CONFIG.app_id, "git_sha": _COMMIT}
