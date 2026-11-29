"""The deploy tool's health check accepts what Library's /health really answers.

Library's own app, started on a real database with its production Render
metadata, answers its health path, and that answer goes through render_ops'
check, so a change to either side fails here rather than at a production
deploy."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from aweb_naapp_testing.databases import TEST_SCHEMA
from fastapi.testclient import TestClient

from scripts import render_ops

_CONFIG = render_ops.ProductionConfig.load(
    Path(__file__).resolve().parents[1] / "ops" / "render-production.json"
)
_COMMIT = "c" * 40


def _deployed_environment(commit: str) -> dict[str, str]:
    """The automatic Render metadata of the pinned service deploying ``commit``."""
    return {
        "RENDER_SERVICE_ID": _CONFIG.service_id,
        "RENDER_SERVICE_NAME": _CONFIG.service_slug,
        "RENDER_EXTERNAL_HOSTNAME": urlsplit(_CONFIG.origin_url).hostname or "",
        "RENDER_GIT_REPO_SLUG": urlsplit(_CONFIG.repo).path.strip("/"),
        "RENDER_GIT_BRANCH": _CONFIG.branch,
        "RENDER_GIT_COMMIT": commit,
    }


def _library_health(monkeypatch: pytest.MonkeyPatch, database_url: str) -> tuple[int, bytes]:
    from library.api import create_app
    from library.config import Settings

    for name, value in _deployed_environment(_COMMIT).items():
        monkeypatch.setenv(name, value)
    settings = Settings(
        _env_file=None,
        database_url=database_url,
        db_schema=TEST_SCHEMA,
        public_origin=_CONFIG.public_url,
    )
    with TestClient(create_app(settings)) as client:
        answer = client.get(_CONFIG.health_path)
    return answer.status_code, answer.content


def test_the_deploy_tool_accepts_library_s_own_health_answer(
    monkeypatch: pytest.MonkeyPatch, database_url: str
) -> None:
    status, body = _library_health(monkeypatch, database_url)
    url = f"{_CONFIG.origin_url}{_CONFIG.health_path}"

    class Response:
        def __init__(self) -> None:
            self.status = status

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def geturl(self) -> str:
            return url

        def read(self, *args) -> bytes:
            return body

    monkeypatch.setattr(render_ops, "open_health_url", lambda url, timeout, user_agent: Response())
    payload = render_ops.verify_health(
        url, expected_commit=_COMMIT, expected_service_id=_CONFIG.service_id
    )

    # The shape the production deploy met: identity plus the app's own checks.
    assert {"deployment", "checks", "details"} <= set(json.loads(body))
    # The details are figures of the moment, never compared or reported.
    assert "details" not in payload
    assert payload["build"]["git_sha"] == _COMMIT
    assert payload["deployment"]["service_id"] == _CONFIG.service_id
