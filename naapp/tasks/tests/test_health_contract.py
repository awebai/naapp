"""The deploy tool's health check accepts what this app's health path really answers.

Tasks' own app answers its configured health path, and that answer goes through
the shared tool's check (aweb_naapp.ops.render), so a change to either side
fails here rather than at a production deploy."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from aweb_naapp.ops import render
from aweb_naapp_testing.render_deploy import deployed_environment

from aweb_tasks.app import create_app
from aweb_tasks.config import TasksSettings

from .deployment import write_key_files

_CONFIG = render.ProductionConfig.load(
    Path(__file__).resolve().parents[1] / "ops" / "render-production.json"
)
_COMMIT = "c" * 40


async def test_the_deploy_tool_accepts_tasks_own_health_answer(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for name, value in deployed_environment(_CONFIG, _COMMIT).items():
        monkeypatch.setenv(name, value)
    settings = TasksSettings(
        _env_file=None, public_origin=_CONFIG.public_url, app_key_files=write_key_files(tmp_path)
    )

    transport = httpx.ASGITransport(app=create_app(settings))
    async with httpx.AsyncClient(transport=transport, base_url=_CONFIG.public_url) as client:
        answer = await client.get(_CONFIG.health_path)

    assert "deployment" in answer.json()
    url = f"{_CONFIG.origin_url}{_CONFIG.health_path}"
    identity = render.health_identity(_CONFIG, url, _COMMIT, answer.status_code, answer.content)
    assert identity == {"service": _CONFIG.app_id, "git_sha": _COMMIT}
