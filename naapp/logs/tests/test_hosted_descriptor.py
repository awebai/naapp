"""The hosted service's Render descriptor is the settings the image starts from,
and the production manifest the prod-* targets operate builds what it does."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest
from aweb_naapp.ops.jobs import JobAllowlist
from aweb_naapp.ops.render import OpsError, ProductionConfig, canonical_git_repo
from aweb_naapp.runtime.origins import OriginApps
from aweb_naapp_testing.render_descriptor import RenderService, ThrowawayFiles, environment

from aweb_logs.app import serve
from aweb_logs.config import LogsSettings

_LOGS_ROOT = Path(__file__).resolve().parents[1]
_MANIFEST = _LOGS_ROOT / "ops" / "render-production.json"
_SERVICE = RenderService.load(_LOGS_ROOT / "render.yaml")
# What the operator supplies for each sync: false setting, in shape only. The
# descriptor has none: it sets no mail, and the service runs without it.
_OPERATOR: dict[str, str] = {}
# The two databases the service connects to only once it serves.
_DATABASES = {
    "logs-database-url": "postgresql://logs@db.example.test/logs",
    "logs-purge-ledger-database-url": "postgresql://ledger@db.example.test/ledger",
}


@pytest.fixture
def descriptor_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    for key in os.environ:
        if key.startswith(("LOGS_", "AWEB_")):
            monkeypatch.delenv(key)
    files = tmp_path / "secrets"
    files.mkdir()
    ThrowawayFiles(files, dict(_DATABASES)).write(_SERVICE)
    settings = environment(_SERVICE, operator=_OPERATOR, files=files)
    for key, value in settings.items():
        monkeypatch.setenv(key, value)
    return settings


async def test_the_image_entry_point_starts_from_the_descriptors_settings(
    descriptor_environment,
) -> None:
    service = serve()

    assert isinstance(service, OriginApps)
    # The descriptor sets no mail (aweb-aekf).
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=service.api_app), base_url="https://logs.aweb.ai"
    ) as client:
        live = await client.get("/live")
    assert live.json()["labels"] == {"mail": "not_configured"}


def test_the_image_entry_point_refuses_to_start_without_a_registry(
    descriptor_environment, monkeypatch: pytest.MonkeyPatch
) -> None:
    # It starts as described, or the refusal below would prove nothing.
    serve()
    monkeypatch.delenv("LOGS_AWID_REGISTRY_URL")

    with pytest.raises(ValueError, match="awid_registry_url"):
        serve()


def test_every_descriptor_setting_is_one_the_app_reads(
    descriptor_environment, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Without it, or with a value no setting takes, the service refuses to
    # start or starts with other settings: a setting it never reads would
    # change neither.
    # It starts as described, or every refusal below would prove nothing.
    serve()
    read = LogsSettings(_env_file=None).model_dump()
    unread = []
    for key, value in descriptor_environment.items():
        changed = False
        for replacement in (None, "\x7f"):
            if replacement is None:
                monkeypatch.delenv(key)
            else:
                monkeypatch.setenv(key, replacement)
            try:
                serve()
                changed = changed or LogsSettings(_env_file=None).model_dump() != read
            except Exception:
                changed = True
            monkeypatch.setenv(key, value)
        if not changed:
            unread.append(key)
    assert unread == []


def test_the_descriptor_names_both_origins_as_its_custom_domains() -> None:
    hosts = {
        urlsplit(_SERVICE.env[key] or "").hostname
        for key in ("LOGS_PUBLIC_ORIGIN", "LOGS_CONSOLE_ORIGIN")
    }
    assert set(_SERVICE.domains) == hosts
    assert len(hosts) == 2


def test_every_credential_is_a_secret_file() -> None:
    files = _SERVICE.secret_files()

    assert not [key for key in _SERVICE.env if key.endswith(("_DATABASE_URL", "_TOKEN"))]
    assert set(_DATABASES) <= set(files)


def test_the_production_manifest_refuses_until_the_operator_names_the_service(tmp_path) -> None:
    raw = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    with pytest.raises(OpsError):
        ProductionConfig.load(_MANIFEST)

    raw.update(service_id="srv-firstdeploy0000000", origin_url="https://logs-0000.onrender.com")
    filled = tmp_path / "render-production.json"
    filled.write_text(json.dumps(raw), encoding="utf-8")
    config = ProductionConfig.load(filled)

    # Image-backed: the release's image of this app, deployed by digest.
    assert config.image_backed
    assert config.image_repository == _SERVICE.fields["image"] == "ghcr.io/awebai/logs"
    assert _SERVICE.fields["runtime"] == "image"
    assert canonical_git_repo(config.repo) == "github.com/awebai/naapp"
    assert config.branch == "main"
    assert config.service_name == _SERVICE.fields["name"]
    assert config.region == _SERVICE.fields["region"]
    assert config.public_url == _SERVICE.env["LOGS_PUBLIC_ORIGIN"]
    assert config.health_path == _SERVICE.fields["healthCheckPath"]


_MAKEFILE = (_LOGS_ROOT / "Makefile").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "command", ["status", "deploy", "wait", "verify", "rollback", "suspend", "resume", "job"]
)
def test_each_production_operation_is_a_make_target_running_the_shared_tool(command: str) -> None:
    recipe = re.search(rf"^prod-{command}:\n((?:\t.*\n)+)", _MAKEFILE, re.MULTILINE)
    assert recipe, f"Makefile has no prod-{command} target"
    assert re.search(
        rf"uv run python -m aweb_naapp\.ops --config \$\(PROD_CONFIG\) {command}\b", recipe.group(1)
    ), recipe.group(1)


def test_the_logs_service_lists_no_one_off_jobs() -> None:
    path = _LOGS_ROOT / "ops" / "one-off-jobs.json"

    assert json.loads(path.read_text(encoding="utf-8")) == {}
    with pytest.raises(OpsError):
        JobAllowlist.load(path)
