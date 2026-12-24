"""The hosted service's Render descriptor is the settings the image starts from,
and the production manifest the prod-* targets operate builds what it does."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from aweb_naapp.ops.jobs import JobAllowlist
from aweb_naapp.ops.render import OpsError, ProductionConfig, canonical_git_repo
from aweb_naapp_testing.render_descriptor import RenderService, ThrowawayFiles, environment

from aweb_secrets.deployment import DeploymentSettings, create_app

_SECRETS_ROOT = Path(__file__).resolve().parents[1]
_MANIFEST = _SECRETS_ROOT / "ops" / "render-production.json"
_SERVICE = RenderService.load(_SECRETS_ROOT / "render.yaml")
# What the operator supplies for each sync: false setting, in shape only.
_OPERATOR = {
    "SECRETS_MAX_BACKUP_AGE_SECONDS": "2592000",
}
# The two databases the service connects to only once it serves.
_DATABASES = {
    "secrets-database-url": "postgresql://secrets@db.example.test/secrets",
    "secrets-custody-ledger-database-url": "postgresql://ledger@db.example.test/ledger",
}


@pytest.fixture
def descriptor_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    for key in os.environ:
        if key.startswith(("SECRETS_", "AWEB_")):
            monkeypatch.delenv(key)
    files = tmp_path / "secrets"
    files.mkdir()
    ThrowawayFiles(files, dict(_DATABASES)).write(_SERVICE)
    settings = environment(_SERVICE, operator=_OPERATOR, files=files)
    for key, value in settings.items():
        monkeypatch.setenv(key, value)
    return settings


def test_the_image_entry_point_starts_from_the_descriptors_settings(descriptor_environment) -> None:
    service = create_app()

    assert service.runtime.settings.public_origin == "https://secrets.aweb.ai"
    assert service.runtime.settings.console_origin == "https://secrets-console.aweb.ai"
    assert service.runtime.settings.custody_key_file is not None
    # The descriptor sets no mail: the service runs without it (aweb-aekf).
    assert service.runtime.settings.email_smtp_host is None


def test_the_image_entry_point_refuses_to_start_without_a_registry(
    descriptor_environment, monkeypatch: pytest.MonkeyPatch
) -> None:
    # It starts as described, or the refusal below would prove nothing.
    create_app()
    monkeypatch.delenv("SECRETS_AWID_REGISTRY_URL")

    with pytest.raises(ValueError, match="awid_registry_url"):
        create_app()


def test_every_descriptor_setting_is_one_the_app_reads(
    descriptor_environment, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Without it, or with a value no setting takes, the service refuses to
    # start or starts with other settings: a setting it never reads would
    # change neither.
    # It starts as described, or every refusal below would prove nothing.
    create_app()
    read = DeploymentSettings(_env_file=None).model_dump()
    unread = []
    for key, value in descriptor_environment.items():
        changed = False
        for replacement in (None, "\x7f"):
            if replacement is None:
                monkeypatch.delenv(key)
            else:
                monkeypatch.setenv(key, replacement)
            try:
                create_app()
                changed = changed or DeploymentSettings(_env_file=None).model_dump() != read
            except Exception:
                changed = True
            monkeypatch.setenv(key, value)
        if not changed:
            unread.append(key)
    assert unread == []


def test_the_descriptor_names_both_origins_as_its_custom_domains() -> None:
    hosts = {
        urlsplit(_SERVICE.env[key] or "").hostname
        for key in ("SECRETS_PUBLIC_ORIGIN", "SECRETS_CONSOLE_ORIGIN")
    }
    assert set(_SERVICE.domains) == hosts
    assert len(hosts) == 2


def test_every_credential_is_a_secret_file_and_custody_is_the_mounted_key() -> None:
    files = _SERVICE.secret_files()

    assert "secrets-custody-key" in files
    assert "SECRETS_KMS_KEY_ID" not in _SERVICE.env
    assert not [key for key in _SERVICE.env if key.endswith(("_DATABASE_URL", "_TOKEN"))]
    assert set(_DATABASES) <= set(files)


def test_the_production_manifest_refuses_until_the_operator_names_the_service(tmp_path) -> None:
    raw = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    with pytest.raises(OpsError):
        ProductionConfig.load(_MANIFEST)

    raw.update(service_id="srv-firstdeploy0000000", origin_url="https://secrets-0000.onrender.com")
    filled = tmp_path / "render-production.json"
    filled.write_text(json.dumps(raw), encoding="utf-8")
    config = ProductionConfig.load(filled)

    # Image-backed: the release's image of this app, deployed by digest.
    assert config.image_backed
    assert config.image_repository == _SERVICE.fields["image"] == "ghcr.io/awebai/secrets"
    assert _SERVICE.fields["runtime"] == "image"
    assert canonical_git_repo(config.repo) == "github.com/awebai/naapp"
    assert config.branch == "main"
    assert config.service_name == _SERVICE.fields["name"]
    assert config.region == _SERVICE.fields["region"]
    assert config.public_url == _SERVICE.env["SECRETS_PUBLIC_ORIGIN"]
    assert config.health_path == _SERVICE.fields["healthCheckPath"]


_MAKEFILE = (_SECRETS_ROOT / "Makefile").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "command", ["status", "deploy", "wait", "verify", "rollback", "suspend", "resume", "job"]
)
def test_each_production_operation_is_a_make_target_running_the_shared_tool(command: str) -> None:
    recipe = re.search(rf"^prod-{command}:\n((?:\t.*\n)+)", _MAKEFILE, re.MULTILINE)
    assert recipe, f"Makefile has no prod-{command} target"
    assert re.search(
        rf"uv run python -m aweb_naapp\.ops --config \$\(PROD_CONFIG\) {command}\b", recipe.group(1)
    ), recipe.group(1)


def test_the_secrets_service_lists_no_one_off_jobs() -> None:
    path = _SECRETS_ROOT / "ops" / "one-off-jobs.json"

    assert json.loads(path.read_text(encoding="utf-8")) == {}
    with pytest.raises(OpsError):
        JobAllowlist.load(path)
