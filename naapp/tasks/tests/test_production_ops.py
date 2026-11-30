from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from aweb_naapp.ops.jobs import JobAllowlist
from aweb_naapp.ops.render import OpsError, ProductionConfig, canonical_git_repo

_TASKS_ROOT = Path(__file__).resolve().parents[1]
_REPO_ROOT = _TASKS_ROOT.parents[1]
_MANIFEST = _TASKS_ROOT / "ops" / "render-production.json"


def _config() -> ProductionConfig:
    return ProductionConfig.load(_MANIFEST)


def test_the_production_manifest_is_valid_and_builds_tasks_from_the_repository_root() -> None:
    config = _config()

    assert canonical_git_repo(config.repo) == "github.com/awebai/naapp"
    assert config.root_dir == ""
    assert config.docker_context == "."
    assert (_REPO_ROOT / config.dockerfile_path).resolve() == _TASKS_ROOT / "Dockerfile"


def test_the_render_template_builds_the_way_the_manifest_does() -> None:
    config = _config()
    template = (_TASKS_ROOT / "render.yaml").read_text(encoding="utf-8")

    def value(key: str) -> str:
        match = re.search(rf"^\s+{key}:\s*(\S*)\s*$", template, re.MULTILINE)
        assert match, f"render.yaml has no {key}"
        return match.group(1).strip("'\"")

    assert value("dockerfilePath") == config.dockerfile_path
    assert value("dockerContext") == config.docker_context
    assert value("rootDir") == config.root_dir
    assert value("healthCheckPath") == config.health_path


_MAKEFILE = (_TASKS_ROOT / "Makefile").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "command", ["status", "deploy", "wait", "verify", "rollback", "suspend", "resume", "job"]
)
def test_each_production_operation_is_a_make_target_running_the_shared_tool(command: str) -> None:
    recipe = re.search(rf"^prod-{command}:\n((?:\t.*\n)+)", _MAKEFILE, re.MULTILINE)
    assert recipe, f"Makefile has no prod-{command} target"
    assert re.search(
        rf"uv run python -m aweb_naapp\.ops --config \$\(PROD_CONFIG\) {command}\b", recipe.group(1)
    ), recipe.group(1)


def test_the_tasks_service_lists_no_one_off_jobs() -> None:
    # prod-job loads the allowlist before it reads a Render key or sends
    # anything, and an empty allowlist refuses there.
    path = _TASKS_ROOT / "ops" / "one-off-jobs.json"

    assert json.loads(path.read_text(encoding="utf-8")) == {}
    with pytest.raises(OpsError):
        JobAllowlist.load(path)
