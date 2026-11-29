from __future__ import annotations

import re
from pathlib import Path

import pytest
from aweb_naapp.ops.jobs import JobAllowlist
from aweb_naapp.ops.render import OpsError, ProductionConfig, canonical_git_repo

from aweb_tasks.board_move import move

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


def _image_python() -> str:
    """The interpreter the image installs the app into; a bare python is the base image's."""
    dockerfile = (_TASKS_ROOT / "Dockerfile").read_text(encoding="utf-8")
    match = re.search(r"UV_PROJECT_ENVIRONMENT=(\S+)", dockerfile)
    assert match, "Dockerfile sets no UV_PROJECT_ENVIRONMENT"
    return f"{match.group(1)}/bin/python"


def test_the_one_off_jobs_are_exactly_the_reviewed_board_move_jobs() -> None:
    allowlist = JobAllowlist.load(_TASKS_ROOT / "ops" / "one-off-jobs.json")
    installation = "0b5e8a4c-6a1f-4d2e-9c3b-7f8e1d2a3b4c"

    assert sorted(allowlist.jobs) == sorted([
        "board-move-help", "board-move-list-live", *_MOVE_JOBS,
    ])
    assert allowlist.argv("board-move-help", {}) == [
        _image_python(), "-m", "aweb_tasks.board_move", "--help",
    ]
    # The rollback compare, with the installation id from the approved listing.
    assert allowlist.argv("board-move-list-live", {"installation_id": installation}) == [
        _image_python(), "-m", "aweb_tasks.board_move", "list-live", "--installation-id", installation,
    ]


@pytest.mark.parametrize("args", [
    pytest.param({"installation_id": "not-a-uuid"}, id="not a uuid"),
    pytest.param({"installation_id": "0b5e8a4c-6a1f-4d2e-9c3b-7f8e1d2a3b4c; true"}, id="a shell suffix"),
    pytest.param({}, id="no installation id"),
    pytest.param({"installation_id": "0b5e8a4c-6a1f-4d2e-9c3b-7f8e1d2a3b4c", "platform_roles": "x"},
                 id="a slot the job does not take"),
])
def test_the_list_live_job_refuses_anything_but_one_installation_uuid(args: dict[str, str]) -> None:
    allowlist = JobAllowlist.load(_TASKS_ROOT / "ops" / "one-off-jobs.json")

    with pytest.raises(OpsError):
        allowlist.argv("board-move-list-live", args)


# The list-live entry's receipts, fed the lines list-live itself emits.

_LIST_LIVE_RECEIPTS = [
    "platform roles: none",
    "platform roles: {roles:role_list}",
    "sha256 {sha256:sha256} bytes {bytes:uint} lines {lines:uint}",
    "refused: {code:code}|{principal:role_or_empty}|{role:role_or_empty}|{object:object}",
]


def _list_live():
    allowlist = JobAllowlist.load(_TASKS_ROOT / "ops" / "one-off-jobs.json")
    return allowlist.job("board-move-list-live", {"installation_id": "0b5e8a4c-6a1f-4d2e-9c3b-7f8e1d2a3b4c"})


def _printed(job, line: str):
    """What prod-job prints for ``line``: the first template that matches it whole."""
    for receipt in job.receipts:
        fields = receipt.match(line)
        if fields is not None:
            return receipt.template, fields
    return None


def test_the_list_live_entry_prints_its_reviewed_receipts_and_completes_on_digest_or_refusal() -> None:
    job = _list_live()

    assert [receipt.template for receipt in job.receipts] == _LIST_LIVE_RECEIPTS
    assert job.completes == tuple(_LIST_LIVE_RECEIPTS[2:])


def test_the_list_live_entry_parses_the_lines_list_live_emits() -> None:
    job = _list_live()
    listing = b"first row\nsecond row\n"
    # The same formats list-live prints (board_move/__main__.py): the roles line,
    # move.digest_line, and one "refused: " + Refusal.line() per refusal.
    roles = ("app_owner", "reader-2")
    refusals = [
        move.Refusal("lock_not_held", "app_role", None, "maintained.analysed"),
        move.Refusal("writer_owns_object", "app_role", "app_role", '"Odd Name"'),
        move.Refusal("grant_scope", None, None, "f(integer, text)"),
    ]

    assert _printed(job, f"platform roles: {', '.join(()) or 'none'}") == (_LIST_LIVE_RECEIPTS[0], {})
    assert _printed(job, f"platform roles: {', '.join(roles) or 'none'}") == (
        _LIST_LIVE_RECEIPTS[1], {"roles": list(roles)},
    )
    assert _printed(job, move.digest_line(listing)) == (
        _LIST_LIVE_RECEIPTS[2],
        {"sha256": move.listing_digest(listing), "bytes": len(listing), "lines": 2},
    )
    for refusal in refusals:
        template, fields = _printed(job, f"refused: {refusal.line()}")
        assert template == _LIST_LIVE_RECEIPTS[3]
        assert fields == {
            "code": refusal.code, "principal": refusal.principal or "", "role": refusal.role or "",
            "object": refusal.object or "",
        }


@pytest.mark.parametrize("line", [
    "refused: the installation is not exported",
    "Traceback (most recent call last):",
    "refused: lock_not_held|role with space||x",
])
def test_the_list_live_entry_never_prints_other_lines(line: str) -> None:
    assert _printed(_list_live(), line) is None


# The move's other jobs. Each prints its result and its refusals as fixed text
# with typed fields (board_move/__main__.py and move.py), so only those lines
# are printed. A refusal naming a team or carrying a provider's error has a
# colon or free text the types refuse, so it is only counted.
_LOAD_REFUSALS = [
    "refused: {schema:object} does not exist: load the export first",
    "refused: {schema:object} holds {exports:uint} exports, not one",
    "refused: the loaded export does not match its sha256 {sha256:sha256}",
]
# The team's installation as list-export reads it (move.destination). An
# unavailable installation authority carries its error's free text: it is only
# counted, and a rerun once the authority is back changes the outcome.
_DESTINATION_REFUSALS = [
    "refused: {team:team_id} has no active installation of {app:object}",
    "refused: the installation for {team:team_id} grants {scopes:scope_list}, not only tasks.read",
]
# The reviewed team mapping (Tasks spec s8 draft 10), as every job that names
# the installation reads it.
_MAPPING_REFUSALS = [
    "refused: no reviewed team mapping at {file:object}",
    "refused: {file:object} is not JSON",
    "refused: {file:object} must name exactly one source and one destination team",
    "refused: {file:object} names a team id that is not one",
    "refused: the export is {export:team_id}'s, not the mapping's source {source:team_id}",
    "refused: the installation is {team:team_id}'s, not the mapping's destination {destination:team_id}",
]
_MOVE_JOBS = {
    # A check that stops prints its stops as JSON, which is never printed, and
    # exits 2: with nothing to complete, the job reads failed.
    "board-move-check": (["check"], ["no stops in export sha256 {sha256:sha256}", *_LOAD_REFUSALS], []),
    "board-move-list-export": (
        ["list-export"],
        ["export sha256 {sha256:sha256} bytes {bytes:uint} lines {lines:uint}", *_LOAD_REFUSALS,
         "refused: {schema:object} does not exist", *_DESTINATION_REFUSALS],
        None,
    ),
    # The dataset line comes last, so it is the one that completes.
    "board-move-list-staged": (
        ["list-staged"],
        ["staged sha256 {sha256:sha256} bytes {bytes:uint} lines {lines:uint}",
         "dataset sha256 {sha256:sha256} bytes {bytes:uint} lines {lines:uint}",
         "refused: {schema:object} does not exist",
         "refused: {schema:object} is not staged",
         "refused: the staging schema holds {installations:uint} installations, not one"],
        slice(1, None),
    ),
    "board-move-discard": (["discard"], ["{schema:object} dropped", "{schema:object} did not exist"], None),
    "board-move-stage": (
        ["stage"],
        ["staged {installation:object} generation {generation:uint} in {schema:object}",
         *_LOAD_REFUSALS, *_MAPPING_REFUSALS, *_DESTINATION_REFUSALS,
         "refused: {schema:object} is already staged: discard it, then load and stage a new export",
         "refused: the export has stops: {stops:object}"],
        None,
    ),
    "board-move-open": (
        ["open", "--listing-sha256", "{listing_sha256}"],
        ["opened {installation:object}; {schema:object} dropped",
         *_LOAD_REFUSALS, *_MAPPING_REFUSALS, *_DESTINATION_REFUSALS,
         "refused: {schema:object} does not exist",
         "refused: {schema:object} does not list as the approved listing {sha256:sha256}",
         "refused: {schema:object} was staged by another team mapping, not {mapping:sha256}",
         "refused: the installation already has live {table:object}"],
        None,
    ),
}


@pytest.mark.parametrize("name", sorted(_MOVE_JOBS))
def test_each_move_job_runs_its_command_and_prints_only_its_reviewed_receipts(name: str) -> None:
    command, receipts, completes = _MOVE_JOBS[name]
    digest = "a" * 64
    args = {"listing_sha256": digest} if "{listing_sha256}" in command else {}
    job = JobAllowlist.load(_TASKS_ROOT / "ops" / "one-off-jobs.json").job(name, args)

    assert job.argv == [
        _image_python(), "-m", "aweb_tasks.board_move",
        *(digest if part == "{listing_sha256}" else part for part in command),
    ]
    assert [receipt.template for receipt in job.receipts] == receipts
    expected = receipts if completes is None else (receipts[completes] if isinstance(completes, slice) else completes)
    assert job.completes == tuple(expected)


@pytest.mark.parametrize("line", [
    '{"code": "blank_title", "reason": "a task\'s title is blank, which the app refuses", "subjects": ["t-1"]}',
    "refused: aweb:juan.aweb.ai has no active installation of tasks",
    "Traceback (most recent call last):",
])
def test_the_check_job_never_prints_stops_or_free_refusals(line: str) -> None:
    job = JobAllowlist.load(_TASKS_ROOT / "ops" / "one-off-jobs.json").job("board-move-check", {})

    assert _printed(job, line) is None


def test_the_list_export_job_prints_the_destination_refusals_move_raises() -> None:
    job = JobAllowlist.load(_TASKS_ROOT / "ops" / "one-off-jobs.json").job("board-move-list-export", {})
    team = "aweb:juan.aweb.ai"
    # The same text move.destination raises, as main prints it.
    missing = f"refused: {team} has no active installation of tasks"
    writable = f"refused: the installation for {team} grants {sorted({'tasks.read', 'tasks.write'})}, not only tasks.read"

    assert _printed(job, missing) == (_DESTINATION_REFUSALS[0], {"team": team, "app": "tasks"})
    assert _printed(job, writable) == (
        _DESTINATION_REFUSALS[1], {"team": team, "scopes": ["tasks.read", "tasks.write"]},
    )
    assert _printed(job, "refused: the installation authority is unavailable: registry timed out") is None


def test_the_open_job_takes_only_a_sha256_for_the_approved_listing() -> None:
    allowlist = JobAllowlist.load(_TASKS_ROOT / "ops" / "one-off-jobs.json")

    for args in ({"listing_sha256": "not-a-digest"}, {}, {"listing_sha256": "a" * 64, "extra": "b" * 64}):
        with pytest.raises(OpsError):
            allowlist.argv("board-move-open", args)
