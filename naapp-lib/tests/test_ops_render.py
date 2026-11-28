from __future__ import annotations

import hashlib
import json
import shlex
import subprocess
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

import pytest

from aweb_naapp.ops import __main__ as ops_cli
from aweb_naapp.ops import jobs, render, suspension
from aweb_naapp.ops.jobs import JobAllowlist
from aweb_naapp.ops.render import OpsError, ProductionConfig, RenderClient

SERVICE_ID = "srv-folio0000000000000000"
LIVE_COMMIT = "a" * 40
LIVE_DEPLOY = "dep-live0001"
EARLIER_COMMIT = "b" * 40
EARLIER_DEPLOY = "dep-earlier01"
OWNER_ID = "tea-owner000000000000"
JOB_ID = "job-" + "0" * 20


@dataclass
class RawBody:
    content_type: str
    data: bytes
    # A Content-Length longer than the data sent: the reader sees a truncated body.
    declared_length: int | None = None


@dataclass
class Redirect:
    location: str


DROP = object()


@dataclass
class FakeRender:
    """The Render API and the deployed service, served over real HTTP on loopback."""

    service: dict[str, Any]
    deploys: list[dict[str, Any]]
    health_status: int = 200
    # Health answers before the service settles: (status, payload) pairs served
    # in order, then the live answer. A payload of bytes is sent as it is.
    health_not_yet: list[tuple[int, Any]] = field(default_factory=list)
    health_extra: dict[str, Any] = field(default_factory=dict)
    health_service: str = "folio"
    health_headers: dict[str, str] = field(default_factory=dict)
    # Cloudflare on the public zone answers its browser-signature 403 (error 1010)
    # to Python's default User-Agent (naapp/library/docs/production-operations.md).
    edge_refuses_default_python_agent: bool = False
    health_agents: list[str] = field(default_factory=list)
    api_agents: list[str] = field(default_factory=list)
    api_authorizations: list[str] = field(default_factory=list)
    # Render answering every API request with this status (an error).
    api_status: int | None = None
    # Called after a POST is answered, and on every poll of a deploy.
    after_post: Any = None
    on_poll: Any = None
    # The health body is cut short of its Content-Length.
    health_truncated: bool = False
    # Bytes sent in place of any HTTP response at all (a broken status line).
    health_raw: bytes | None = None
    requests: list[tuple[str, str, Any]] = field(default_factory=list)
    polls_until_live: int = 1
    # While suspended, what the service's URLs answer instead of the app.
    suspended_page: tuple[int, RawBody | Redirect] = (503, RawBody("text/html", b"<html>Service Suspended</html>"))
    # Service reads of the suspended field before a suspend or resume shows.
    suspend_reads_before_change: int = 0
    never_suspends: bool = False
    resume_redeploys: bool = False
    # What /health serves as the app's build and deployment identity; None is the live deploy.
    app_git_sha: str | None = None
    app_service_id: str = SERVICE_ID
    # A page that answers the health path in place of the app.
    health_page: tuple[int, RawBody] | None = None
    # A health URL that redirects to another path serving the app's identity.
    health_redirect: str | None = None
    job_create_refusal: tuple[int, dict[str, Any]] | None = None
    job_statuses: list[str] = field(default_factory=lambda: ["pending", "running", "succeeded"])
    job: dict[str, Any] | None = None
    job_logs: list[str] = field(default_factory=lambda: ["usage: board_move [-h]"])
    log_pages: int = 1
    log_reads_before_lines: int = 0
    # Job reads after a cancel that still show the job's previous status.
    reads_before_cancel_shows: int = 0
    cancel_ignored: bool = False
    # (method, path suffix) -> how many times to answer 503 instead, e.g. ("POST", "/cancel").
    unavailable: dict[tuple[str, str], int] = field(default_factory=dict)
    unavailable_status: int = 503
    # Record the job, then answer 503 as if the answer was lost.
    create_records_then_fails: bool = False
    # (method, path suffix) whose connection is dropped without an answer.
    drop_connection: tuple[str, str] | None = None
    _cancel_pending: int | None = None
    # A rollback on a suspended service: whether it lifts the suspension, and how
    # many build-log lines it produces.
    rollback_resumes: bool = False
    rollback_build_lines: int = 0
    build_logs: list[str] = field(default_factory=list)
    _counter: int = 0
    _pending_suspend: tuple[str, int] | None = None

    def handle(self, method: str, path: str, body: Any, user_agent: str = "") -> tuple[int, Any]:
        self.requests.append((method, path, body))
        if path.startswith("/v1/"):
            if self.api_status is not None:
                return self.api_status, {"message": "denied"}
        route = urlsplit(path).path
        for (rule_method, suffix), times in self.unavailable.items():
            if times > 0 and method == rule_method and route.endswith(suffix):
                self.unavailable[(rule_method, suffix)] = times - 1
                return self.unavailable_status, {"message": "upstream unavailable"}
        if self.drop_connection is not None:
            drop_method, drop_suffix = self.drop_connection
            if method == drop_method and route.endswith(drop_suffix):
                return 0, DROP
        base = f"/v1/services/{SERVICE_ID}"
        if method == "GET" and path == "/elsewhere":
            return 200, self._app_identity()
        if method == "GET" and path == "/health":
            self.health_agents.append(user_agent)
            if self.health_redirect is not None:
                return 302, Redirect(self.health_redirect)
            if self.edge_refuses_default_python_agent and user_agent.startswith("Python-urllib/"):
                return 403, {"error": 1010}
            if self.health_not_yet:
                return self.health_not_yet.pop(0)
            if self.service.get("suspended") == "suspended":
                return self.suspended_page
            if self.health_page is not None:
                return self.health_page
            return self.health_status, self._app_identity()
        if method == "GET" and path == base:
            self._advance_suspension()
            return 200, self.service
        if method == "POST" and path in {f"{base}/suspend", f"{base}/resume"}:
            target = "suspended" if path.endswith("/suspend") else "not_suspended"
            if not (self.never_suspends and target == "suspended"):
                self._pending_suspend = (target, self.suspend_reads_before_change)
            if target == "not_suspended" and self.resume_redeploys:
                live = next(deploy for deploy in self.deploys if deploy["status"] == "live")
                live["status"] = "deactivated"
                self._counter += 1
                self.deploys.insert(
                    0, {"id": f"dep-new{self._counter:04d}", "status": "live", "commit": dict(live["commit"])}
                )
            return 202, RawBody("application/json", b"")
        if method == "POST" and path == f"{base}/jobs":
            if self.job_create_refusal is not None:
                return self.job_create_refusal
            self.job = {
                "id": JOB_ID, "serviceId": SERVICE_ID, "startCommand": body["startCommand"],
                "planId": "plan-srv-006", "createdAt": "2026-11-28T10:00:00Z", "status": self.job_statuses[0],
            }
            if self.create_records_then_fails:
                return 503, {"message": "upstream unavailable"}
            return 201, self.job
        if method == "GET" and path == f"{base}/jobs/{JOB_ID}" and self.job is not None:
            if self._cancel_pending is not None:
                if self._cancel_pending > 0:
                    self._cancel_pending -= 1
                else:
                    self.job["status"] = "canceled"
            elif self.job["status"] != "canceled" and self.job_statuses:
                self.job["status"] = self.job_statuses.pop(0)
            return 200, self.job
        if method == "POST" and path == f"{base}/jobs/{JOB_ID}/cancel" and self.job is not None:
            if not self.cancel_ignored:
                self._cancel_pending = self.reads_before_cancel_shows
            return 200, self.job
        if method == "GET" and path.startswith("/v1/logs?"):
            return 200, self._logs(path)
        if method == "GET" and path.startswith(f"{base}/deploys?"):
            return 200, [{"deploy": deploy, "cursor": "x"} for deploy in self.deploys]
        if method == "GET" and path.startswith(f"{base}/deploys/"):
            deploy = self._find(path.rsplit("/", 1)[1])
            if deploy is None:
                return 404, {}
            if self.on_poll is not None:
                self.on_poll(deploy)
            if deploy["status"] == "build_in_progress":
                deploy["_polls"] = deploy.get("_polls", 0) + 1
                if deploy["_polls"] >= self.polls_until_live:
                    for other in self.deploys:
                        if other["status"] == "live":
                            other["status"] = "deactivated"
                    deploy["status"] = "live"
            return 200, deploy
        if method == "POST" and path == f"{base}/deploys":
            created = self._create(str(body["commitId"]))
            if self.after_post is not None:
                self.after_post()
            return 201, created
        if method == "POST" and path == f"{base}/rollback":
            target = self._find(str(body["deployId"]))
            if target is None:
                return 404, {}
            created = self._create(target["commit"]["id"])
            created["trigger"] = "rollback"
            if self.rollback_resumes:
                self._pending_suspend = ("not_suspended", 0)
            self.build_logs.extend(f"building line {n}" for n in range(self.rollback_build_lines))
            if self.after_post is not None:
                self.after_post()
            return 201, created
        return 404, {}

    def _advance_suspension(self) -> None:
        if self._pending_suspend is None:
            return
        target, remaining = self._pending_suspend
        if remaining > 0:
            self._pending_suspend = (target, remaining - 1)
            return
        self.service["suspended"] = target
        self._pending_suspend = None

    def _app_identity(self) -> dict[str, Any]:
        live = next((deploy for deploy in self.deploys if deploy["status"] == "live"), None)
        sha = self.app_git_sha or (live["commit"]["id"] if live else None)
        return {
            "status": "ok",
            "service": self.health_service,
            "build": {"git_sha": sha},
            "deployment": {"service_id": self.app_service_id, "commit": sha},
            **self.health_extra,
        }

    def _logs(self, path: str) -> dict[str, Any]:
        query = parse_qs(urlsplit(path).query)
        assert query["ownerId"] == [OWNER_ID]
        if query["resource"] == [SERVICE_ID]:
            assert query["type"] == ["build"]
            return {
                "hasMore": False, "nextStartTime": None, "nextEndTime": None,
                "logs": [
                    {"id": f"b-{n}", "message": line, "timestamp": "2026-11-28T10:00:01Z", "labels": []}
                    for n, line in enumerate(self.build_logs)
                ],
            }
        assert query["resource"] == [JOB_ID]
        if self.log_reads_before_lines > 0:
            self.log_reads_before_lines -= 1
            return {"hasMore": False, "nextStartTime": None, "nextEndTime": None, "logs": []}
        page = int(query.get("startTime", ["0"])[0] == "2026-11-28T10:00:05Z")
        lines = self.job_logs if self.log_pages == 1 else self.job_logs[page::2]
        more = self.log_pages > 1 and page == 0
        return {
            "hasMore": more,
            "nextStartTime": "2026-11-28T10:00:05Z" if more else None,
            "nextEndTime": "2026-11-28T11:00:00Z" if more else None,
            "logs": [
                {"id": f"log-{page}-{index}", "message": line, "timestamp": f"2026-11-28T10:00:0{index}Z", "labels": []}
                for index, line in enumerate(lines)
            ],
        }

    def _find(self, deploy_id: str) -> dict[str, Any] | None:
        return next((deploy for deploy in self.deploys if deploy["id"] == deploy_id), None)

    def _create(self, commit: str) -> dict[str, Any]:
        self._counter += 1
        deploy = {"id": f"dep-new{self._counter:04d}", "status": "build_in_progress", "commit": {"id": commit}}
        self.deploys.insert(0, deploy)
        return deploy

    def posts(self) -> list[tuple[str, Any]]:
        return [(path, body) for method, path, body in self.requests if method == "POST"]


@pytest.fixture()
def fake() -> Iterator[tuple[FakeRender, str]]:
    state = FakeRender(service={}, deploys=[])

    class Handler(BaseHTTPRequestHandler):
        def _respond(self) -> None:
            if self.path == "/health" and state.health_raw is not None:
                state.health_agents.append(self.headers.get("User-Agent", ""))
                self.wfile.write(state.health_raw)
                self.close_connection = True
                return
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length)) if length else None
            if self.path.startswith("/v1/"):
                state.api_agents.append(self.headers.get("User-Agent", ""))
                state.api_authorizations.append(self.headers.get("Authorization", ""))
            status, payload = state.handle(
                self.command, self.path, body, self.headers.get("User-Agent", "")
            )
            if payload is DROP:
                self.close_connection = True
                return
            if isinstance(payload, Redirect):
                self.send_response(status)
                self.send_header("Location", payload.location)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            declared = None
            if isinstance(payload, RawBody):
                content_type, data, declared = payload.content_type, payload.data, payload.declared_length
            elif isinstance(payload, bytes):
                content_type, data = "application/json", payload
            else:
                content_type, data = "application/json", json.dumps(payload).encode()
            truncated = self.path == "/health" and state.health_truncated
            if truncated:
                declared = len(data) + 100
            if declared is not None:
                self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(declared if declared is not None else len(data)))
            if self.path == "/health":
                for name, value in state.health_headers.items():
                    self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data[: len(data) // 2] if truncated else data)

        do_GET = _respond
        do_POST = _respond

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_address[1]}"
    yield state, origin
    server.shutdown()
    server.server_close()


def _config(origin: str) -> ProductionConfig:
    return ProductionConfig(
        service_id=SERVICE_ID,
        service_name="folio",
        app_id="folio",
        region="oregon",
        repo="https://github.com/awebai/aweb",
        branch="main",
        root_dir="",
        dockerfile_path="./naapp/folio/Dockerfile",
        docker_context=".",
        origin_url=origin,
        public_url=origin,
        health_path="/health",
    )


def _matching_service(config: ProductionConfig) -> dict[str, Any]:
    return {
        "id": config.service_id,
        "name": config.service_name,
        "repo": config.repo,
        "branch": config.branch,
        "rootDir": config.root_dir,
        "autoDeploy": "no",
        "suspended": "not_suspended",
        "ownerId": OWNER_ID,
        "serviceDetails": {
            "region": config.region,
            "url": config.origin_url,
            "envSpecificDetails": {
                "dockerfilePath": config.dockerfile_path,
                "dockerContext": config.docker_context,
            },
        },
    }


def _ready(fake: tuple[FakeRender, str]) -> tuple[FakeRender, ProductionConfig, RenderClient]:
    state, origin = fake
    config = _config(origin)
    state.service = _matching_service(config)
    state.deploys = [
        {"id": LIVE_DEPLOY, "status": "live", "commit": {"id": LIVE_COMMIT}},
        {"id": EARLIER_DEPLOY, "status": "deactivated", "commit": {"id": EARLIER_COMMIT}},
    ]
    return state, config, RenderClient("test-key", base_url=f"{origin}/v1")


def _write_config(tmp_path: Path, **overrides: str) -> Path:
    raw = {
        "service_id": SERVICE_ID,
        "service_name": "folio",
        "app_id": "folio",
        "region": "oregon",
        "repo": "https://github.com/awebai/aweb",
        "branch": "main",
        "root_dir": "",
        "dockerfile_path": "./naapp/folio/Dockerfile",
        "docker_context": ".",
        "origin_url": "https://folio.onrender.com",
        "public_url": "https://folio.aweb.ai",
        "health_path": "/health",
    }
    raw.update(overrides)
    path = tmp_path / "render-production.json"
    path.write_text(json.dumps(raw))
    return path


def test_config_accepts_the_repository_root_as_root_dir(tmp_path: Path) -> None:
    config = ProductionConfig.load(_write_config(tmp_path))
    assert config.root_dir == ""
    assert config.dockerfile_path == "./naapp/folio/Dockerfile"


@pytest.mark.parametrize(
    "overrides",
    [
        {"service_id": "folio"},
        {"origin_url": "http://folio.onrender.com"},
        {"public_url": "http://folio.aweb.ai"},
        {"health_path": "health"},
        {"root_dir": "/naapp/folio"},
        {"root_dir": "../elsewhere"},
        {"dockerfile_path": "../Dockerfile"},
        {"docker_context": "/"},
    ],
)
def test_config_refuses_an_unsafe_value(tmp_path: Path, overrides: dict[str, str]) -> None:
    with pytest.raises(OpsError):
        ProductionConfig.load(_write_config(tmp_path, **overrides))


def test_config_refuses_unknown_or_missing_fields(tmp_path: Path) -> None:
    path = _write_config(tmp_path, extra="x")
    with pytest.raises(OpsError):
        ProductionConfig.load(path)
    raw = json.loads(path.read_text())
    del raw["extra"], raw["docker_context"]
    path.write_text(json.dumps(raw))
    with pytest.raises(OpsError):
        ProductionConfig.load(path)


def test_status_reports_the_live_deploy_of_the_pinned_service(fake) -> None:
    state, config, client = _ready(fake)
    result = render.status(client, config)
    assert result["live_deploy"]["id"] == LIVE_DEPLOY
    assert result["live_deploy"]["commit"] == LIVE_COMMIT
    assert state.posts() == []


@pytest.mark.parametrize(
    ("path", "value", "named"),
    [
        (("rootDir",), "naapp/folio", "rootDir"),
        (("serviceDetails", "envSpecificDetails", "dockerfilePath"), "./Dockerfile", "dockerfilePath"),
        (("serviceDetails", "envSpecificDetails", "dockerContext"), "./naapp/folio", "dockerContext"),
        (("autoDeploy",), "yes", "autoDeploy"),
        (("serviceDetails", "region"), "virginia", "region"),
    ],
)
def test_status_fails_closed_when_the_service_differs_from_the_manifest(fake, path, value, named) -> None:
    state, config, client = _ready(fake)
    target = state.service
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    with pytest.raises(OpsError, match=named):
        render.status(client, config)


def test_status_treats_an_absent_root_dir_as_the_repository_root(fake) -> None:
    state, config, client = _ready(fake)
    del state.service["rootDir"]
    assert render.status(client, config)["live_deploy"]["id"] == LIVE_DEPLOY


def test_status_fails_closed_on_a_null_root_dir(fake) -> None:
    state, config, client = _ready(fake)
    state.service["rootDir"] = None
    with pytest.raises(OpsError, match="rootDir"):
        render.status(client, config)


def test_status_refuses_while_another_deploy_is_in_progress(fake) -> None:
    state, config, client = _ready(fake)
    state.deploys.insert(0, {"id": "dep-busy0001", "status": "build_in_progress", "commit": {"id": "c" * 40}})
    with pytest.raises(OpsError, match="active"):
        render.status(client, config)


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, text=True, capture_output=True).stdout.strip()


@pytest.fixture()
def checkout(tmp_path: Path) -> tuple[Path, str]:
    """A real clone whose origin is a bare repository standing in for the remote."""
    remote = tmp_path / "aweb.git"
    _git(tmp_path, "init", "--bare", "-b", "main", str(remote))
    work = tmp_path / "work"
    _git(tmp_path, "clone", str(remote), str(work))
    _git(work, "-c", "user.email=t@example.test", "-c", "user.name=t", "commit", "--allow-empty", "-m", "c")
    _git(work, "push", "origin", "HEAD:main")
    _git(work, "fetch", "origin")
    return work, _git(work, "rev-parse", "HEAD")


def _commit(work: Path, message: str) -> str:
    _git(work, "-c", "user.email=t@example.test", "-c", "user.name=t", "commit", "--allow-empty", "-m", message)
    return _git(work, "rev-parse", "HEAD")


def _push(work: Path, ref: str = "main") -> None:
    _git(work, "push", "origin", f"HEAD:{ref}")


def _live(state: FakeRender, commit: str) -> None:
    """The service's live deploy is ``commit``, as LIVE_DEPLOY."""
    state.deploys[0]["commit"] = {"id": commit}


def _deploy(client, config, work, commit, live, **kwargs):
    return render.deploy(
        client, config, commit=commit, rollback_deploy_id=LIVE_DEPLOY, rollback_commit=live,
        repo_root=work, timeout_seconds=10, interval_seconds=0, **kwargs,
    )


@pytest.fixture()
def history(fake, checkout):
    """live <- approved <- tip on the configured remote's main, with ``live`` live."""
    state, config, client = _ready(fake)
    work, live = checkout
    config = replace(config, repo=str(work.parent / "aweb.git"))
    state.service["repo"] = config.repo
    approved = _commit(work, "approved")
    tip = _commit(work, "tip")
    _push(work)
    _live(state, live)
    return state, config, client, work, live, approved, tip


def test_deploy_ships_the_branch_tip_and_waits_for_it_live(history) -> None:
    state, config, client, work, live, _approved, tip = history

    result = _deploy(client, config, work, tip, live)

    assert state.posts() == [(f"/v1/services/{SERVICE_ID}/deploys", {"clearCache": "clear", "commitId": tip})]
    assert result["deploy"]["commit"] == tip
    assert result["deploy"]["status"] == "live"
    assert result["rollback"]["id"] == LIVE_DEPLOY


def test_deploy_reads_the_named_repository_whatever_git_namespace_it_inherits(history, monkeypatch) -> None:
    state, config, client, work, live, _approved, tip = history
    monkeypatch.setenv("GIT_NAMESPACE", "elsewhere")

    result = _deploy(client, config, work, tip, live)

    assert result["deploy"]["commit"] == tip


def test_deploy_ships_an_approved_commit_the_branch_has_moved_past(history) -> None:
    state, config, client, work, live, approved, _tip = history

    result = _deploy(client, config, work, approved, live)

    assert state.posts() == [(f"/v1/services/{SERVICE_ID}/deploys", {"clearCache": "clear", "commitId": approved})]
    assert result["deploy"]["commit"] == approved


def test_deploy_reads_the_branch_from_the_remote_not_a_stale_local_fetch(history, tmp_path) -> None:
    state, config, client, work, live, _approved, _tip = history
    other = tmp_path / "other"
    _git(tmp_path, "clone", str(work.parent / "aweb.git"), str(other))
    newer = _commit(other, "newer")
    _push(other)
    # work has not fetched: its origin/main does not know newer, the remote does.
    assert _git(work, "rev-parse", "origin/main") != newer

    result = _deploy(client, config, work, newer, live)

    assert result["deploy"]["commit"] == newer


def test_deploy_refuses_a_commit_only_a_stale_local_ref_names(history) -> None:
    state, config, client, work, live, _approved, _tip = history
    unpushed = _commit(work, "never pushed")
    _git(work, "update-ref", "refs/remotes/origin/main", unpushed)
    with pytest.raises(OpsError, match="not on main"):
        _deploy(client, config, work, unpushed, live)
    assert state.posts() == []


def test_deploy_refuses_a_commit_that_is_not_on_the_configured_branch(history) -> None:
    state, config, client, work, live, approved, _tip = history
    _git(work, "checkout", "-q", "-b", "side", approved)
    side = _commit(work, "side")
    _push(work, "side")
    with pytest.raises(OpsError, match="not on main"):
        _deploy(client, config, work, side, live)
    assert state.posts() == []


@pytest.mark.parametrize("which", ["live", "behind"])
def test_deploy_never_moves_production_backwards(history, which) -> None:
    state, config, client, work, live, approved, _tip = history
    # behind: approved is live, and the deploy would go back to its parent.
    commit, live_now = (live, live) if which == "live" else (live, approved)
    _live(state, live_now)
    with pytest.raises(OpsError, match="not ahead of the live commit"):
        _deploy(client, config, work, commit, live_now)
    assert state.posts() == []


@pytest.fixture()
def previous(history, tmp_path):
    """The repository the service deployed from before it moved, holding the live commit."""
    remote = tmp_path / "previous.git"
    _git(tmp_path, "init", "--bare", "-b", "main", str(remote))
    work = tmp_path / "previous"
    _git(tmp_path, "clone", str(remote), str(work))
    live = _commit(work, "deployed from the previous repository")
    _push(work)
    return str(remote), live


def test_a_first_deploy_after_a_repository_move_names_the_previous_repository(history, previous) -> None:
    state, config, client, work, _live_here, _approved, tip = history
    previous_repo, previous_live = previous
    _live(state, previous_live)

    result = _deploy(client, config, work, tip, previous_live, from_repository=previous_repo)

    assert result["deploy"]["commit"] == tip


def test_without_the_previous_repository_a_live_commit_from_elsewhere_refuses(history, previous) -> None:
    state, config, client, work, _live_here, _approved, tip = history
    _previous_repo, previous_live = previous
    _live(state, previous_live)
    with pytest.raises(OpsError, match="--from-repository"):
        _deploy(client, config, work, tip, previous_live)
    assert state.posts() == []


def test_naming_a_previous_repository_does_not_skip_the_forward_check_within_one(history, previous) -> None:
    state, config, client, work, live, _approved, _tip = history
    previous_repo, _previous_live = previous
    # The live commit is in the configured repository, so nothing moved.
    with pytest.raises(OpsError, match="is in the configured repository"):
        _deploy(client, config, work, live, live, from_repository=previous_repo)
    assert state.posts() == []


def test_a_live_commit_in_neither_repository_refuses(history, previous) -> None:
    state, config, client, work, _live_here, _approved, tip = history
    previous_repo, _previous_live = previous
    _live(state, "e" * 40)
    with pytest.raises(OpsError, match="not on main of the previous repository"):
        _deploy(client, config, work, tip, "e" * 40, from_repository=previous_repo)
    assert state.posts() == []


def test_a_repository_move_needs_its_own_confirmation() -> None:
    render.confirm_repository_change(None, "")
    render.confirm_repository_change(
        "https://github.com/awebai/aweb", "git@github.com:awebai/aweb.git"
    )
    with pytest.raises(OpsError, match="confirmation"):
        render.confirm_repository_change("https://github.com/awebai/aweb", "")
    with pytest.raises(OpsError, match="confirmation"):
        render.confirm_repository_change(None, "https://github.com/awebai/aweb")


def test_deploy_refuses_a_checkout_whose_origin_is_another_repository(fake, checkout, tmp_path) -> None:
    # The configured repository and the checkout's origin both hold the approved
    # commit as their main tip, so only the origin's identity differs: a deploy
    # from a clone of another repository (aweb, after Folio moved) ships nothing.
    state, config, client = _ready(fake)
    work, commit = checkout
    configured = tmp_path / "naapp.git"
    _git(tmp_path, "clone", "--bare", str(work.parent / "aweb.git"), str(configured))
    config = replace(config, repo=str(configured))
    state.service["repo"] = config.repo
    assert _git(work, "ls-remote", str(configured), "refs/heads/main").split()[0] == commit
    assert _git(work, "remote", "get-url", "origin") != config.repo
    with pytest.raises(OpsError):
        render.deploy(
            client, config, commit=commit, rollback_deploy_id=LIVE_DEPLOY, rollback_commit=LIVE_COMMIT,
            repo_root=work, timeout_seconds=10, interval_seconds=0,
        )
    assert state.posts() == []


def test_deploy_fails_closed_when_the_remote_cannot_be_read(fake, checkout) -> None:
    import shutil

    state, config, client = _ready(fake)
    work, commit = checkout
    remote = work.parent / "aweb.git"
    config = replace(config, repo=str(remote))
    state.service["repo"] = config.repo
    shutil.rmtree(remote)
    with pytest.raises(OpsError, match="configured remote"):
        render.deploy(
            client, config, commit=commit, rollback_deploy_id=LIVE_DEPLOY, rollback_commit=LIVE_COMMIT,
            repo_root=work, timeout_seconds=10, interval_seconds=0,
        )
    assert state.posts() == []


def test_deploy_refuses_when_the_live_deploy_is_not_the_named_rollback_artifact(fake, checkout) -> None:
    state, config, client = _ready(fake)
    work, commit = checkout
    config = replace(config, repo=str(work.parent / "aweb.git"))
    state.service["repo"] = config.repo
    with pytest.raises(OpsError, match="approved artifact"):
        render.deploy(
            client, config, commit=commit, rollback_deploy_id=EARLIER_DEPLOY, rollback_commit=EARLIER_COMMIT,
            repo_root=work, timeout_seconds=10, interval_seconds=0,
        )
    assert state.posts() == []


def test_rollback_redeploys_the_earlier_artifact_and_never_rebuilds_a_commit(fake) -> None:
    state, config, client = _ready(fake)

    result = render.rollback(
        client, config, rollback_deploy_id=EARLIER_DEPLOY, rollback_commit=EARLIER_COMMIT,
        current_deploy_id=LIVE_DEPLOY, current_commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0,
    )

    assert state.posts() == [(f"/v1/services/{SERVICE_ID}/rollback", {"deployId": EARLIER_DEPLOY})]
    assert result["rollback_deploy"]["commit"] == EARLIER_COMMIT
    assert result["rollback_deploy"]["status"] == "live"


@pytest.mark.parametrize(
    "artifact",
    [
        # The Library recovery target 0c490a3627: built under the service's earlier
        # settings (rootDir naapp/library), and it reports its build.
        "built under earlier service settings",
        # Library's aweb-built ca76b9c8 after the service moved to naapp: its commit
        # is in no repository the config names.
        "built from the previous repository",
    ],
)
def test_rollback_to_an_older_artifact_reads_no_git(fake, tmp_path, monkeypatch, artifact) -> None:
    state, config, client = _ready(fake)
    config = replace(config, repo="https://github.com/awebai/naapp")
    state.service["repo"] = config.repo
    # Rollback redeploys a built artifact: no git, no checkout, no legacy path.
    monkeypatch.setenv("PATH", str(tmp_path / "no-git-here"))
    monkeypatch.chdir(tmp_path)

    result = render.rollback(
        client, config, rollback_deploy_id=EARLIER_DEPLOY, rollback_commit=EARLIER_COMMIT,
        current_deploy_id=LIVE_DEPLOY, current_commit=LIVE_COMMIT,
        timeout_seconds=10, interval_seconds=0, **FAST,
    )

    assert state.posts() == [(f"/v1/services/{SERVICE_ID}/rollback", {"deployId": EARLIER_DEPLOY})]
    assert result["health"][config.origin_url + "/health"]["git_sha"] == EARLIER_COMMIT


def test_rollback_to_an_artifact_that_reports_no_build_is_refused(fake) -> None:
    # The one case the retired legacy bridge accepted: a pre-build-identity artifact.
    state, config, client = _ready(fake)
    state.health_not_yet = [(200, {"status": "ok", "service": "folio"})] * 1000
    with pytest.raises(OpsError, match="no build identity"):
        render.rollback(
            client, config, rollback_deploy_id=EARLIER_DEPLOY, rollback_commit=EARLIER_COMMIT,
            current_deploy_id=LIVE_DEPLOY, current_commit=LIVE_COMMIT,
            timeout_seconds=10, interval_seconds=0, **FAST,
        )


def test_rollback_cannot_be_asked_to_deploy_a_commit(fake) -> None:
    state, config, client = _ready(fake)
    with pytest.raises(OpsError, match="deploy ID"):
        render.rollback(
            client, config, rollback_deploy_id=EARLIER_COMMIT, rollback_commit=EARLIER_COMMIT,
            current_deploy_id=LIVE_DEPLOY, current_commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0,
        )
    assert state.posts() == []


def test_rollback_refuses_an_artifact_whose_commit_differs(fake) -> None:
    state, config, client = _ready(fake)
    with pytest.raises(OpsError, match="approved artifact"):
        render.rollback(
            client, config, rollback_deploy_id=EARLIER_DEPLOY, rollback_commit="e" * 40,
            current_deploy_id=LIVE_DEPLOY, current_commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0,
        )
    assert state.posts() == []


def test_verify_confirms_the_live_commit_and_health(fake) -> None:
    state, config, client = _ready(fake)
    result = render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT)
    assert result["deploy"]["commit"] == LIVE_COMMIT
    assert result["health"] == {config.origin_url + "/health": {"service": "folio", "git_sha": LIVE_COMMIT}}
    assert state.posts() == []


def test_verify_fails_when_a_different_commit_is_live(fake) -> None:
    _state, config, client = _ready(fake)
    with pytest.raises(OpsError, match="approved artifact"):
        render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=EARLIER_COMMIT)


def test_verify_fails_when_health_is_not_ok(fake) -> None:
    state, config, client = _ready(fake)
    state.health_status = 503
    with pytest.raises(OpsError, match="health readiness failed"):
        render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT, **FAST)


def test_verify_reaches_health_through_an_edge_that_refuses_python_s_default_agent(fake) -> None:
    state, config, client = _ready(fake)
    state.edge_refuses_default_python_agent = True

    result = render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT)

    assert result["health"] == {config.origin_url + "/health": {"service": "folio", "git_sha": LIVE_COMMIT}}
    assert state.health_agents == [render.HEALTH_USER_AGENT]


def test_a_403_from_health_is_a_failure(fake) -> None:
    state, config, client = _ready(fake)
    state.health_status = 403
    with pytest.raises(OpsError, match="HTTP 403"):
        render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT)


FAST = {"readiness_timeout_seconds": 2.0, "retry_interval_seconds": 0.01}


def _both_surfaces(config: ProductionConfig) -> ProductionConfig:
    """The same fake service under two names, as an origin and a public URL."""
    return replace(config, public_url=config.origin_url.replace("127.0.0.1", "localhost"))


def test_verify_requires_the_deployed_build_on_the_origin_and_public_urls(fake) -> None:
    state, config, client = _ready(fake)
    config = _both_surfaces(config)

    result = render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT, **FAST)

    assert result["health"] == {
        config.origin_url + "/health": {"service": "folio", "git_sha": LIVE_COMMIT},
        config.public_url + "/health": {"service": "folio", "git_sha": LIVE_COMMIT},
    }


@pytest.mark.parametrize("not_yet", [503, 404, 429, "other build", "not json"])
def test_health_that_is_not_ready_yet_is_asked_again(fake, not_yet) -> None:
    state, config, client = _ready(fake)
    answer = {
        "other build": (200, {"status": "ok", "service": "folio", "build": {"git_sha": EARLIER_COMMIT}}),
        "not json": (200, b"<html>starting</html>"),
    }.get(not_yet, (not_yet, {"status": "starting"}))
    state.health_not_yet = [answer, answer]

    result = render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT, **FAST)

    assert result["health"][config.origin_url + "/health"]["git_sha"] == LIVE_COMMIT
    assert len(state.health_agents) == 3


def test_health_that_never_becomes_ready_fails_the_verify(fake) -> None:
    state, config, client = _ready(fake)
    state.health_not_yet = [(503, {"status": "unhealthy"})] * 1000
    with pytest.raises(OpsError, match="health readiness failed"):
        render.verify(
            client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT,
            readiness_timeout_seconds=0.2, retry_interval_seconds=0.01,
        )


@pytest.mark.parametrize(
    "fault",
    ["redirect", "other service", "no build", "oversized", "deployment of another commit"],
)
def test_a_health_answer_that_cannot_be_this_deploy_fails_at_once(fake, fault) -> None:
    state, config, client = _ready(fake)
    if fault == "redirect":
        state.health_redirect = "https://elsewhere.example/health"
    elif fault == "other service":
        state.health_service = "library"
    elif fault == "no build":
        state.health_not_yet = [(200, {"status": "ok", "service": "folio"})] * 1000
    elif fault == "oversized":
        state.health_not_yet = [(200, b"{" + b" " * 20_000 + b"}")] * 1000
    else:
        state.health_extra = {"deployment": _deployment(commit=EARLIER_COMMIT)}
    with pytest.raises(OpsError) as refused:
        render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT, **FAST)
    assert "health readiness failed" not in str(refused.value)
    assert len(state.health_agents) == 1


def test_runtime_health_with_checks_labels_and_deployment_is_accepted(fake) -> None:
    state, config, client = _ready(fake)
    state.health_extra = {
        "checks": {"database": "ok"},
        "details": {},
        "labels": {"tier": "hosted"},
        "deployment": _deployment(commit=LIVE_COMMIT),
    }

    result = render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT, **FAST)

    assert result["health"][config.origin_url + "/health"]["git_sha"] == LIVE_COMMIT


@pytest.mark.parametrize(
    "checks",
    [{"database": "ok", "outbox": "error"}, {"database": "timeout"}, ["database"], {"database": None}],
)
def test_an_ok_health_answer_with_a_failing_check_is_refused_at_once(fake, checks) -> None:
    state, config, client = _ready(fake)
    state.health_extra = {"checks": checks, "details": {}}
    with pytest.raises(OpsError, match="check") as refused:
        render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT, **FAST)
    assert "health readiness failed" not in str(refused.value)
    assert len(state.health_agents) == 1


def test_health_details_are_never_reported(fake) -> None:
    state, config, client = _ready(fake)
    state.health_extra = {
        "checks": {"database": "ok", "outbox": "ok"},
        "details": {"outbox": {"oldest_age_seconds": 7, "note": "detail-text-from-the-app"}},
    }

    result = render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT, **FAST)

    assert "detail-text-from-the-app" not in json.dumps(result)
    assert "oldest_age_seconds" not in json.dumps(result)


def _payload(**changes: Any) -> bytes:
    body = {
        "status": "ok", "service": "folio", "build": {"git_sha": LIVE_COMMIT},
        "deployment": {"service_id": SERVICE_ID, "commit": LIVE_COMMIT},
        "checks": {"database": "ok"}, "details": {},
    }
    return json.dumps({**body, **changes}).encode()


def test_the_health_payload_check_is_a_pure_function_of_the_answer() -> None:
    config = _config("http://unused.example")
    url = "http://unused.example/health"

    assert render.health_identity(config, url, LIVE_COMMIT, 200, _payload()) == {
        "service": "folio", "git_sha": LIVE_COMMIT,
    }
    with pytest.raises(render.HealthNotYet):
        render.health_identity(config, url, LIVE_COMMIT, 503, _payload(status="unhealthy"))
    with pytest.raises(render.HealthNotYet):
        render.health_identity(config, url, LIVE_COMMIT, 200, _payload(build={"git_sha": EARLIER_COMMIT}))
    for refused in (
        _payload(service="library"),
        _payload(checks={"database": "error"}),
        _payload(deployment={"service_id": SERVICE_ID, "commit": EARLIER_COMMIT}),
        _payload(deployment={"service_id": "srv-another0000000000000", "commit": LIVE_COMMIT}),
    ):
        with pytest.raises(OpsError) as raised:
            render.health_identity(config, url, LIVE_COMMIT, 200, refused)
        assert not isinstance(raised.value, render.HealthNotYet)


def _deployment(*, commit: str) -> dict[str, str]:
    """The Render deployment block naapp-lib's health serves (runtime/build_identity)."""
    return {
        "service_id": SERVICE_ID,
        "service_name": "folio-tmd1",
        "hostname": "folio-tmd1.onrender.com",
        "origin_url": "https://folio-tmd1.onrender.com",
        "repo": "awebai/naapp",
        "branch": "main",
        "commit": commit,
    }


def _identified(state: FakeRender, config: ProductionConfig, **changes: str) -> ProductionConfig:
    """The fake serves Render's deployment block for its live build; the config pins it."""
    host = urlsplit(config.origin_url).hostname or ""
    block = {**_deployment(commit=LIVE_COMMIT), "service_name": "folio-tmd1", "hostname": host,
             "origin_url": config.origin_url, "repo": "awebai/naapp", **changes}
    state.health_extra = {"deployment": block}
    return replace(config, repo="https://github.com/awebai/naapp", service_slug="folio-tmd1")


def test_public_identity_reads_the_running_deploy_without_a_key(fake) -> None:
    state, config, _client = _ready(fake)
    config = _identified(state, config)

    result = render.public_identity(config)

    assert result["deployment"]["commit"] == LIVE_COMMIT
    assert result["deployment"]["repo"] == "awebai/naapp"
    assert [path for _method, path, _body in state.requests] == ["/health"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("service_id", "srv-other00000"),
        ("service_name", "folio-other"),
        ("hostname", "elsewhere.example"),
        ("repo", "awebai/aweb"),
        ("branch", "release"),
        ("commit", EARLIER_COMMIT),
    ],
)
def test_public_identity_refuses_a_deploy_that_is_not_the_pinned_one(fake, field, value) -> None:
    state, config, _client = _ready(fake)
    config = _identified(state, config, **{field: value})
    with pytest.raises(OpsError, match=field if field != "commit" else "build"):
        render.public_identity(config)


def test_public_identity_needs_render_s_deployment_block(fake) -> None:
    state, config, _client = _ready(fake)
    with pytest.raises(OpsError, match="deployment"):
        render.public_identity(config)


def test_the_config_may_pin_the_render_slug(tmp_path: Path) -> None:
    assert ProductionConfig.load(_write_config(tmp_path, service_slug="folio-tmd1")).service_slug == "folio-tmd1"
    assert ProductionConfig.load(_write_config(tmp_path)).service_slug is None
    with pytest.raises(OpsError):
        ProductionConfig.load(_write_config(tmp_path, unknown="x"))


def _evidence_run(tmp_path: Path, label: str) -> Any:
    from aweb_naapp.ops.evidence import HealthEvidenceRun

    parent = tmp_path / "evidence-parent"
    parent.mkdir(mode=0o700, exist_ok=True)
    parent.chmod(0o700)
    return HealthEvidenceRun(
        parent / label, label=label, schema="folio.health-evidence.v1",
        repository_root=Path(__file__).resolve().parents[2], metadata={"case": label},
    )


def _records(run: Any) -> list[dict[str, Any]]:
    return [json.loads(path.read_text()) for path in sorted(run.path.glob("*.json"))]


def test_verify_records_each_health_probe_and_its_outcome(fake, tmp_path) -> None:
    state, config, client = _ready(fake)
    state.health_not_yet = [(503, {"status": "starting"})]
    run = _evidence_run(tmp_path, "verify-health")

    render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT, evidence=run, **FAST)

    records = _records(run)
    assert [r["probe_kind"] for r in records] == [
        "run-manifest", "unauthenticated-health", "unauthenticated-health", "run-outcome"
    ]
    assert {r["schema"] for r in records} == {"folio.health-evidence.v1"}
    assert [r["status"] for r in records[1:3]] == [503, 200]
    assert records[2]["request_headers"]["user-agent"] == render.HEALTH_USER_AGENT
    assert (records[-1]["outcome"], records[-1]["stage"]) == ("passed", "verify")


def test_a_failed_verify_records_its_outcome(fake, tmp_path) -> None:
    state, config, client = _ready(fake)
    state.health_service = "library"
    run = _evidence_run(tmp_path, "verify-health")
    with pytest.raises(OpsError):
        render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT, evidence=run, **FAST)
    outcome = _records(run)[-1]
    assert (outcome["probe_kind"], outcome["outcome"], outcome["stage"]) == ("run-outcome", "failed", "verify")
    assert outcome["error_class"] == "OpsError"


def test_a_config_that_requires_evidence_refuses_a_deploy_without_it(history) -> None:
    state, config, client, work, live, _approved, tip = history
    config = replace(config, evidence="required")
    with pytest.raises(OpsError, match="evidence"):
        _deploy(client, config, work, tip, live)
    assert state.posts() == []


def test_render_api_requests_name_the_ops_tool(fake) -> None:
    state, config, client = _ready(fake)
    render.status(client, config)
    assert state.api_agents and set(state.api_agents) == {render.HEALTH_USER_AGENT}


# --- Gaps from the coverage map of Library's retired render_ops tests ---


def test_public_identity_reads_only_the_public_url(fake) -> None:
    state, config, _client = _ready(fake)
    config = _identified(state, _both_surfaces(config), origin_url=config.origin_url)
    config = replace(config, public_url=_both_surfaces(config).public_url)
    render.public_identity(config)
    assert state.health_agents == [render.HEALTH_USER_AGENT]


def test_public_identity_refuses_a_deployment_block_with_an_extra_field(fake) -> None:
    state, config, _client = _ready(fake)
    config = _identified(state, config, region="oregon")
    with pytest.raises(OpsError, match="deployment block"):
        render.public_identity(config)


def test_public_identity_names_a_mismatched_field_without_echoing_what_was_served(fake) -> None:
    state, config, _client = _ready(fake)
    config = _identified(state, config, branch="served-branch-text")
    with pytest.raises(OpsError, match="branch") as raised:
        render.public_identity(config)
    assert "served-branch-text" not in str(raised.value)


def test_public_identity_refuses_a_deployment_commit_that_is_not_a_full_sha(fake) -> None:
    state, config, _client = _ready(fake)
    config = _identified(state, config, commit="not-a-sha")
    state.app_git_sha = "not-a-sha"
    with pytest.raises(OpsError, match="commit"):
        render.public_identity(config)


def test_public_identity_without_a_pinned_slug_reports_no_unchecked_service_name(fake) -> None:
    state, config, _client = _ready(fake)
    config = replace(_identified(state, config, service_name="served-name-text"), service_slug=None)

    result = render.public_identity(config)

    assert "served-name-text" not in json.dumps(result)
    assert result["deployment"]["service_id"] == SERVICE_ID
    assert result["deployment"]["commit"] == LIVE_COMMIT


def test_public_identity_refuses_another_origin(fake) -> None:
    state, config, _client = _ready(fake)
    config = _identified(state, config, origin_url="https://elsewhere.example")
    with pytest.raises(OpsError, match="origin_url"):
        render.public_identity(config)


def test_a_render_api_error_never_carries_the_key(fake) -> None:
    state, config, _client = _ready(fake)
    client = RenderClient("secret-render-key-value", base_url=f"{fake[1]}/v1")
    state.api_status = 403
    with pytest.raises(OpsError) as refused:
        render.status(client, config)
    assert "secret-render-key-value" not in str(refused.value)
    assert state.api_authorizations == ["Bearer secret-render-key-value"]


@pytest.mark.parametrize(
    "build", [{"git_sha": "a" * 39}, {"git_sha": None}, {"git_sha": "A" * 40}], ids=["short", "null", "upper"]
)
def test_a_health_build_identity_that_is_not_a_full_sha_fails_at_once(fake, build) -> None:
    state, config, client = _ready(fake)
    state.health_not_yet = [(200, {"status": "ok", "service": "folio", "build": build})] * 1000
    with pytest.raises(OpsError, match="no build identity"):
        render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT, **FAST)
    assert len(state.health_agents) == 1


def test_extra_build_fields_are_tolerated(fake) -> None:
    # Changed by design: the shared check reads build.git_sha and ignores what else
    # a build block reports (Library's own check required exactly {"git_sha"}).
    state, config, client = _ready(fake)
    state.health_not_yet = [
        (200, {"status": "ok", "service": "folio", "build": {"git_sha": LIVE_COMMIT, "built_at": "now"}})
    ]
    render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT, **FAST)


def test_a_403_is_not_asked_again(fake) -> None:
    state, config, client = _ready(fake)
    state.health_status = 403
    with pytest.raises(OpsError, match="HTTP 403"):
        render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT, **FAST)
    assert len(state.health_agents) == 1


def test_a_403_s_body_and_allowed_headers_are_kept_as_evidence(fake, tmp_path) -> None:
    state, config, client = _ready(fake)
    state.health_not_yet = [(403, b"error code: 1010")]
    state.health_headers = {"Server": "cloudflare", "CF-Ray": "ray-id", "Set-Cookie": "must-not-persist"}
    run = _evidence_run(tmp_path, "verify-health")
    with pytest.raises(OpsError, match="HTTP 403"):
        render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT, evidence=run, **FAST)
    probe = _records(run)[1]
    assert (probe["status"], probe["body_preview"]) == (403, "error code: 1010")
    assert "cloudflare" in probe["response_headers"]["server"]
    assert "set-cookie" in probe["omitted_response_header_names"]
    assert "must-not-persist" not in (run.path / "002.json").read_text()


def test_a_health_body_that_is_not_utf8_is_asked_again(fake) -> None:
    state, config, client = _ready(fake)
    state.health_not_yet = [(200, b"\xff\xfe")]
    render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT, **FAST)
    assert len(state.health_agents) == 2


def test_a_health_body_cut_short_fails_as_ops_error(fake) -> None:
    state, config, client = _ready(fake)
    state.health_truncated = True
    with pytest.raises(OpsError):
        render.verify(
            client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT,
            readiness_timeout_seconds=0.2, retry_interval_seconds=0.01,
        )


def test_a_health_answer_that_is_not_http_is_asked_again_as_an_ops_error(fake) -> None:
    state, config, client = _ready(fake)
    state.health_raw = b"NOT-HTTP garbage\r\n\r\n"
    with pytest.raises(OpsError, match="health readiness failed"):
        render.verify(
            client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT,
            readiness_timeout_seconds=0.2, retry_interval_seconds=0.01,
        )


def test_a_health_body_exactly_at_the_limit_is_read(fake) -> None:
    state, config, client = _ready(fake)
    payload = {"status": "ok", "service": "folio", "build": {"git_sha": LIVE_COMMIT}, "pad": ""}
    payload["pad"] = "x" * (render.HEALTH_BODY_LIMIT - len(json.dumps(payload).encode()))
    assert len(json.dumps(payload).encode()) == render.HEALTH_BODY_LIMIT
    state.health_not_yet = [(200, json.dumps(payload).encode())]
    render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT, **FAST)


def test_retries_stop_when_the_next_would_pass_the_deadline(fake) -> None:
    # Changed by design: the deadline bounds the retries; an answer that is this
    # deploy's is accepted whenever it arrives, and no progress lines are printed
    # (the evidence directory records each probe).
    state, config, client = _ready(fake)
    state.health_not_yet = [(503, {})] * 1000
    now = [0.0]
    with pytest.raises(OpsError, match="after 10 seconds and 6 attempts"):
        render.verify_health_surfaces(
            config, LIVE_COMMIT, readiness_timeout_seconds=10, retry_interval_seconds=2,
            sleep=lambda seconds: now.__setitem__(0, now[0] + seconds), monotonic=lambda: now[0],
        )
    # Probes at 0, 2, 4, 6, 8 and 10 seconds; the next would pass the deadline.
    assert len(state.health_agents) == 6


def test_status_refuses_an_unknown_deploy_state(fake) -> None:
    state, config, client = _ready(fake)
    state.deploys.insert(0, {"id": "dep-future01", "status": "future_state", "commit": {"id": "c" * 40}})
    with pytest.raises(OpsError, match="unknown Render deploy state"):
        render.status(client, config)


@pytest.mark.parametrize("status", ["created", "queued"])
def test_a_created_or_queued_deploy_counts_as_active(fake, status) -> None:
    state, config, client = _ready(fake)
    state.deploys.insert(0, {"id": "dep-pending01", "status": status, "commit": {"id": "c" * 40}})
    with pytest.raises(OpsError, match="another deploy is active"):
        render.status(client, config)


def test_deploy_refuses_a_health_that_reports_no_build(history) -> None:
    state, config, client, work, live, _approved, tip = history
    state.health_not_yet = [(200, {"status": "ok", "service": "folio"})] * 1000
    with pytest.raises(OpsError, match="no build identity"):
        _deploy(client, config, work, tip, live, **FAST)


def test_deploy_writes_its_run_manifest_before_the_deploy_request(history, tmp_path) -> None:
    state, config, client, work, live, _approved, tip = history
    run = _evidence_run(tmp_path, "deploy-health")
    seen: list[bool] = []
    state.after_post = lambda: seen.append((run.path / "001.json").exists())

    _deploy(client, config, work, tip, live, evidence=run, **FAST)

    assert seen == [True]
    records = _records(run)
    assert records[0]["probe_kind"] == "run-manifest"
    assert (records[-1]["outcome"], records[-1]["stage"]) == ("passed", "deploy")
    assert state.api_authorizations[0] == "Bearer test-key"


def test_rollback_records_its_probes_and_outcome(fake, tmp_path) -> None:
    state, config, client = _ready(fake)
    run = _evidence_run(tmp_path, "rollback-health")
    render.rollback(
        client, config, rollback_deploy_id=EARLIER_DEPLOY, rollback_commit=EARLIER_COMMIT,
        current_deploy_id=LIVE_DEPLOY, current_commit=LIVE_COMMIT,
        timeout_seconds=10, interval_seconds=0, evidence=run, **FAST,
    )
    records = _records(run)
    assert "unauthenticated-health" in [r["probe_kind"] for r in records]
    assert (records[-1]["outcome"], records[-1]["stage"]) == ("passed", "rollback")


def test_rollback_refuses_an_artifact_that_is_not_known_good(fake) -> None:
    state, config, client = _ready(fake)
    state.deploys[1]["status"] = "build_failed"
    with pytest.raises(OpsError, match="known-good"):
        render.rollback(
            client, config, rollback_deploy_id=EARLIER_DEPLOY, rollback_commit=EARLIER_COMMIT,
            current_deploy_id=LIVE_DEPLOY, current_commit=LIVE_COMMIT,
            timeout_seconds=10, interval_seconds=0, **FAST,
        )
    assert state.posts() == []


def test_rollback_refuses_when_the_live_deploy_is_not_the_named_current(fake) -> None:
    state, config, client = _ready(fake)
    with pytest.raises(OpsError):
        render.rollback(
            client, config, rollback_deploy_id=EARLIER_DEPLOY, rollback_commit=EARLIER_COMMIT,
            current_deploy_id="dep-other0001", current_commit=LIVE_COMMIT,
            timeout_seconds=10, interval_seconds=0, **FAST,
        )
    assert state.posts() == []


def test_a_competing_deploy_after_the_rollback_request_is_refused(fake) -> None:
    state, config, client = _ready(fake)
    state.polls_until_live = 2
    state.after_post = lambda: state.deploys.insert(
        0, {"id": "dep-rival0001", "status": "build_in_progress", "commit": {"id": "d" * 40}}
    )
    with pytest.raises(OpsError):
        render.rollback(
            client, config, rollback_deploy_id=EARLIER_DEPLOY, rollback_commit=EARLIER_COMMIT,
            current_deploy_id=LIVE_DEPLOY, current_commit=LIVE_COMMIT,
            timeout_seconds=10, interval_seconds=0, **FAST,
        )


def test_wait_returns_an_existing_deploy_once_live(fake) -> None:
    state, config, client = _ready(fake)
    state.deploys.insert(0, {"id": "dep-running01", "status": "build_in_progress", "commit": {"id": "c" * 40}})
    result = render.wait(client, config, deploy_id="dep-running01", commit="c" * 40, timeout_seconds=10, interval_seconds=0)
    assert result["deploy"]["status"] == "live"
    assert state.posts() == []


def test_wait_fails_when_the_deploy_s_commit_changes(fake) -> None:
    state, config, client = _ready(fake)
    state.polls_until_live = 3
    state.deploys.insert(0, {"id": "dep-running01", "status": "build_in_progress", "commit": {"id": "c" * 40}})
    state.on_poll = lambda deploy: deploy.update(commit={"id": "d" * 40})
    with pytest.raises(OpsError):
        render.wait(client, config, deploy_id="dep-running01", commit="c" * 40, timeout_seconds=10, interval_seconds=0)


def test_the_key_file_may_not_be_a_symlink(tmp_path: Path) -> None:
    key_file = tmp_path / "env"
    key_file.write_text("RENDER_API_KEY=k\n")
    key_file.chmod(0o600)
    link = tmp_path / "linked"
    link.symlink_to(key_file)
    with pytest.raises(OpsError, match="symlink"):
        render.load_api_key(link)


def test_the_evidence_schema_and_config_digest_come_from_the_config(tmp_path: Path) -> None:
    path = _write_config(tmp_path, app_id="library", evidence="required")
    original = path.read_bytes()
    config = ProductionConfig.load(path)
    path.write_text("{}")
    assert config.source_sha256 == hashlib.sha256(original).hexdigest()
    assert config.evidence == "required"
    with pytest.raises(OpsError, match="evidence"):
        ProductionConfig.load(_write_config(tmp_path, evidence="optional"))


@pytest.mark.parametrize(
    "where", ["relative", "existing", "inside the repository", "through a symlink"]
)
@pytest.mark.parametrize("command", ["deploy", "rollback"])
def test_cli_refuses_a_bad_evidence_directory_before_any_render_call(tmp_path: Path, where, command) -> None:
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)
    parent.chmod(0o700)
    (parent / "exists").mkdir()
    (tmp_path / "link").symlink_to(parent, target_is_directory=True)
    directory = {
        "relative": "relative/evidence",
        "existing": str(parent / "exists"),
        "inside the repository": str(Path(__file__).resolve().parents[2] / "evidence-run"),
        "through a symlink": str(tmp_path / "link" / "run"),
    }[where]
    result = _cli(
        "--config", str(_write_config(tmp_path, evidence="required")),
        "--env-file", str(tmp_path / "absent"), command,
        env={"PROD_EVIDENCE_DIR": directory, "APPLY": "1", "CONFIRM_SERVICE_ID": SERVICE_ID},
    )
    assert result.returncode == 2
    assert "Render env file" not in result.stderr
    assert not (Path(__file__).resolve().parents[2] / "evidence-run").exists()


def test_wait_stops_on_a_failed_build(fake) -> None:
    state, config, client = _ready(fake)
    state.deploys.insert(0, {"id": "dep-failed01", "status": "build_failed", "commit": {"id": "c" * 40}})
    with pytest.raises(OpsError, match="build_failed"):
        render.wait_for_deploy(client, config, "dep-failed01", "c" * 40, timeout_seconds=10, interval_seconds=0)


def test_mutations_require_apply_and_the_exact_service_id(tmp_path: Path) -> None:
    config = ProductionConfig.load(_write_config(tmp_path))
    with pytest.raises(OpsError, match="--apply"):
        render.confirm_apply(config, apply=False, confirm_service_id=SERVICE_ID)
    with pytest.raises(OpsError, match="service-ID"):
        render.confirm_apply(config, apply=True, confirm_service_id="srv-other")
    render.confirm_apply(config, apply=True, confirm_service_id=SERVICE_ID)


def test_api_key_file_must_be_private(tmp_path: Path) -> None:
    key_file = tmp_path / "env"
    key_file.write_text("RENDER_API_KEY=k\n")
    key_file.chmod(0o644)
    with pytest.raises(OpsError, match="accessible"):
        render.load_api_key(key_file)
    key_file.chmod(0o600)
    assert render.load_api_key(key_file) == "k"


def _cli(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    import os
    import sys

    clean = {
        key: value
        for key, value in os.environ.items()
        if key not in {
            "APPLY", "CONFIRM_SERVICE_ID", "FROM_REPOSITORY", "CONFIRM_FROM_REPOSITORY",
            "PROD_COMMIT", "JOBS_FILE", "JOB_NAME", "JOB_ARGS", "PROD_EVIDENCE_DIR",
        }
    }
    clean.update(env or {})
    return subprocess.run(
        [sys.executable, "-m", "aweb_naapp.ops", *args], text=True, capture_output=True, env=clean
    )


@pytest.mark.parametrize("command", ["deploy", "rollback"])
def test_cli_refuses_a_mutation_without_apply_before_reading_any_key(tmp_path: Path, command: str) -> None:
    result = _cli("--config", str(_write_config(tmp_path)), "--env-file", str(tmp_path / "absent"), command)
    assert result.returncode == 2
    assert "--apply" in result.stderr
    assert result.stdout == ""


def test_cli_refuses_an_unconfirmed_repository_move_before_reading_any_key(tmp_path: Path) -> None:
    result = _cli(
        "--config", str(_write_config(tmp_path)), "--env-file", str(tmp_path / "absent"), "deploy",
        env={"APPLY": "1", "CONFIRM_SERVICE_ID": SERVICE_ID, "FROM_REPOSITORY": "https://github.com/awebai/aweb"},
    )
    assert result.returncode == 2
    assert "repository move refused" in result.stderr
    assert result.stdout == ""


def test_cli_public_identity_reads_no_render_key(tmp_path: Path) -> None:
    config = _write_config(tmp_path, public_url="https://127.0.0.1:1")
    result = _cli("--config", str(config), "--env-file", str(tmp_path / "absent"), "public-identity")
    assert result.returncode == 2
    assert "public identity" in result.stderr or "health request" in result.stderr
    assert "Render env file" not in result.stderr


@pytest.mark.parametrize("evidence_dir", ["", "relative/evidence"])
def test_cli_refuses_a_required_evidence_directory_before_reading_any_key(
    tmp_path: Path, evidence_dir: str
) -> None:
    result = _cli(
        "--config", str(_write_config(tmp_path, evidence="required")),
        "--env-file", str(tmp_path / "absent"), "verify",
        env={"PROD_EVIDENCE_DIR": evidence_dir, "PROD_DEPLOY_ID": LIVE_DEPLOY, "PROD_COMMIT": LIVE_COMMIT},
    )
    assert result.returncode == 2
    assert "evidence" in result.stderr
    assert "Render env file" not in result.stderr


def test_cli_a_suspended_rollback_probes_no_health_and_takes_no_evidence_directory(
    tmp_path: Path,
) -> None:
    result = _cli(
        "--config", str(_write_config(tmp_path, evidence="required")),
        "--env-file", str(tmp_path / "absent"), "rollback",
        env={
            "PROD_EVIDENCE_DIR": "", "ALLOW_SUSPENDED": "1", "APPLY": "1",
            "CONFIRM_SERVICE_ID": SERVICE_ID,
        },
    )
    assert result.returncode == 2
    assert result.stderr.startswith("ERROR: Render env file not found")


def test_cli_reports_a_missing_key_file_as_one_error(tmp_path: Path) -> None:
    result = _cli("--config", str(_write_config(tmp_path)), "--env-file", str(tmp_path / "absent"), "status")
    assert result.returncode == 2
    assert result.stderr.startswith("ERROR: Render env file not found")


# Suspend and resume.


def _resume(client, config, *, commit, **kwargs):
    """resume with the configured branch's remote tip at ``commit``: the tip guard
    passes, and the test exercises what follows it. The guard itself is tested
    against a real remote below."""
    return suspension.resume(
        client, config, commit=commit, branch_tip=lambda _config: commit, **kwargs
    )


def _suspended(state: FakeRender) -> None:
    state.service["suspended"] = "suspended"


def test_suspend_reads_back_suspended_and_records_what_the_urls_serve(fake) -> None:
    state, config, client = _ready(fake)
    state.suspend_reads_before_change = 2

    result = suspension.suspend(client, config, timeout_seconds=10, interval_seconds=0)

    assert state.posts() == [(f"/v1/services/{SERVICE_ID}/suspend", None)]
    assert result["service"]["suspended"] == "suspended"
    assert result["live_deploy"]["id"] == LIVE_DEPLOY
    assert result["while_suspended"] == {
        config.origin_url + "/health": {"status": 503, "content_type": "text/html", "serves_app": False},
    }


def test_a_page_served_with_200_while_suspended_is_never_taken_for_the_app(fake) -> None:
    state, config, client = _ready(fake)
    state.suspended_page = (200, RawBody("application/json", json.dumps({"status": "ok"}).encode()))

    result = suspension.suspend(client, config, timeout_seconds=10, interval_seconds=0)

    assert result["while_suspended"][config.origin_url + "/health"]["serves_app"] is False


def test_suspend_refuses_a_service_that_differs_from_the_manifest(fake) -> None:
    state, config, client = _ready(fake)
    state.service["autoDeploy"] = "yes"
    with pytest.raises(OpsError, match="autoDeploy"):
        suspension.suspend(client, config, timeout_seconds=10, interval_seconds=0)
    assert state.posts() == []


def test_suspend_refuses_a_service_that_is_already_suspended(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    with pytest.raises(OpsError, match="suspended"):
        suspension.suspend(client, config, timeout_seconds=10, interval_seconds=0)
    assert state.posts() == []


def test_suspend_fails_when_the_service_never_reads_back_suspended(fake) -> None:
    state, config, client = _ready(fake)
    state.never_suspends = True
    result = suspension.suspend(client, config, timeout_seconds=0.2, interval_seconds=0.05)

    assert result["outcome"] == "suspend_unconfirmed"
    assert result["request"] == "sent"
    assert result["service"] == {"id": SERVICE_ID, "suspended": "not_suspended"}


def test_resume_reads_back_not_suspended_and_the_app_at_the_expected_commit(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.suspend_reads_before_change = 1

    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0)

    assert state.posts() == [(f"/v1/services/{SERVICE_ID}/resume", None)]
    assert result["service"]["suspended"] == "not_suspended"
    assert result["live_deploy"]["id"] == LIVE_DEPLOY
    assert result["redeployed"] is False
    assert result["new_deploys"] == []
    assert result["app"] == {
        config.origin_url + "/health": {"status": 200, "service_id": SERVICE_ID, "git_sha": LIVE_COMMIT},
    }


def test_resume_records_a_redeploy_when_render_makes_one(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.resume_redeploys = True

    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0)

    assert result["redeployed"] is True
    assert [deploy["commit"] for deploy in result["new_deploys"]] == [LIVE_COMMIT]
    assert result["live_deploy"]["id"] == result["new_deploys"][0]["id"]


def test_resume_refuses_a_service_that_is_not_suspended(fake) -> None:
    state, config, client = _ready(fake)
    with pytest.raises(OpsError, match="suspended"):
        _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0)
    assert state.posts() == []


def test_resume_requires_the_expected_commit_in_full(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    with pytest.raises(OpsError, match="40-character"):
        _resume(client, config, commit=LIVE_COMMIT[:12], timeout_seconds=10, interval_seconds=0)
    assert state.posts() == []


@pytest.mark.parametrize(
    "page",
    [
        (200, RawBody("text/html", b"<html>Service Suspended</html>")),
        (200, RawBody("application/json", json.dumps({"status": "ok"}).encode())),
        (503, RawBody("application/json", b"{}")),
        (503, RawBody("application/json", json.dumps({
            "build": {"git_sha": LIVE_COMMIT}, "deployment": {"service_id": SERVICE_ID},
        }).encode())),
    ],
    ids=["html-200", "json-without-identity", "503", "503-with-identity"],
)
def test_resume_never_passes_a_page_that_is_not_the_app(fake, page) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.health_page = page
    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=0.2, interval_seconds=0.05)
    assert result["outcome"] == "resume_unconfirmed"
    assert "does not serve the app" in result["waiting_for"]


def test_resume_fails_when_the_app_serves_another_service(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.app_service_id = "srv-other0000000000000"
    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=0.2, interval_seconds=0.05)
    assert result["outcome"] == "resume_unconfirmed"
    assert "does not serve the app" in result["waiting_for"]


def test_resume_fails_when_the_app_serves_another_commit(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.app_git_sha = EARLIER_COMMIT
    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=0.2, interval_seconds=0.05)
    assert result["outcome"] == "resume_unconfirmed"
    assert "git_sha" in result["waiting_for"]


def test_resume_fails_when_render_names_another_live_commit(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    result = _resume(client, config, commit=EARLIER_COMMIT, timeout_seconds=0.2, interval_seconds=0.05)
    assert result["outcome"] == "resume_unconfirmed"
    assert "live deploy" in result["waiting_for"]


# The one-off job allowlist.

HELP_ARGV = ["python", "-m", "aweb_tasks.board_move", "--help"]
LISTING_SHA = "c" * 64
INSTALLATION = "0b5e2a4e-7c1d-4f7a-9a3e-2b8f6c1d9e0a"


def _jobs(tmp_path: Path, entries: Any = None) -> Path:
    path = tmp_path / "one-off-jobs.json"
    path.write_text(json.dumps(entries if entries is not None else {
        "board-move-help": HELP_ARGV,
        "fixture-open": [
            "python", "-m", "fixture", "open",
            "--listing-sha256", {"slot": "listing_sha256", "type": "sha256"},
            "--installation-id", {"slot": "installation_id", "type": "uuid"},
        ],
    }))
    return path


def test_a_listed_job_builds_its_exact_argv(tmp_path: Path) -> None:
    allowlist = JobAllowlist.load(_jobs(tmp_path))
    assert allowlist.argv("board-move-help", {}) == HELP_ARGV


def test_typed_slots_are_filled_in_place(tmp_path: Path) -> None:
    allowlist = JobAllowlist.load(_jobs(tmp_path))
    argv = allowlist.argv("fixture-open", {"listing_sha256": LISTING_SHA, "installation_id": INSTALLATION})
    assert argv == [
        "python", "-m", "fixture", "open", "--listing-sha256", LISTING_SHA, "--installation-id", INSTALLATION,
    ]
    assert shlex.split(render.start_command(argv)) == argv


@pytest.mark.parametrize(
    ("name", "args", "message"),
    [
        ("unlisted", {}, "not a listed job"),
        ("board-move-help", {"extra": "x"}, "takes exactly"),
        ("fixture-open", {"listing_sha256": LISTING_SHA}, "takes exactly"),
        ("fixture-open", {"listing_sha256": "C" * 64, "installation_id": INSTALLATION}, "sha256"),
        ("fixture-open", {"listing_sha256": "c" * 63, "installation_id": INSTALLATION}, "sha256"),
        ("fixture-open", {"listing_sha256": LISTING_SHA + "; rm -rf /", "installation_id": INSTALLATION}, "sha256"),
        ("fixture-open", {"listing_sha256": LISTING_SHA, "installation_id": INSTALLATION.upper()}, "uuid"),
        ("fixture-open", {"listing_sha256": LISTING_SHA, "installation_id": "$(id)"}, "uuid"),
    ],
)
def test_a_job_refuses_anything_its_entry_does_not_type(tmp_path: Path, name, args, message) -> None:
    allowlist = JobAllowlist.load(_jobs(tmp_path))
    with pytest.raises(OpsError, match=message):
        allowlist.argv(name, args)


@pytest.mark.parametrize(
    "entries",
    [
        [],
        {"Bad Name": HELP_ARGV},
        {"empty": []},
        {"spaces": ["python", "-m", "x y"]},
        {"shell": ["python", "-c", "import os;os.system('id')"]},
        {"substitution": ["echo", "$(id)"]},
        {"assignment": ["PYTHONPATH=/tmp", "python", "-m", "x"]},
        {"home": ["python", "~/x.py"]},
        {"untyped": ["python", {"slot": "x", "type": "string"}]},
        {"twice": ["python", {"slot": "x", "type": "uuid"}, {"slot": "x", "type": "uuid"}]},
        {"extra-key": ["python", {"slot": "x", "type": "uuid", "default": "y"}]},
        {"number": ["python", 3]},
    ],
)
def test_the_allowlist_file_refuses_an_entry_that_is_not_a_typed_argv(tmp_path: Path, entries) -> None:
    with pytest.raises(OpsError, match="one-off job"):
        JobAllowlist.load(_jobs(tmp_path, entries))


# Running a one-off job.


def _run_job(client, config, argv=HELP_ARGV, receipts=(), **kwargs):
    kwargs.setdefault("timeout_seconds", 10)
    kwargs.setdefault("interval_seconds", 0)
    return jobs.run_job(client, config, jobs.ListedJob(list(argv), tuple(receipts)), **kwargs)


def test_a_job_runs_to_its_terminal_status_and_returns_its_log(fake) -> None:
    state, config, client = _ready(fake)

    result = _run_job(client, config)

    assert state.posts() == [(f"/v1/services/{SERVICE_ID}/jobs", {"startCommand": "python -m aweb_tasks.board_move --help"})]
    assert result["outcome"] == "succeeded"
    assert result["argv"] == HELP_ARGV
    assert result["start_command"] == "python -m aweb_tasks.board_move --help"
    assert result["service_suspended"] == "not_suspended"
    assert result["job"]["id"] == JOB_ID
    assert result["job"]["status"] == "succeeded"
    assert result["log"] == {
        "lines": 1, "first_at": "2026-11-28T10:00:00Z", "last_at": "2026-11-28T10:00:00Z", "truncated": False,
        "receipts": [],
    }


def test_a_job_is_started_on_a_suspended_service(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)

    result = _run_job(client, config)

    assert result["service_suspended"] == "suspended"
    assert result["outcome"] == "succeeded"


def test_a_job_refused_at_create_is_recorded_with_render_s_answer(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.job_create_refusal = (400, {"id": "invalid", "message": "service is suspended"})

    result = _run_job(client, config)

    assert result["outcome"] == "refused_at_create"
    assert result["refusal"] == {"http_status": 400}
    assert "job" not in result
    assert result["log"] == {"lines": 0, "first_at": None, "last_at": None, "truncated": False, "receipts": []}


def test_a_job_that_stays_pending_is_canceled_at_the_timeout(fake) -> None:
    state, config, client = _ready(fake)
    state.job_statuses = ["pending"] * 1000

    result = _run_job(client, config, timeout_seconds=0.2, interval_seconds=0.05)

    assert result["outcome"] == "pending_at_timeout"
    assert (f"/v1/services/{SERVICE_ID}/jobs/{JOB_ID}/cancel", None) in state.posts()
    assert result["job"]["status"] == "canceled"


def test_a_job_still_running_at_the_timeout_is_canceled(fake) -> None:
    state, config, client = _ready(fake)
    state.job_statuses = ["running"] * 1000

    result = _run_job(client, config, timeout_seconds=0.2, interval_seconds=0.05)

    assert result["outcome"] == "running_at_timeout"
    assert result["job"]["status"] == "canceled"


def test_a_failed_job_is_reported_as_failed(fake) -> None:
    state, config, client = _ready(fake)
    state.job_statuses = ["pending", "running", "failed"]
    assert _run_job(client, config)["outcome"] == "failed"


def test_an_unknown_job_status_is_set_aside_and_never_replaces_the_last_observation(fake) -> None:
    state, config, client = _ready(fake)
    state.job_statuses = ["pending", "paused"]

    result = _run_job(client, config, timeout_seconds=0.2, interval_seconds=0.05)

    assert result["outcome"] == "pending_at_timeout"
    assert result["job"]["status"] == "canceled"
    assert result["discarded_reads"]["last"] == {"unusable": "the answer has an unknown job status"}


def test_a_job_log_is_read_across_pages(fake) -> None:
    state, config, client = _ready(fake)
    state.job_logs = ["one", "two", "three", "four"]
    state.log_pages = 2

    result = _run_job(client, config)

    assert result["log"]["lines"] == 4


def test_a_job_log_is_read_again_while_render_has_not_indexed_it(fake) -> None:
    state, config, client = _ready(fake)
    state.log_reads_before_lines = 2

    result = _run_job(client, config)

    assert result["log"]["lines"] == 1


def test_a_job_refuses_a_service_that_differs_from_the_manifest(fake) -> None:
    state, config, client = _ready(fake)
    state.service["branch"] = "other"
    with pytest.raises(OpsError, match="branch"):
        _run_job(client, config)
    assert state.posts() == []


@pytest.mark.parametrize(
    ("result", "status"),
    [
        ({"outcome": "succeeded"}, 0),
        ({"outcome": "failed"}, 3),
        ({"outcome": "refused_at_create"}, 3),
        ({"outcome": "pending_at_timeout"}, 3),
        ({"live_deploy": {}}, 0),
    ],
)
def test_only_a_succeeded_job_exits_zero(result, status) -> None:
    assert ops_cli.exit_status(result) == status


@pytest.mark.parametrize("command", ["suspend", "resume", "job"])
def test_cli_refuses_suspend_resume_and_jobs_without_apply_before_reading_any_key(tmp_path: Path, command) -> None:
    jobs = _jobs(tmp_path)
    result = _cli(
        "--config", str(_write_config(tmp_path)), "--env-file", str(tmp_path / "absent"), command,
        env={"JOBS_FILE": str(jobs), "JOB_NAME": "board-move-help", "PROD_COMMIT": LIVE_COMMIT},
    )
    assert result.returncode == 2
    assert "--apply" in result.stderr
    assert result.stdout == ""


def test_cli_refuses_an_unlisted_job_before_reading_any_key(tmp_path: Path) -> None:
    result = _cli(
        "--config", str(_write_config(tmp_path)), "--env-file", str(tmp_path / "absent"), "job",
        env={
            "APPLY": "1", "CONFIRM_SERVICE_ID": SERVICE_ID, "JOBS_FILE": str(_jobs(tmp_path)),
            "JOB_NAME": "rm-everything",
        },
    )
    assert result.returncode == 2
    assert "not a listed job" in result.stderr
    assert result.stdout == ""


def test_cli_takes_job_slots_as_name_value_pairs(tmp_path: Path) -> None:
    result = _cli(
        "--config", str(_write_config(tmp_path)), "--env-file", str(tmp_path / "absent"), "job",
        env={
            "APPLY": "1", "CONFIRM_SERVICE_ID": SERVICE_ID, "JOBS_FILE": str(_jobs(tmp_path)),
            "JOB_NAME": "fixture-open", "JOB_ARGS": f"listing_sha256={LISTING_SHA} installation_id=$(id)",
        },
    )
    assert result.returncode == 2
    assert "uuid" in result.stderr


# Review round 1 (naapp#74): cancel read-back, secrets in output, redeploy by live ID, redirects.

SECRET = "rnd_SECRETMARKER0000"


def test_a_cancel_is_followed_until_render_shows_the_job_canceled(fake) -> None:
    state, config, client = _ready(fake)
    state.job_statuses = ["pending"] * 1000
    state.reads_before_cancel_shows = 3

    result = _run_job(client, config, timeout_seconds=0.2, interval_seconds=0.05, cancel_timeout_seconds=10)

    assert result["outcome"] == "pending_at_timeout"
    assert result["job"]["status"] == "canceled"


def test_a_cancel_render_never_confirms_is_reported_unconfirmed_with_the_job_id(fake) -> None:
    state, config, client = _ready(fake)
    state.job_statuses = ["pending"] * 1000
    state.cancel_ignored = True

    result = _run_job(client, config, timeout_seconds=0.2, interval_seconds=0.05, cancel_timeout_seconds=0.2)

    assert result["outcome"] == "cancel_unconfirmed"
    assert result["job"]["id"] == JOB_ID
    assert result["job"]["status"] == "pending"
    assert ops_cli.exit_status(result) == 3


def test_a_job_log_never_reaches_the_output(fake) -> None:
    state, config, client = _ready(fake)
    state.job_logs = ["usage: board_move [-h]", f"TASKS_DATABASE_URL=postgres://u:{SECRET}@db/tasks"]

    result = _run_job(client, config)

    assert SECRET not in json.dumps(result)
    assert result["log"]["lines"] == 2


def test_a_refusal_s_text_never_reaches_the_output(fake) -> None:
    state, config, client = _ready(fake)
    state.job_create_refusal = (400, {"id": "invalid", "message": f"bad key Bearer {SECRET}"})

    result = _run_job(client, config)

    assert SECRET not in json.dumps(result)
    assert result["refusal"] == {"http_status": 400}


def test_an_unrelated_deploy_after_resume_is_not_a_redeploy(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    resume_post = state.handle

    def handle(method, path, body, user_agent=""):
        answer = resume_post(method, path, body, user_agent)
        if path.endswith("/resume"):
            state.deploys.insert(0, {"id": "dep-failed01", "status": "build_failed", "commit": {"id": "c" * 40}})
        return answer

    state.handle = handle  # type: ignore[method-assign]

    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0)

    assert result["redeployed"] is False
    assert result["live_deploy_before"]["id"] == result["live_deploy"]["id"] == LIVE_DEPLOY
    assert [deploy["id"] for deploy in result["new_deploys"]] == ["dep-failed01"]


def _deploy_record(deploy_id: str, status: str) -> dict[str, Any]:
    return {"id": deploy_id, "status": status, "commit": {"id": LIVE_COMMIT}}


def test_redeployed_compares_the_live_deploy_before_and_after() -> None:
    live = _deploy_record(LIVE_DEPLOY, "live")
    assert suspension.redeploy_observation([live], live)["redeployed"] is False
    after = _deploy_record("dep-new0001", "live")
    assert suspension.redeploy_observation([live], after)["redeployed"] is True


def test_redeployed_is_unknown_without_a_single_live_deploy_before() -> None:
    after = _deploy_record(LIVE_DEPLOY, "live")
    for before in ([], [_deploy_record("dep-busy01", "build_in_progress"), after]):
        observation = suspension.redeploy_observation(before, after)
        assert observation["redeployed"] is None
        assert observation["live_deploy_before"] is None
        assert observation["live_deploy_before_unavailable"]


def test_resume_never_follows_a_redirect_to_a_valid_identity(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.health_redirect = f"{config.origin_url}/elsewhere"
    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=0.2, interval_seconds=0.05)
    assert result["outcome"] == "resume_unconfirmed"
    assert "does not serve the app" in result["waiting_for"]


def test_suspend_records_a_redirect_as_its_own_status(fake) -> None:
    state, config, client = _ready(fake)
    state.suspended_page = (302, Redirect(f"{config.origin_url}/elsewhere"))

    result = suspension.suspend(client, config, timeout_seconds=10, interval_seconds=0)

    assert result["while_suspended"][config.origin_url + "/health"]["status"] == 302
    assert result["while_suspended"][config.origin_url + "/health"]["serves_app"] is False


def test_health_does_not_follow_a_redirect(fake) -> None:
    state, config, client = _ready(fake)
    state.health_redirect = f"{config.origin_url}/elsewhere"
    with pytest.raises(OpsError, match="HTTP 302"):
        render.verify(client, config, deploy_id=LIVE_DEPLOY, commit=LIVE_COMMIT)


# Review round 2 (naapp#74): the job's result survives Render API failures.

JOBS_PATH = f"/v1/services/{SERVICE_ID}/jobs"


def _creates(state: FakeRender) -> int:
    return sum(1 for method, path, _ in state.requests if method == "POST" and path == JOBS_PATH)


def test_a_failed_status_read_while_following_the_job_is_retried(fake) -> None:
    state, config, client = _ready(fake)
    state.unavailable = {("GET", f"/jobs/{JOB_ID}"): 2}

    result = _run_job(client, config)

    assert result["outcome"] == "succeeded"


def test_a_failed_cancel_request_still_keeps_the_job_and_is_read_back(fake) -> None:
    state, config, client = _ready(fake)
    state.job_statuses = ["pending"] * 1000
    state.unavailable = {("POST", "/cancel"): 1}

    result = _run_job(client, config, timeout_seconds=0.2, interval_seconds=0.05, cancel_timeout_seconds=0.2)

    assert result["outcome"] == "cancel_unconfirmed"
    assert result["job"]["id"] == JOB_ID
    assert result["job"]["status"] == "pending"
    assert result["cancel"] == {"request": {"http_status": 503}, "confirmed": False}


def test_a_failed_confirmation_read_is_retried_within_the_cancel_window(fake) -> None:
    state, config, client = _ready(fake)
    state.job_statuses = ["pending"] * 1000
    state.reads_before_cancel_shows = 0

    def unavailable_after_cancel(method, path, body, user_agent="", handle=state.handle):
        if method == "POST" and path.endswith("/cancel"):
            state.unavailable = {("GET", f"/jobs/{JOB_ID}"): 2}
        return handle(method, path, body, user_agent)

    state.handle = unavailable_after_cancel  # type: ignore[method-assign]

    result = _run_job(client, config, timeout_seconds=0.2, interval_seconds=0.05, cancel_timeout_seconds=10)

    assert result["outcome"] == "pending_at_timeout"
    assert result["job"]["status"] == "canceled"
    assert result["cancel"] == {"request": "sent", "confirmed": True}


def test_a_cancel_whose_confirmation_never_reads_keeps_the_last_observed_status(fake) -> None:
    state, config, client = _ready(fake)
    state.job_statuses = ["pending"] * 1000

    def unavailable_after_cancel(method, path, body, user_agent="", handle=state.handle):
        if method == "POST" and path.endswith("/cancel"):
            state.unavailable = {("GET", f"/jobs/{JOB_ID}"): 10_000}
        return handle(method, path, body, user_agent)

    state.handle = unavailable_after_cancel  # type: ignore[method-assign]

    result = _run_job(client, config, timeout_seconds=0.2, interval_seconds=0.05, cancel_timeout_seconds=0.2)

    assert result["outcome"] == "cancel_unconfirmed"
    assert result["job"] == {**result["job"], "id": JOB_ID, "status": "pending"}
    assert result["cancel"] == {"request": "sent", "confirmed": False}


def test_a_failed_log_read_keeps_the_job_s_result(fake) -> None:
    state, config, client = _ready(fake)
    state.unavailable = {("GET", "/v1/logs"): 10_000}

    result = _run_job(client, config)

    assert result["outcome"] == "succeeded"
    assert result["job"]["id"] == JOB_ID
    assert result["log"] == {"unavailable": {"http_status": 503}, "lines_before": 0, "receipts_before": []}


def test_a_create_whose_answer_is_lost_is_indeterminate_and_never_retried(fake) -> None:
    state, config, client = _ready(fake)
    state.create_records_then_fails = True

    result = _run_job(client, config)

    assert result["outcome"] == "create_indeterminate"
    assert result["create"] == {"http_status": 503}
    assert "list the service's jobs" in result["next_step"]
    assert "job" not in result
    assert _creates(state) == 1
    assert ops_cli.exit_status(result) == 3


def test_a_dropped_connection_on_create_is_indeterminate(fake) -> None:
    state, config, client = _ready(fake)
    state.drop_connection = ("POST", "/jobs")

    result = _run_job(client, config)

    assert result["outcome"] == "create_indeterminate"
    assert result["create"] == {"error": "RemoteDisconnected"}
    assert _creates(state) == 1


@pytest.mark.parametrize("status", [400, 403, 404, 429])
def test_a_4xx_create_is_a_definite_refusal(fake, status) -> None:
    state, config, client = _ready(fake)
    state.job_create_refusal = (status, {"message": "no"})

    result = _run_job(client, config)

    assert result["outcome"] == "refused_at_create"
    assert result["refusal"] == {"http_status": status}
    assert _creates(state) == 1


def test_an_http_error_response_is_closed(fake) -> None:
    import gc
    import warnings

    state, config, client = _ready(fake)
    state.unavailable = {("GET", f"/services/{SERVICE_ID}"): 1}
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        with pytest.raises(OpsError) as raised:
            client.service(config.service_id)
        cause = raised.value.__cause__
        del raised
        assert isinstance(cause, HTTPError)
        assert cause.fp is None or cause.fp.closed
        del cause
        gc.collect()
    assert [w for w in caught if issubclass(w.category, ResourceWarning)] == []


def test_a_create_answer_without_a_status_is_followed_by_reads(fake) -> None:
    state, config, client = _ready(fake)

    def no_status(method, path, body, user_agent="", handle=state.handle):
        status, payload = handle(method, path, body, user_agent)
        if method == "POST" and path == JOBS_PATH and status == 201:
            payload = {key: value for key, value in payload.items() if key != "status"}
        return status, payload

    state.handle = no_status  # type: ignore[method-assign]

    assert _run_job(client, config)["outcome"] == "succeeded"


def test_a_create_answer_that_is_not_json_is_indeterminate(fake) -> None:
    state, config, client = _ready(fake)

    def garbled(method, path, body, user_agent="", handle=state.handle):
        status, payload = handle(method, path, body, user_agent)
        if method == "POST" and path == JOBS_PATH:
            return status, RawBody("application/json", b"{not json")
        return status, payload

    state.handle = garbled  # type: ignore[method-assign]

    result = _run_job(client, config)

    assert result["outcome"] == "create_indeterminate"
    assert result["create"] == {"error": "JSONDecodeError"}


# Review round 3 (naapp#74): every answer read from Render, under one rule.


def _rewrite(state: FakeRender, rewrite) -> None:
    """Pass every answer through ``rewrite(method, path, (status, payload))``."""
    handle = state.handle

    def rewritten(method, path, body, user_agent=""):
        return rewrite(method, path, handle(method, path, body, user_agent))

    state.handle = rewritten  # type: ignore[method-assign]


OTHER_JOB = "job-" + "9" * 20


@pytest.mark.parametrize(
    "answer", [RawBody("application/json", b""), None, [], ["job"]], ids=["empty", "null", "array", "array-of-id"]
)
def test_a_create_answer_that_is_not_an_object_is_indeterminate(fake, answer) -> None:
    state, config, client = _ready(fake)
    _rewrite(state, lambda method, path, sent: (201, answer) if (method, path) == ("POST", JOBS_PATH) else sent)

    result = _run_job(client, config)

    assert result["outcome"] == "create_indeterminate"
    assert "list the service's jobs" in result["next_step"]
    assert _creates(state) == 1


def test_a_create_answer_naming_another_service_is_indeterminate(fake) -> None:
    state, config, client = _ready(fake)

    def other_service(method, path, sent):
        status, payload = sent
        if (method, path) == ("POST", JOBS_PATH):
            return status, {**payload, "serviceId": "srv-other0000000000000"}
        return sent

    _rewrite(state, other_service)

    result = _run_job(client, config)

    assert result["outcome"] == "create_indeterminate"
    assert result["job_id"] == JOB_ID


def _answers_for_another_job(reads: int):
    remaining = [reads]

    def rewrite(method, path, sent):
        status, payload = sent
        if method == "GET" and path == f"{JOBS_PATH}/{JOB_ID}" and remaining[0] > 0:
            remaining[0] -= 1
            return 200, {**payload, "id": OTHER_JOB, "status": "succeeded"}
        return sent

    return rewrite


def test_a_status_read_naming_another_job_is_set_aside_while_following(fake) -> None:
    state, config, client = _ready(fake)
    state.job_statuses = ["pending"] * 1000
    _rewrite(state, _answers_for_another_job(1000))

    result = _run_job(client, config, timeout_seconds=0.2, interval_seconds=0.05, cancel_timeout_seconds=0.2)

    assert result["outcome"] == "cancel_unconfirmed"
    assert result["job"]["id"] == JOB_ID
    assert (f"{JOBS_PATH}/{JOB_ID}/cancel", None) in state.posts()
    assert not any(OTHER_JOB in path for path, _ in state.posts())
    assert result["discarded_reads"]["last"] == {"unusable": "the answer names another job or service"}


def test_a_status_read_naming_another_job_is_set_aside_while_confirming_a_cancel(fake) -> None:
    state, config, client = _ready(fake)
    state.job_statuses = ["pending"] * 1000
    state.reads_before_cancel_shows = 0
    mismatched = _answers_for_another_job(3)

    cancelled = [False]

    def after_cancel(method, path, sent):
        if method == "POST" and path.endswith("/cancel"):
            cancelled[0] = True
        return mismatched(method, path, sent) if cancelled[0] else sent

    _rewrite(state, after_cancel)

    result = _run_job(client, config, timeout_seconds=0.2, interval_seconds=0.05, cancel_timeout_seconds=10)

    assert result["outcome"] == "pending_at_timeout"
    assert result["job"] == {**result["job"], "id": JOB_ID, "status": "canceled"}
    assert result["discarded_reads"]["count"] == 3


def test_a_status_read_for_another_service_is_set_aside(fake) -> None:
    state, config, client = _ready(fake)

    def other_service(method, path, sent):
        status, payload = sent
        if method == "GET" and path == f"{JOBS_PATH}/{JOB_ID}" and payload.get("status") == "succeeded":
            return 200, {**payload, "serviceId": "srv-other0000000000000"}
        return sent

    state.job_statuses = ["pending", "pending", "succeeded"]
    _rewrite(state, other_service)

    result = _run_job(client, config, timeout_seconds=0.2, interval_seconds=0.05, cancel_timeout_seconds=10)

    assert result["outcome"] == "pending_at_timeout"
    assert result["job"]["status"] == "canceled"
    assert result["discarded_reads"]["last"] == {"unusable": "the answer names another job or service"}


def test_a_log_longer_than_the_page_cap_is_counted_as_truncated_and_keeps_the_outcome(fake) -> None:
    state, config, client = _ready(fake)

    def endless(method, path, sent):
        if method == "GET" and path.startswith("/v1/logs?"):
            return 200, {
                "hasMore": True, "nextStartTime": "2026-11-28T10:00:05Z", "nextEndTime": "2026-11-28T11:00:00Z",
                "logs": [{"id": "log-1", "message": SECRET, "timestamp": "2026-11-28T10:00:01Z", "labels": []}],
            }
        return sent

    _rewrite(state, endless)

    result = _run_job(client, config)

    assert result["outcome"] == "succeeded"
    assert result["job"]["id"] == JOB_ID
    assert result["log"] == {
        "lines": jobs.JOB_LOG_MAX_PAGES, "first_at": "2026-11-28T10:00:01Z", "last_at": "2026-11-28T10:00:01Z",
        "truncated": True, "receipts": [],
    }
    assert SECRET not in json.dumps(result)


@pytest.mark.parametrize(
    "page",
    [[], {"logs": "x", "hasMore": False}, {"logs": [], "hasMore": "no"}, {"logs": [], "hasMore": True}],
    ids=["array", "logs-not-list", "hasmore-not-bool", "no-next-window"],
)
def test_an_unusable_log_page_makes_the_summary_unavailable_and_keeps_the_outcome(fake, page) -> None:
    state, config, client = _ready(fake)
    _rewrite(state, lambda method, path, sent: (200, page) if path.startswith("/v1/logs?") else sent)

    result = _run_job(client, config)

    assert result["outcome"] == "succeeded"
    assert "unavailable" in result["log"]


def test_a_job_created_with_another_command_is_canceled_and_reported(fake) -> None:
    state, config, client = _ready(fake)

    def other_command(method, path, sent):
        status, payload = sent
        if (method, path) == ("POST", JOBS_PATH):
            return status, {**payload, "startCommand": "python -m something-else"}
        return sent

    _rewrite(state, other_command)

    result = _run_job(client, config)

    assert result["outcome"] == "command_mismatch"
    assert result["cancel"]["confirmed"] is True
    assert result["job"]["status"] == "canceled"
    assert ops_cli.exit_status(result) == 3


def test_job_fields_of_an_unexpected_shape_are_never_printed(fake) -> None:
    state, config, client = _ready(fake)

    def odd_fields(method, path, sent):
        status, payload = sent
        if method == "GET" and path == f"{JOBS_PATH}/{JOB_ID}":
            return status, {**payload, "planId": SECRET, "startedAt": SECRET}
        return sent

    _rewrite(state, odd_fields)

    result = _run_job(client, config)

    assert SECRET not in json.dumps(result)
    assert result["job"]["plan_id"] is None


def test_a_suspend_render_refuses_is_reported_refused(fake) -> None:
    state, config, client = _ready(fake)
    state.unavailable = {("POST", "/suspend"): 1}
    state.unavailable_status = 409

    result = suspension.suspend(client, config, timeout_seconds=10, interval_seconds=0)

    assert result == {**result, "outcome": "refused", "request": {"http_status": 409}}
    assert result["live_deploy"]["id"] == LIVE_DEPLOY
    assert ops_cli.exit_status(result) == 3


def test_a_suspend_whose_answer_is_lost_is_read_back(fake) -> None:
    state, config, client = _ready(fake)
    state.drop_connection = ("POST", "/suspend")

    result = suspension.suspend(client, config, timeout_seconds=0.2, interval_seconds=0.05)

    assert result["outcome"] == "suspend_unconfirmed"
    assert result["request"] == {"error": "RemoteDisconnected"}
    assert result["service"]["suspended"] == "not_suspended"


def test_suspend_read_back_sets_aside_failed_and_foreign_service_reads(fake) -> None:
    state, config, client = _ready(fake)
    state.suspend_reads_before_change = 3
    reads = [0]

    def flaky(method, path, sent):
        if method == "GET" and path == f"/v1/services/{SERVICE_ID}" and any(p.endswith("/suspend") for p, _ in state.posts()):
            reads[0] += 1
            if reads[0] == 1:
                return 503, {}
            if reads[0] == 2:
                return 200, {**sent[1], "id": "srv-other0000000000000"}
        return sent

    _rewrite(state, flaky)

    result = suspension.suspend(client, config, timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "suspended"
    assert result["discarded_reads"] == {
        "count": 2, "last": {"unusable": "the service differs from the manifest"},
    }


def test_suspend_records_a_health_url_that_drops_the_connection(fake) -> None:
    state, config, client = _ready(fake)
    state.drop_connection = ("GET", "/health")

    result = suspension.suspend(client, config, timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "suspended"
    assert result["while_suspended"][config.origin_url + "/health"] == {
        "status": None, "content_type": None, "serves_app": False,
    }


def test_a_resume_render_refuses_is_reported_refused(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.unavailable = {("POST", "/resume"): 1}
    state.unavailable_status = 400

    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0)

    assert result == {
        "outcome": "refused", "request": {"http_status": 400}, "branch_tip": LIVE_COMMIT,
        "limits": suspension.RESUME_LIMITS,
    }


@pytest.mark.parametrize("answer", [(503, {}), (200, {"deploys": []}), (200, [["not", "an", "object"]])], ids=["503", "object", "nested"])
def test_resume_read_back_sets_aside_an_unusable_deploy_list(fake, answer) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    remaining = [2]

    def flaky(method, path, sent):
        resumed = any(p.endswith("/resume") for p, _ in state.posts())
        if resumed and method == "GET" and "/deploys?" in path and remaining[0] > 0:
            remaining[0] -= 1
            return answer
        return sent

    _rewrite(state, flaky)

    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "resumed"
    assert result["discarded_reads"]["count"] == 2


def test_resume_that_never_confirms_keeps_the_last_good_observation(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    resumed = [False]

    def after_resume(method, path, sent):
        if method == "POST" and path.endswith("/resume"):
            resumed[0] = True
        if resumed[0] and method == "GET" and path == f"/v1/services/{SERVICE_ID}":
            return 503, {}
        return sent

    _rewrite(state, after_resume)

    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=0.2, interval_seconds=0.05)

    assert result["outcome"] == "resume_unconfirmed"
    assert result["waiting_for"] == "the service could not be read"
    assert result["discarded_reads"]["last"] == {"http_status": 503}
    assert ops_cli.exit_status(result) == 3


@pytest.mark.parametrize("outcome", ["suspended", "resumed", "succeeded"])
def test_a_confirmed_outcome_exits_zero(outcome) -> None:
    assert ops_cli.exit_status({"outcome": outcome}) == 0


@pytest.mark.parametrize("outcome", ["refused", "suspend_unconfirmed", "resume_unconfirmed", "command_mismatch", "cancel_unconfirmed", "create_indeterminate"])
def test_an_unconfirmed_or_refused_outcome_exits_three(outcome) -> None:
    assert ops_cli.exit_status({"outcome": outcome}) == 3


# Review round 4 (naapp#74): acknowledgements and health bodies; the stage resume waits on.

PLAIN_ACCEPTED = RawBody("text/plain", b"Accepted")


def _ack_as(state: FakeRender, suffix: str, answer: RawBody) -> None:
    def rewrite(method, path, sent):
        status, payload = sent
        if method == "POST" and path.endswith(suffix) and 200 <= status < 300:
            return status, answer
        return sent

    _rewrite(state, rewrite)


@pytest.mark.parametrize(
    "answer", [PLAIN_ACCEPTED, RawBody("application/json", b"{truncated", declared_length=400)],
    ids=["plain-text", "truncated"],
)
def test_a_suspend_acknowledged_with_any_body_is_sent(fake, answer) -> None:
    state, config, client = _ready(fake)
    _ack_as(state, "/suspend", answer)

    result = suspension.suspend(client, config, timeout_seconds=10, interval_seconds=0)

    assert result["request"] == "sent"
    assert result["outcome"] == "suspended"


def test_a_resume_acknowledged_with_a_plain_text_body_is_sent(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    _ack_as(state, "/resume", PLAIN_ACCEPTED)

    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0)

    assert result["request"] == "sent"
    assert result["outcome"] == "resumed"


def test_a_cancel_acknowledged_with_a_plain_text_body_is_sent(fake) -> None:
    state, config, client = _ready(fake)
    state.job_statuses = ["pending"] * 1000
    _ack_as(state, "/cancel", PLAIN_ACCEPTED)

    result = _run_job(client, config, timeout_seconds=0.2, interval_seconds=0.05, cancel_timeout_seconds=10)

    assert result["cancel"] == {"request": "sent", "confirmed": True}
    assert result["outcome"] == "pending_at_timeout"


@pytest.mark.parametrize(
    "page",
    [
        (503, RawBody("text/html", b"<html>Service Suspended", declared_length=4000)),
        (200, RawBody("application/json", b'{"status": "ok", "build"', declared_length=4000)),
    ],
    ids=["truncated-503", "truncated-200"],
)
def test_a_truncated_health_answer_never_costs_suspend_its_receipt(fake, page) -> None:
    state, config, client = _ready(fake)
    state.suspended_page = page

    result = suspension.suspend(client, config, timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "suspended"
    assert result["while_suspended"][config.origin_url + "/health"]["serves_app"] is False


def test_a_rejected_health_answer_is_closed_without_reading_its_body(fake) -> None:
    state, config, client = _ready(fake)
    state.suspended_page = (503, RawBody("text/html", b"<html>Service Suspended", declared_length=4000))

    result = suspension.suspend(client, config, timeout_seconds=10, interval_seconds=0)

    assert result["while_suspended"][config.origin_url + "/health"] == {
        "status": 503, "content_type": "text/html", "serves_app": False,
    }


def _deploy_reads_after_resume(state: FakeRender, answer_for):
    count = [0]

    def rewrite(method, path, sent):
        resumed = any(p.endswith("/resume") for p, _ in state.posts())
        if resumed and method == "GET" and "/deploys?" in path:
            count[0] += 1
            return answer_for(count[0], sent)
        return sent

    _rewrite(state, rewrite)


def test_resume_names_the_deploy_stage_when_the_deploy_list_cannot_be_read(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    _deploy_reads_after_resume(state, lambda n, sent: (503, {}))

    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=0.2, interval_seconds=0.05)

    assert result["outcome"] == "resume_unconfirmed"
    assert "deploy list" in result["waiting_for"]
    assert result["app"][config.origin_url + "/health"] == {
        "status": 200, "service_id": SERVICE_ID, "git_sha": LIVE_COMMIT,
    }


def test_resume_keeps_the_last_usable_deploy_while_a_later_stage_fails(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.health_page = (200, RawBody("text/html", b"<html>starting</html>"))
    _deploy_reads_after_resume(state, lambda n, sent: sent if n == 1 else (503, {}))

    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=0.2, interval_seconds=0.05)

    assert result["outcome"] == "resume_unconfirmed"
    assert result["live_deploy"]["id"] == LIVE_DEPLOY
    assert "deploy list" in result["waiting_for"]
    assert result["app"][config.origin_url + "/health"] is None


# Review round 5 (naapp#74): the last usable identity per URL; a body only on 200.


def _two_urls(config: ProductionConfig) -> ProductionConfig:
    """The same loopback server under a second name, so origin and public are distinct URLs."""
    return replace(config, public_url=config.origin_url.replace("127.0.0.1", "localhost"))


def test_resume_keeps_each_url_s_last_identity_and_needs_both_in_one_round(fake) -> None:
    state, config, client = _ready(fake)
    config = _two_urls(config)
    _suspended(state)
    requests = [0]

    def alternating(method, path, sent):
        if method == "GET" and path == "/health":
            requests[0] += 1
            # Round r probes origin then public: (ok, down), then (down, ok), and so on.
            if requests[0] % 4 not in (1, 0):
                return 503, RawBody("text/html", b"<html>restarting</html>")
        return sent

    _rewrite(state, alternating)

    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=0.3, interval_seconds=0.05)

    identity = {"status": 200, "service_id": SERVICE_ID, "git_sha": LIVE_COMMIT}
    assert result["outcome"] == "resume_unconfirmed"
    assert result["app"] == {config.origin_url + "/health": identity, config.public_url + "/health": identity}
    assert "does not serve the app" in result["waiting_for"]


def test_resume_confirms_when_both_urls_serve_the_app_in_the_same_round(fake) -> None:
    state, config, client = _ready(fake)
    config = _two_urls(config)
    _suspended(state)

    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "resumed"
    assert set(result["app"]) == {config.origin_url + "/health", config.public_url + "/health"}


def test_a_non_200_success_status_is_recorded_without_reading_its_body(fake) -> None:
    state, config, client = _ready(fake)
    state.suspended_page = (202, RawBody("application/json", b'{"status": "ok"', declared_length=4000))

    result = suspension.suspend(client, config, timeout_seconds=10, interval_seconds=0)

    assert result["while_suspended"][config.origin_url + "/health"] == {
        "status": 202, "content_type": "application/json", "serves_app": False,
    }


# aweb-aebm: fields are decoded with their types; no provider text in the output.

MARKER = "PROVIDERTEXTMARKER"


def test_a_job_read_with_an_ill_typed_status_is_set_aside_and_keeps_the_created_id(fake) -> None:
    state, config, client = _ready(fake)
    reads = [0]

    def ill_typed(method, path, sent):
        status, payload = sent
        if method == "GET" and path == f"{JOBS_PATH}/{JOB_ID}":
            reads[0] += 1
            if reads[0] <= 2:
                return 200, {**payload, "status": []}
        return sent

    _rewrite(state, ill_typed)

    result = _run_job(client, config)

    assert result["outcome"] == "succeeded"
    assert result["job"]["id"] == JOB_ID
    assert result["discarded_reads"]["count"] == 2


def test_a_create_answer_with_an_ill_typed_status_is_followed_as_unobserved(fake) -> None:
    state, config, client = _ready(fake)

    def ill_typed(method, path, sent):
        status, payload = sent
        if (method, path) == ("POST", JOBS_PATH):
            return status, {**payload, "status": {"not": "a status"}}
        return sent

    _rewrite(state, ill_typed)

    assert _run_job(client, config)["outcome"] == "succeeded"


@pytest.mark.parametrize(
    "field", [("serviceDetails", ["malformed"]), ("suspended", []), ("serviceDetails", {"envSpecificDetails": 3})],
    ids=["details-list", "suspended-list", "env-details-int"],
)
def test_a_service_read_with_an_ill_typed_field_is_set_aside_during_suspend(fake, field) -> None:
    state, config, client = _ready(fake)
    reads = [0]

    def ill_typed(method, path, sent):
        status, payload = sent
        suspended = any(p.endswith("/suspend") for p, _ in state.posts())
        if suspended and method == "GET" and path == f"/v1/services/{SERVICE_ID}":
            reads[0] += 1
            if reads[0] == 1:
                return 200, {**payload, field[0]: field[1]}
        return sent

    _rewrite(state, ill_typed)

    result = suspension.suspend(client, config, timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "suspended"
    assert result["discarded_reads"]["count"] == 1


@pytest.mark.parametrize("bad", [{"status": []}, {"commit": ["x"]}, {"commit": {"id": 7}}], ids=["status", "commit", "commit-id"])
def test_a_deploy_list_with_an_ill_typed_field_is_set_aside_during_resume(fake, bad) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    reads = [0]

    def ill_typed(method, path, sent):
        status, payload = sent
        resumed = any(p.endswith("/resume") for p, _ in state.posts())
        if resumed and method == "GET" and "/deploys?" in path:
            reads[0] += 1
            if reads[0] == 1:
                first = {**payload[0]["deploy"], **bad}
                return 200, [{"deploy": first, "cursor": "x"}, *payload[1:]]
        return sent

    _rewrite(state, ill_typed)

    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "resumed"
    assert result["discarded_reads"] == {
        "count": 1, "last": {"unusable": "a deploy has an unknown or ill-typed field"},
    }


@pytest.mark.parametrize(
    "field", [("serviceDetails", ["malformed"]), ("suspended", []), ("autoDeploy", ["no"])],
    ids=["details-list", "suspended-list", "autodeploy-list"],
)
def test_a_preflight_service_with_an_ill_typed_field_stops_with_an_ops_error(fake, field) -> None:
    state, config, client = _ready(fake)
    state.service[field[0]] = field[1]
    with pytest.raises(OpsError):
        render.status(client, config)
    assert state.posts() == []


def test_a_preflight_deploy_with_an_ill_typed_status_stops_with_an_ops_error(fake) -> None:
    state, config, client = _ready(fake)
    state.deploys[0]["status"] = []
    with pytest.raises(OpsError):
        render.status(client, config)


def test_a_manifest_mismatch_names_fields_never_the_provider_s_values(fake) -> None:
    state, config, client = _ready(fake)
    state.service["name"] = MARKER
    state.service["branch"] = MARKER.lower()
    with pytest.raises(OpsError) as raised:
        render.status(client, config)
    message = str(raised.value)
    assert MARKER.lower() not in message.lower()
    assert "name" in message and "branch" in message


def test_an_unknown_deploy_state_is_refused_without_echoing_it(fake) -> None:
    state, config, client = _ready(fake)
    state.deploys[0]["status"] = MARKER
    with pytest.raises(OpsError) as raised:
        render.status(client, config)
    assert MARKER not in str(raised.value)


def test_the_cli_never_prints_the_provider_s_service_name(tmp_path: Path) -> None:
    # The CLI prints an OpsError's text to stderr; the text is built from field names.
    error = OpsError("x")
    try:
        render.validate_service({"id": SERVICE_ID, "name": MARKER}, ProductionConfig.load(_write_config(tmp_path)))
    except OpsError as exc:
        error = exc
    assert MARKER not in str(error)


@pytest.mark.parametrize(
    ("content_type", "recorded"),
    [
        ("text/html", "text/html"),
        ("application/json", "application/json"),
        ("text/plain", "text/plain"),
        (f"application/x-{MARKER.lower()}", None),
        (f"text/{MARKER.lower()}", None),
    ],
)
def test_suspend_records_a_health_media_type_only_from_the_approved_vocabulary(fake, content_type, recorded) -> None:
    state, config, client = _ready(fake)
    state.suspended_page = (503, RawBody(content_type, b"x"))

    result = suspension.suspend(client, config, timeout_seconds=10, interval_seconds=0)

    assert result["while_suspended"][config.origin_url + "/health"]["content_type"] == recorded
    assert MARKER.lower() not in json.dumps(result).lower()


# aweb-aebm review round 1 (naapp#77): historical rows may lack a commit; ids are typed.


def test_resume_passes_with_a_historical_image_deploy_that_has_no_commit(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.deploys.append({"id": "dep-image0001", "status": "deactivated", "image": {"ref": "x"}})

    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "resumed"
    assert result["discarded_reads"]["count"] == 0


def test_a_historical_row_with_an_ill_typed_commit_still_sets_the_list_aside(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    reads = [0]

    def ill_typed(method, path, sent):
        status, payload = sent
        resumed = any(p.endswith("/resume") for p, _ in state.posts())
        if resumed and method == "GET" and "/deploys?" in path:
            reads[0] += 1
            if reads[0] == 1:
                old = {**payload[1]["deploy"], "commit": ["x"]}
                return 200, [payload[0], {"deploy": old, "cursor": "x"}]
        return sent

    _rewrite(state, ill_typed)

    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "resumed"
    assert result["discarded_reads"]["count"] == 1


def test_resume_tolerates_ill_typed_deploy_ids_in_the_history(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.deploys[1]["id"] = ["dep-earlier01"]

    result = _resume(client, config, commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "resumed"
    assert result["redeployed"] is False


def test_the_active_deploy_diagnostic_never_echoes_an_unvalidated_id(fake) -> None:
    state, config, client = _ready(fake)
    state.deploys.insert(0, {"id": MARKER, "status": "build_in_progress", "commit": {"id": LIVE_COMMIT}})
    with pytest.raises(OpsError) as raised:
        render.status(client, config)
    assert MARKER not in str(raised.value)


# R3 (naapps 98b17aa7): Render's resume rebuilds the branch tip, so resume requires
# the tip to be the expected commit, read from the configured remote.


def _suspended_history(history):
    state, config, client, work, live, approved, tip = history
    _suspended(state)
    return state, config, client, work, live, tip


def test_resume_refuses_when_the_branch_tip_is_not_the_expected_commit(history) -> None:
    state, config, client, work, live, tip = _suspended_history(history)

    with pytest.raises(OpsError) as raised:
        suspension.resume(client, config, commit=live, timeout_seconds=10, interval_seconds=0)

    assert live in str(raised.value) and tip in str(raised.value)
    assert state.posts() == []


def test_resume_reads_the_tip_from_the_remote_not_a_stale_local_ref(history, tmp_path) -> None:
    state, config, client, work, live, tip = _suspended_history(history)
    other = tmp_path / "other"
    _git(tmp_path, "clone", config.repo, str(other))
    moved = _commit(other, "merged during the window")
    _push(other)

    with pytest.raises(OpsError, match=moved):
        suspension.resume(client, config, commit=tip, timeout_seconds=10, interval_seconds=0)
    assert state.posts() == []


def test_resume_proceeds_when_the_tip_is_the_expected_commit_and_states_its_limits(history) -> None:
    state, config, client, work, live, tip = _suspended_history(history)
    _live(state, tip)

    result = suspension.resume(client, config, commit=tip, timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "resumed"
    assert result["branch_tip"] == tip
    limits = " ".join(result["limits"])
    assert "merge" in limits and "freeze" in limits
    assert "base" in limits and "layers" in limits


def test_resume_fails_closed_when_the_remote_cannot_be_read(fake, checkout) -> None:
    state, config, client = _ready(fake)
    work, live = checkout
    config = replace(config, repo=str(work.parent / "missing.git"))
    state.service["repo"] = config.repo
    _suspended(state)

    with pytest.raises(OpsError, match="failed to read"):
        suspension.resume(client, config, commit=live, timeout_seconds=10, interval_seconds=0)
    assert state.posts() == []



# (d): a reviewed rollback on a suspended service (naapps 8c0a4439).


def _rollback_suspended(client, config, **kwargs):
    kwargs.setdefault("timeout_seconds", 10)
    kwargs.setdefault("interval_seconds", 0)
    return suspension.rollback_suspended(
        client, config, rollback_deploy_id=EARLIER_DEPLOY, rollback_commit=EARLIER_COMMIT,
        current_deploy_id=LIVE_DEPLOY, current_commit=LIVE_COMMIT, **kwargs,
    )


def test_a_rollback_on_a_suspended_service_reads_back_trigger_commit_build_and_suspension(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)

    result = _rollback_suspended(client, config)

    assert state.posts() == [(f"/v1/services/{SERVICE_ID}/rollback", {"deployId": EARLIER_DEPLOY})]
    assert result["outcome"] == "rolled_back"
    assert result["target"]["commit"] == EARLIER_COMMIT
    assert result["rollback_deploy"]["commit"] == EARLIER_COMMIT
    assert result["rollback_deploy"]["status"] == "live"
    assert result["trigger"] == "rollback"
    assert result["build_log"]["lines"] == 0
    assert result["suspended_before"] == "suspended"
    assert result["suspended_after"] == "suspended"
    assert ops_cli.exit_status(result) == 0


def test_a_rollback_that_lifts_the_suspension_says_so(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.rollback_resumes = True

    result = _rollback_suspended(client, config)

    assert result["suspended_after"] == "not_suspended"


def test_a_rollback_that_builds_reports_its_build_lines(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.rollback_build_lines = 3

    result = _rollback_suspended(client, config)

    assert result["build_log"]["lines"] == 3
    assert "building line" not in json.dumps(result)


def test_the_ordinary_rollback_still_refuses_a_suspended_service(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    with pytest.raises(OpsError, match="suspended"):
        render.rollback(
            client, config, rollback_deploy_id=EARLIER_DEPLOY, rollback_commit=EARLIER_COMMIT,
            current_deploy_id=LIVE_DEPLOY, current_commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0,
        )
    assert state.posts() == []


def test_a_suspended_rollback_refuses_a_target_whose_commit_differs_before_sending(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    with pytest.raises(OpsError, match="approved artifact"):
        suspension.rollback_suspended(
            client, config, rollback_deploy_id=EARLIER_DEPLOY, rollback_commit="e" * 40,
            current_deploy_id=LIVE_DEPLOY, current_commit=LIVE_COMMIT, timeout_seconds=10, interval_seconds=0,
        )
    assert state.posts() == []


def test_a_suspended_rollback_render_refuses_is_reported_refused(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.unavailable = {("POST", "/rollback"): 1}
    state.unavailable_status = 409

    result = _rollback_suspended(client, config)

    assert result["outcome"] == "refused"
    assert result["request"] == {"http_status": 409}
    assert ops_cli.exit_status(result) == 3


def test_a_suspended_rollback_whose_answer_is_lost_is_indeterminate(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.unavailable = {("POST", "/rollback"): 1}

    result = _rollback_suspended(client, config)

    assert result["outcome"] == "rollback_indeterminate"
    assert "list the service's deploys" in result["next_step"]
    assert sum(1 for path, _ in state.posts() if path.endswith("/rollback")) == 1


def test_a_suspended_rollback_created_for_another_commit_is_reported(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)

    def other_commit(method, path, sent):
        status, payload = sent
        if method == "POST" and path.endswith("/rollback"):
            return status, {**payload, "commit": {"id": "f" * 40}}
        return sent

    _rewrite(state, other_commit)

    result = _rollback_suspended(client, config)

    assert result["outcome"] == "rollback_mismatch"
    assert result["rollback_deploy"]["id"] == "dep-new0001"


def test_a_suspended_rollback_sets_aside_failed_reads_and_keeps_the_created_id(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.unavailable = {("GET", "/deploys/dep-new0001"): 10_000}

    result = _rollback_suspended(client, config, timeout_seconds=0.2, interval_seconds=0.05)

    assert result["outcome"] == "rollback_unconfirmed"
    assert result["rollback_deploy"]["id"] == "dep-new0001"
    assert result["discarded_reads"]["last"] == {"http_status": 503}


def test_a_suspended_rollback_keeps_its_outcome_when_the_build_log_cannot_be_read(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    state.unavailable = {("GET", "/v1/logs"): 10_000}

    result = _rollback_suspended(client, config)

    assert result["outcome"] == "rolled_back"
    assert "unavailable" in result["build_log"]


def test_the_cli_rollback_opts_into_a_suspended_service_only_explicitly(monkeypatch) -> None:
    monkeypatch.delenv("ALLOW_SUSPENDED", raising=False)
    assert ops_cli.parser().parse_args(["rollback"]).allow_suspended is False
    monkeypatch.setenv("ALLOW_SUSPENDED", "1")
    assert ops_cli.parser().parse_args(["rollback"]).allow_suspended is True


def test_a_suspended_rollback_sets_aside_a_read_naming_another_deploy(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    remaining = [2]

    def other_deploy(method, path, sent):
        if method == "GET" and path.endswith("/deploys/dep-new0001") and remaining[0] > 0:
            remaining[0] -= 1
            return 200, {"id": "dep-other0001", "status": "live", "commit": {"id": EARLIER_COMMIT}}
        return sent

    _rewrite(state, other_deploy)

    result = _rollback_suspended(client, config)

    assert result["outcome"] == "rolled_back"
    assert result["discarded_reads"]["count"] == 2


# Receipt lines (naapps 28d1dd44, 5f274e87): a listed job's reviewed templates decide
# which log lines print, parsed into typed fields; every other line is only counted.

LIST_LIVE_RECEIPTS = [
    "platform roles: none",
    "platform roles: {roles:role_list}",
    "sha256 {sha256:sha256} bytes {bytes:uint} lines {lines:uint}",
    "refused: {code:code}|{principal:role_or_empty}|{role:role_or_empty}|{object:object}",
]
DIGEST = "d" * 64


def _receipt_jobs(tmp_path: Path, receipts: Any = None) -> Path:
    return _jobs(tmp_path, {
        "board-move-help": HELP_ARGV,
        "fixture-list-live": {
            "argv": ["python", "-m", "fixture", "list-live", "--installation-id", {"slot": "installation_id", "type": "uuid"}],
            "receipts": LIST_LIVE_RECEIPTS if receipts is None else receipts,
        },
    })


def test_a_listed_job_may_declare_receipt_templates(tmp_path: Path) -> None:
    allowlist = JobAllowlist.load(_receipt_jobs(tmp_path))

    job = allowlist.job("fixture-list-live", {"installation_id": INSTALLATION})

    assert job.argv == ["python", "-m", "fixture", "list-live", "--installation-id", INSTALLATION]
    assert [receipt.template for receipt in job.receipts] == LIST_LIVE_RECEIPTS
    assert allowlist.job("board-move-help", {}).receipts == ()


@pytest.mark.parametrize(
    "receipts",
    [
        "not a list",
        [3],
        ["{name:unknown_type}"],
        ["{name}"],
        ["{Name:uint}"],
        ["{a:uint} and {a:uint}"],
        ["unbalanced {a:uint"],
        ["stray } brace"],
        [""],
    ],
    ids=["not-list", "not-string", "unknown-type", "untyped", "bad-name", "duplicate", "open-brace", "close-brace", "empty"],
)
def test_a_receipt_template_must_be_typed_whole_line_text(tmp_path: Path, receipts) -> None:
    with pytest.raises(OpsError, match="one-off job"):
        JobAllowlist.load(_receipt_jobs(tmp_path, receipts))


def test_an_entry_object_takes_exactly_argv_and_receipts(tmp_path: Path) -> None:
    with pytest.raises(OpsError, match="one-off job"):
        JobAllowlist.load(_jobs(tmp_path, {"x": {"argv": HELP_ARGV, "receipts": [], "extra": 1}}))


LOG_LINES = [
    "platform roles: none",
    "platform roles: app_owner, reader-2",
    f"sha256 {DIGEST} bytes 1204 lines 7",
    "refused: lock_not_held|app_role||maintained.analysed",
    'refused: writer_owns_object|app_role|app_role|"Odd Name"',
    "refused: grant_scope|||f(integer, text)",
    # Lines that must never print: free-text refusals, tracebacks, secrets, near misses.
    "refused: the installation is not exported",
    "Traceback (most recent call last):",
    f"TASKS_DATABASE_URL=postgres://u:{SECRET}@db/tasks",
    f"sha256 {DIGEST[:63]} bytes 1204 lines 7",
    f"sha256 {DIGEST} bytes 1204 lines 7 trailing",
    f"sha256 {DIGEST} bytes -1 lines 7",
    "platform roles: app_owner,reader",
    f"refused: lock_not_held|app_role|x|y|{SECRET}",
    f"refused: Lock|app_role||{SECRET}",
    f"refused: code|{SECRET} has space||obj",
]


def test_only_lines_that_match_a_template_print_parsed_and_in_order(fake) -> None:
    state, config, client = _ready(fake)
    state.job_logs = LOG_LINES
    receipts = jobs.compile_receipts("fixture", LIST_LIVE_RECEIPTS)

    result = _run_job(client, config, receipts=receipts)

    assert result["outcome"] == "succeeded"
    assert result["log"]["lines"] == len(LOG_LINES)
    assert result["log"]["receipts"] == [
        {"template": "platform roles: none", "fields": {}},
        {"template": "platform roles: {roles:role_list}", "fields": {"roles": ["app_owner", "reader-2"]}},
        {"template": LIST_LIVE_RECEIPTS[2], "fields": {"sha256": DIGEST, "bytes": 1204, "lines": 7}},
        {"template": LIST_LIVE_RECEIPTS[3], "fields": {"code": "lock_not_held", "principal": "app_role", "role": "", "object": "maintained.analysed"}},
        {"template": LIST_LIVE_RECEIPTS[3], "fields": {"code": "writer_owns_object", "principal": "app_role", "role": "app_role", "object": '"Odd Name"'}},
        {"template": LIST_LIVE_RECEIPTS[3], "fields": {"code": "grant_scope", "principal": "", "role": "", "object": "f(integer, text)"}},
    ]
    printed = json.dumps(result)
    assert SECRET not in printed
    assert "Traceback" not in printed and "not exported" not in printed and "trailing" not in printed


def test_a_job_without_templates_prints_no_lines(fake) -> None:
    state, config, client = _ready(fake)
    state.job_logs = LOG_LINES

    result = _run_job(client, config)

    assert result["log"]["receipts"] == []
    assert DIGEST not in json.dumps(result)


def test_receipts_are_read_across_log_pages_in_order(fake) -> None:
    state, config, client = _ready(fake)
    state.job_logs = [f"sha256 {DIGEST} bytes {n} lines 1" for n in range(4)]
    state.log_pages = 2
    receipts = jobs.compile_receipts("fixture", LIST_LIVE_RECEIPTS)

    result = _run_job(client, config, receipts=receipts)

    assert sorted(receipt["fields"]["bytes"] for receipt in result["log"]["receipts"]) == [0, 1, 2, 3]


def test_receipts_read_before_an_unreadable_page_are_kept(fake) -> None:
    state, config, client = _ready(fake)
    # The fake's two pages take alternate lines: page one is lines 0 and 2.
    state.job_logs = [f"sha256 {DIGEST} bytes 1 lines 1", "x", "y", f"sha256 {DIGEST} bytes 3 lines 1"]
    state.log_pages = 2
    pages = [0]

    def second_page_unavailable(method, path, sent):
        # Every read's second page fails, so no read is ever whole.
        if method == "GET" and path.startswith("/v1/logs?"):
            pages[0] += 1
            if pages[0] % 2 == 0:
                return 503, {}
        return sent

    _rewrite(state, second_page_unavailable)
    receipts = jobs.compile_receipts("fixture", LIST_LIVE_RECEIPTS)

    result = _run_job(client, config, receipts=receipts)

    assert result["outcome"] == "succeeded"
    assert result["log"]["unavailable"] == {"http_status": 503}
    assert [receipt["fields"]["bytes"] for receipt in result["log"]["receipts_before"]] == [1]


def test_a_message_with_a_trailing_newline_still_matches_and_an_embedded_one_does_not(fake) -> None:
    state, config, client = _ready(fake)
    state.job_logs = ["platform roles: none\n", "platform roles: none\nplatform roles: x"]
    receipts = jobs.compile_receipts("fixture", LIST_LIVE_RECEIPTS)

    result = _run_job(client, config, receipts=receipts)

    assert result["log"]["receipts"] == [{"template": "platform roles: none", "fields": {}}]


def test_the_job_result_says_render_exposes_no_exit_code(fake) -> None:
    state, config, client = _ready(fake)

    result = _run_job(client, config)

    assert result["exit_code"] is None

# naapp#80 review round 1: the tip is read from the remote in one step; the
# suspended rollback decides only on a bound read of the created deploy.


def test_the_branch_tip_is_read_from_the_remote_without_any_local_repository(history, tmp_path, monkeypatch) -> None:
    state, config, client, work, live, approved, tip = history
    outside = tmp_path / "not-a-repository"
    outside.mkdir()
    monkeypatch.chdir(outside)

    assert render.read_branch_tip(config) == tip


def test_the_branch_tip_is_exactly_the_configured_ref_not_one_ending_like_it(history, tmp_path) -> None:
    state, config, client, work, live, approved, tip = history
    _git(work, "push", "origin", f"{live}:refs/heads/other/refs/heads/main")

    assert render.read_branch_tip(config) == tip


def test_an_unreadable_branch_fails_closed(history, tmp_path) -> None:
    state, config, client, work, live, approved, tip = history
    with pytest.raises(OpsError, match="failed to read"):
        render.read_branch_tip(replace(config, branch="absent"))


def _ack(state: FakeRender, rewrite_ack) -> None:
    def rewrite(method, path, sent):
        status, payload = sent
        if method == "POST" and path.endswith("/rollback") and status == 201:
            return status, rewrite_ack(dict(payload))
        return sent

    _rewrite(state, rewrite)


def test_an_acknowledgement_with_only_the_id_is_followed_by_reads(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)
    _ack(state, lambda ack: {"id": ack["id"]})

    result = _rollback_suspended(client, config)

    assert result["outcome"] == "rolled_back"
    assert result["rollback_deploy"]["commit"] == EARLIER_COMMIT


def test_a_read_showing_another_commit_live_is_a_mismatch_despite_the_acknowledgement(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)

    def other_live(method, path, sent):
        if method == "GET" and path.endswith("/deploys/dep-new0001"):
            return 200, {"id": "dep-new0001", "status": "live", "commit": {"id": "f" * 40}}
        return sent

    _rewrite(state, other_live)

    result = _rollback_suspended(client, config)

    assert result["outcome"] == "rollback_mismatch"
    assert ops_cli.exit_status(result) == 3


def test_a_live_read_without_a_commit_stays_unconfirmed(fake) -> None:
    state, config, client = _ready(fake)
    _suspended(state)

    def no_commit(method, path, sent):
        if method == "GET" and path.endswith("/deploys/dep-new0001"):
            return 200, {"id": "dep-new0001", "status": "live"}
        return sent

    _rewrite(state, no_commit)

    result = _rollback_suspended(client, config, timeout_seconds=0.2, interval_seconds=0.05)

    assert result["outcome"] == "rollback_unconfirmed"
    assert sum(1 for path, _ in state.posts() if path.endswith("/rollback")) == 1


# naapp#81 review round 1: an entry may declare which receipts complete its result,
# and prod-job keeps reading the log until one appears.

DIGEST_LINE = f"sha256 {DIGEST} bytes 1204 lines 7"


def test_an_entry_may_declare_which_receipts_complete_it(tmp_path: Path) -> None:
    path = _jobs(tmp_path, {"fixture": {
        "argv": HELP_ARGV, "receipts": LIST_LIVE_RECEIPTS, "completes": LIST_LIVE_RECEIPTS[2:],
    }})

    job = JobAllowlist.load(path).job("fixture", {})

    assert job.completes == tuple(LIST_LIVE_RECEIPTS[2:])


@pytest.mark.parametrize(
    "entry",
    [
        {"argv": HELP_ARGV, "receipts": LIST_LIVE_RECEIPTS[:1], "completes": ["not a listed template"]},
        {"argv": HELP_ARGV, "receipts": LIST_LIVE_RECEIPTS, "completes": "x"},
        {"argv": HELP_ARGV, "completes": []},
    ],
    ids=["not-a-receipt", "not-a-list", "without-receipts"],
)
def test_completing_receipts_must_be_listed_receipts(tmp_path: Path, entry) -> None:
    with pytest.raises(OpsError, match="one-off job"):
        JobAllowlist.load(_jobs(tmp_path, {"fixture": entry}))


def _completing(receipts=LIST_LIVE_RECEIPTS, completes=LIST_LIVE_RECEIPTS[2:]):
    return jobs.ListedJob(HELP_ARGV, jobs.compile_receipts("fixture", receipts), tuple(completes))


def _log_grows(state: FakeRender, reads_before_rest: int, first: list[str], rest: list[str]) -> None:
    """The log Render serves: ``first`` alone for the first reads, then ``first + rest``."""
    reads = [0]

    def rewrite(method, path, sent):
        if method == "GET" and path.startswith("/v1/logs?"):
            reads[0] += 1
            lines = first if reads[0] <= reads_before_rest else first + rest
            return 200, {
                "hasMore": False, "nextStartTime": None, "nextEndTime": None,
                "logs": [{"id": f"l{n}", "message": line, "timestamp": "2026-11-28T10:00:01Z", "labels": []}
                         for n, line in enumerate(lines)],
            }
        return sent

    _rewrite(state, rewrite)


def test_prod_job_keeps_reading_until_a_completing_receipt_appears(fake) -> None:
    state, config, client = _ready(fake)
    _log_grows(state, 1, ["platform roles: none"], [DIGEST_LINE])

    result = jobs.run_job(client, config, _completing(), timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "succeeded"
    assert [receipt["template"] for receipt in result["log"]["receipts"]] == LIST_LIVE_RECEIPTS[:1] + LIST_LIVE_RECEIPTS[2:3]


def test_a_refusal_line_completes_the_result(fake) -> None:
    state, config, client = _ready(fake)
    state.job_statuses = ["pending", "running", "failed"]
    _log_grows(state, 2, ["platform roles: none"], ["refused: lock_not_held|app_role||maintained.analysed"])

    result = jobs.run_job(client, config, _completing(), timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "failed"
    assert result["log"]["receipts"][-1]["fields"]["code"] == "lock_not_held"


def test_a_platform_roles_line_alone_never_completes(fake) -> None:
    state, config, client = _ready(fake)
    _log_grows(state, 10_000, ["platform roles: none"], [])

    result = jobs.run_job(client, config, _completing(), timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "receipts_incomplete"
    assert result["job"]["status"] == "succeeded"
    assert [receipt["template"] for receipt in result["log"]["receipts"]] == LIST_LIVE_RECEIPTS[:1]
    assert ops_cli.exit_status(result) == 3


def test_an_entry_without_completing_receipts_stops_at_the_first_lines(fake) -> None:
    state, config, client = _ready(fake)
    _log_grows(state, 1, ["platform roles: none"], [DIGEST_LINE])

    result = jobs.run_job(client, config, _completing(completes=()), timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "succeeded"
    assert [receipt["template"] for receipt in result["log"]["receipts"]] == LIST_LIVE_RECEIPTS[:1]


# naapp#81 review round 2: a transient unreadable log read stays inside the budget.


def _log_sequence(state: FakeRender, answers: list) -> None:
    """Each log read gets the next answer: a list of lines, or an HTTP status."""
    reads = [0]

    def rewrite(method, path, sent):
        if method == "GET" and path.startswith("/v1/logs?"):
            answer = answers[min(reads[0], len(answers) - 1)]
            reads[0] += 1
            if isinstance(answer, int):
                return answer, {}
            return 200, {
                "hasMore": False, "nextStartTime": None, "nextEndTime": None,
                "logs": [{"id": f"l{n}", "message": line, "timestamp": "2026-11-28T10:00:01Z", "labels": []}
                         for n, line in enumerate(answer)],
            }
        return sent

    _rewrite(state, rewrite)


def test_a_transient_log_read_failure_is_retried_and_completes(fake) -> None:
    state, config, client = _ready(fake)
    _log_sequence(state, [["platform roles: none"], 503, ["platform roles: none", DIGEST_LINE]])

    result = jobs.run_job(client, config, _completing(), timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "succeeded"
    assert [receipt["template"] for receipt in result["log"]["receipts"]] == [
        LIST_LIVE_RECEIPTS[0], LIST_LIVE_RECEIPTS[2],
    ]
    assert _creates(state) == 1


def test_an_unreadable_last_read_keeps_the_earlier_receipts(fake) -> None:
    state, config, client = _ready(fake)
    _log_sequence(state, [["platform roles: none"], 503])

    result = jobs.run_job(client, config, _completing(), timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "receipts_incomplete"
    assert [receipt["template"] for receipt in result["log"]["receipts"]] == [LIST_LIVE_RECEIPTS[0]]
    assert result["log"]["last_read"] == {"unavailable": {"http_status": 503}}


# aweb-aebu: receipts parsed from a later read's readable prefix are kept.


def _log_reads(state: FakeRender, answers: list) -> None:
    """Each log read gets the next answer: a list of lines (one whole page), an HTTP
    status, or ("partial", lines): a first page of ``lines`` that says more follows,
    whose next page answers 503."""
    reads = [0]
    next_start = "2026-11-28T10:00:05Z"

    def page(lines, more):
        return 200, {
            "hasMore": more,
            "nextStartTime": next_start if more else None,
            "nextEndTime": "2026-11-28T11:00:00Z" if more else None,
            "logs": [{"id": f"l{n}", "message": line, "timestamp": "2026-11-28T10:00:01Z", "labels": []}
                     for n, line in enumerate(lines)],
        }

    def rewrite(method, path, sent):
        if not (method == "GET" and path.startswith("/v1/logs?")):
            return sent
        if parse_qs(urlsplit(path).query)["startTime"] == [next_start]:
            return 503, {}
        answer = answers[min(reads[0], len(answers) - 1)]
        reads[0] += 1
        if isinstance(answer, int):
            return answer, {}
        if isinstance(answer, tuple):
            return page(answer[1], True)
        return page(answer, False)

    _rewrite(state, rewrite)


def test_a_completing_receipt_from_a_later_partial_read_completes_the_result(fake) -> None:
    state, config, client = _ready(fake)
    _log_reads(state, [["platform roles: none"], ("partial", ["platform roles: none", DIGEST_LINE]), 503])

    result = jobs.run_job(client, config, _completing(), timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "succeeded"
    assert result["log"]["partial"] is True
    assert result["log"]["last_read"] == {"unavailable": {"http_status": 503}}
    assert [r["template"] for r in result["log"]["prefix_receipts"]] == [
        LIST_LIVE_RECEIPTS[0], LIST_LIVE_RECEIPTS[2],
    ]
    assert _creates(state) == 1


def test_a_later_partial_read_without_a_completing_receipt_keeps_both_reads(fake) -> None:
    state, config, client = _ready(fake)
    _log_reads(state, [["platform roles: none"], ("partial", ["platform roles: app_owner"]), 503])

    result = jobs.run_job(client, config, _completing(), timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "receipts_incomplete"
    assert [r["template"] for r in result["log"]["receipts"]] == [LIST_LIVE_RECEIPTS[0]]
    assert [r["fields"] for r in result["log"]["prefix_receipts"]] == [{"roles": ["app_owner"]}]


def test_a_whole_read_is_not_marked_partial(fake) -> None:
    state, config, client = _ready(fake)
    _log_reads(state, [["platform roles: none", DIGEST_LINE]])

    result = jobs.run_job(client, config, _completing(), timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "succeeded"
    assert result["log"].get("partial", False) is False


def test_a_prefix_survives_later_failed_reads_with_no_whole_read(fake) -> None:
    state, config, client = _ready(fake)
    _log_reads(state, [("partial", ["platform roles: app_owner"]), 503])

    result = jobs.run_job(client, config, _completing(), timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "receipts_incomplete"
    assert [r["fields"] for r in result["log"]["prefix_receipts"]] == [{"roles": ["app_owner"]}]
    assert result["log"]["unavailable"] == {"http_status": 503}


def test_a_prefix_survives_later_whole_reads_without_receipts(fake) -> None:
    state, config, client = _ready(fake)
    _log_reads(state, [("partial", ["platform roles: app_owner"]), []])

    result = jobs.run_job(client, config, _completing(), timeout_seconds=10, interval_seconds=0)

    assert result["outcome"] == "receipts_incomplete"
    assert [r["fields"] for r in result["log"]["prefix_receipts"]] == [{"roles": ["app_owner"]}]
    assert result["log"]["receipts"] == []
    assert "last_read" not in result["log"]
