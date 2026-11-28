"""Production operations for a naapp hosted on Render, pinned by its ops manifest.

Every command first checks the live Render service against the app's
``ops/render-production.json`` and fails closed on any difference. Deploys ship
one exact commit that is the tip of the configured remote branch. Rollback
redeploys an earlier deploy's artifact through Render's rollback; it never
rebuilds an old commit, which would build under the service's current settings.

Standard library only. Nothing here is imported by a naapp at runtime.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, fields
from datetime import UTC, datetime, timedelta
from http.client import HTTPException
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

API_BASE = "https://api.render.com/v1"
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
DEPLOY_RE = re.compile(r"^dep-[a-z0-9]+$")
SERVICE_RE = re.compile(r"^srv-[a-z0-9]+$")
IN_PROGRESS_STATUSES = {
    "created",
    "queued",
    "build_in_progress",
    "update_in_progress",
    "pre_deploy_in_progress",
}
FAILURE_STATUSES = {"build_failed", "update_failed", "pre_deploy_failed", "canceled"}
TERMINAL_STATUSES = {"live", "deactivated", *FAILURE_STATUSES}
KNOWN_STATUSES = {*IN_PROGRESS_STATUSES, *TERMINAL_STATUSES}
ROLLBACK_ARTIFACT_STATUSES = {"live", "deactivated"}
SUSPENDED_STATES = {"suspended", "not_suspended"}
JOB_RE = re.compile(r"^job-[0-9a-z]{20}$")
JOB_TERMINAL_STATUSES = {"succeeded", "failed", "canceled"}
JOB_STATUSES = {"pending", "running", *JOB_TERMINAL_STATUSES}
# Render indexes a job's log after the job ends; an empty first read is retried.
JOB_LOG_ATTEMPTS = 6
JOB_LOG_MAX_PAGES = 50
HEALTH_TIMEOUT_SECONDS = 20.0
# The deploy check names itself: Cloudflare on a public zone refuses Python's default
# User-Agent with its browser-signature 403, which would hide a healthy service and
# make a real outage look the same.
HEALTH_USER_AGENT = "aweb-naapp-deploy-check/1.0"
# Git variables that would point git at a repository other than the one named.
GIT_REPOSITORY_ENV = frozenset(
    {"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR"}
)


class OpsError(RuntimeError):
    pass


class RenderAnswerLost(OpsError):
    """The Render API gave no usable answer: a timeout, a refused or dropped
    connection, or a body that is not JSON."""

    def __init__(self, method: str, path: str, error: str) -> None:
        super().__init__(f"Render API {method} {path} failed: {error}")
        self.error = error


class RenderAPIError(OpsError):
    """The Render API answered with an HTTP error status. Its body is never kept:
    an error text can echo a request or a credential."""

    def __init__(self, method: str, path: str, status: int) -> None:
        super().__init__(f"Render API {method} {path} failed with HTTP {status}")
        self.status = status


def _relative_inside_repository(value: str, *, allow_root: bool) -> bool:
    if value in {"", "."}:
        return allow_root
    path = PurePosixPath(value)
    return not path.is_absolute() and ".." not in path.parts


@dataclass(frozen=True)
class ProductionConfig:
    service_id: str
    service_name: str
    region: str
    repo: str
    branch: str
    root_dir: str
    dockerfile_path: str
    docker_context: str
    origin_url: str
    public_url: str
    health_path: str

    @classmethod
    def load(cls, path: Path) -> ProductionConfig:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OpsError(f"invalid production config: {path}") from exc
        expected = {item.name for item in fields(cls)}
        if not isinstance(raw, dict) or set(raw) != expected:
            raise OpsError(f"production config must have exactly the fields {sorted(expected)}")
        if not all(isinstance(value, str) for value in raw.values()):
            raise OpsError("production config values must be strings")
        config = cls(**raw)
        if not SERVICE_RE.fullmatch(config.service_id):
            raise OpsError("production config has an invalid Render service ID")
        if not config.origin_url.startswith("https://") or not config.public_url.startswith(
            "https://"
        ):
            raise OpsError("production URLs must use https")
        if not config.health_path.startswith("/"):
            raise OpsError("health_path must be absolute")
        if not _relative_inside_repository(config.root_dir, allow_root=True):
            raise OpsError("root_dir must be the repository root or a relative path inside it")
        if not _relative_inside_repository(config.dockerfile_path, allow_root=False):
            raise OpsError("dockerfile_path must be a relative path inside the repository")
        if not _relative_inside_repository(config.docker_context, allow_root=True):
            raise OpsError("docker_context must be a relative path inside the repository")
        return config


def load_api_key(path: Path) -> str:
    try:
        if path.is_symlink():
            raise OpsError("Render env file must not be a symlink")
        mode = path.stat().st_mode & 0o777
    except FileNotFoundError as exc:
        raise OpsError(f"Render env file not found: {path}") from exc
    if mode & 0o077:
        raise OpsError(f"Render env file must not be group/world accessible (mode {mode:03o})")
    values = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip().removeprefix("export ").strip()
        if line.startswith("RENDER_API_KEY="):
            values.append(line.split("=", 1)[1].strip().strip("'\""))
    if len(values) != 1 or not values[0]:
        raise OpsError("Render env file must contain exactly one nonempty RENDER_API_KEY")
    return values[0]


class RenderClient:
    def __init__(self, api_key: str, *, base_url: str = API_BASE, timeout: float = 30.0) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout

    def request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        request = Request(
            f"{self._base_url}{path}",
            method=method,
            data=data,
            headers={
                "Authorization": f"Bearer {self._api_key}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )
        try:
            with urlopen(request, timeout=self._timeout) as response:
                body = response.read()
        except HTTPError as exc:
            exc.close()
            raise RenderAPIError(method, path, exc.code) from exc
        except (URLError, OSError, HTTPException) as exc:
            raise RenderAnswerLost(method, path, type(exc).__name__) from exc
        # Suspend and resume answer 202 with no body.
        if not body.strip():
            return None
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RenderAnswerLost(method, path, type(exc).__name__) from exc

    def service(self, service_id: str) -> dict[str, Any]:
        return _unwrap(self.request("GET", f"/services/{service_id}"), "service")

    def deploys(self, service_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        response = self.request("GET", f"/services/{service_id}/deploys?limit={limit}")
        return [_unwrap(item, "deploy") for item in response]

    def deploy_by_id(self, service_id: str, deploy_id: str) -> dict[str, Any]:
        return _unwrap(self.request("GET", f"/services/{service_id}/deploys/{deploy_id}"), "deploy")

    def deploy_commit(self, service_id: str, commit: str) -> dict[str, Any]:
        return _unwrap(
            self.request(
                "POST",
                f"/services/{service_id}/deploys",
                {"clearCache": "clear", "commitId": commit},
            ),
            "deploy",
        )

    def rollback(self, service_id: str, deploy_id: str) -> dict[str, Any]:
        return _unwrap(
            self.request("POST", f"/services/{service_id}/rollback", {"deployId": deploy_id}),
            "deploy",
        )

    def suspend(self, service_id: str) -> None:
        self.request("POST", f"/services/{service_id}/suspend")

    def resume(self, service_id: str) -> None:
        self.request("POST", f"/services/{service_id}/resume")

    def create_job(self, service_id: str, start_command: str) -> dict[str, Any]:
        return self.request("POST", f"/services/{service_id}/jobs", {"startCommand": start_command})

    def job(self, service_id: str, job_id: str) -> dict[str, Any]:
        return self.request("GET", f"/services/{service_id}/jobs/{job_id}")

    def cancel_job(self, service_id: str, job_id: str) -> dict[str, Any]:
        return self.request("POST", f"/services/{service_id}/jobs/{job_id}/cancel")

    def logs(self, owner_id: str, resource: str, *, start_time: str, end_time: str) -> dict[str, Any]:
        query = urlencode(
            {
                "ownerId": owner_id,
                "resource": resource,
                "startTime": start_time,
                "endTime": end_time,
                "direction": "forward",
                "limit": 100,
            }
        )
        return self.request("GET", f"/logs?{query}")


def _unwrap(value: Any, key: str) -> Any:
    if isinstance(value, dict) and key in value:
        return value[key]
    return value


def deploy_commit(deploy: dict[str, Any]) -> str:
    commit = deploy.get("commit") or {}
    return str(commit.get("id") or deploy.get("commitId") or "")


def safe_deploy(deploy: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": deploy.get("id"),
        "status": deploy.get("status"),
        "commit": deploy_commit(deploy),
        "created_at": deploy.get("createdAt"),
        "finished_at": deploy.get("finishedAt"),
    }


_ABSENT = object()


def validate_service(
    service: dict[str, Any], config: ProductionConfig, *, suspended: str | None = "not_suspended"
) -> None:
    """Fail closed unless the service is the pinned one; ``suspended=None`` accepts either state."""
    details = service.get("serviceDetails") or {}
    docker = details.get("envSpecificDetails") or {}
    # An absent rootDir and an empty one both mean the repository root; null does not.
    root_dir = service.get("rootDir", _ABSENT)
    observed = {
        "id": service.get("id"),
        "name": service.get("name"),
        "region": details.get("region"),
        "repo": service.get("repo"),
        "branch": service.get("branch"),
        "rootDir": "" if root_dir is _ABSENT else root_dir,
        "dockerfilePath": docker.get("dockerfilePath"),
        "dockerContext": docker.get("dockerContext"),
        "url": details.get("url"),
        "suspended": service.get("suspended"),
        "autoDeploy": service.get("autoDeploy"),
    }
    expected = {
        "id": config.service_id,
        "name": config.service_name,
        "region": config.region,
        "repo": config.repo,
        "branch": config.branch,
        "rootDir": config.root_dir,
        "dockerfilePath": config.dockerfile_path,
        "dockerContext": config.docker_context,
        "url": config.origin_url,
        "suspended": "not_suspended",
        "autoDeploy": "no",
    }
    if suspended is None:
        if observed["suspended"] not in SUSPENDED_STATES:
            raise OpsError(f"Render service has an unknown suspended state {observed['suspended']!r}")
        del expected["suspended"]
    else:
        expected["suspended"] = suspended
    mismatches = [
        f"{key} (observed {observed[key]!r}, expected {expected[key]!r})"
        for key in expected
        if observed[key] != expected[key]
    ]
    if mismatches:
        raise OpsError("Render service does not match production config: " + "; ".join(mismatches))


def require_commit(value: str, field: str = "commit") -> str:
    if not COMMIT_RE.fullmatch(value):
        raise OpsError(f"{field} must be a full lowercase 40-character Git SHA")
    return value


def require_deploy_id(value: str, field: str = "deploy ID") -> str:
    if not DEPLOY_RE.fullmatch(value):
        raise OpsError(f"{field} is invalid: Render deploy IDs look like dep-...")
    return value


def canonical_git_repo(value: str) -> str:
    normalized = value.strip()
    if normalized.startswith("git@github.com:"):
        normalized = f"github.com/{normalized.removeprefix('git@github.com:')}"
    elif "://" in normalized:
        normalized = normalized.split("://", 1)[1]
    if normalized.startswith("ssh.github.com:443/"):
        normalized = "github.com/" + normalized.removeprefix("ssh.github.com:443/")
    if normalized.startswith("git@github.com/"):
        normalized = "github.com/" + normalized.removeprefix("git@github.com/")
    return normalized.removesuffix(".git").rstrip("/")


def _run_git(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
    """Run git against the repository named in args, never an inherited Git context."""
    env = {key: value for key, value in os.environ.items() if key not in GIT_REPOSITORY_ENV}
    return subprocess.run(["git", *args], env=env, **kwargs)


def _git_ok(repo_root: Path, *args: str) -> bool:
    return (
        _run_git(
            ["-C", str(repo_root), *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ).returncode
        == 0
    )


def _fetched_tip(repo_root: Path, url: str, branch: str, *, which: str) -> str:
    """``branch`` of ``url`` as the remote has it now, with its history fetched."""
    remote_ref = f"refs/heads/{branch}"
    try:
        _run_git(
            ["-C", str(repo_root), "fetch", "--quiet", "--no-tags", url, remote_ref],
            check=True,
            capture_output=True,
        )
        return _run_git(
            ["-C", str(repo_root), "rev-parse", "--verify", "FETCH_HEAD^{commit}"],
            check=True,
            text=True,
            capture_output=True,
        ).stdout.strip()
    except subprocess.CalledProcessError as exc:
        raise OpsError(f"failed to read {remote_ref} from the {which} remote") from exc


def _on_branch(repo_root: Path, commit: str, tip: str) -> bool:
    return _git_ok(repo_root, "merge-base", "--is-ancestor", commit, tip)


def verify_git_target(
    repo_root: Path,
    commit: str,
    *,
    expected_repo: str,
    branch: str,
    live_commit: str,
    from_repository: str | None = None,
) -> None:
    """Require ``commit`` to be on the configured branch, read from the remote
    itself now, and strictly ahead of the live commit: a deploy never moves
    production backwards, which is rollback's job, with a built artifact.

    A first deploy after the service moved repositories names the repository it
    moved from: the live commit must then be absent from the configured branch
    and on the previous repository's branch, the only case where the forward
    check does not apply."""
    require_commit(commit)
    require_commit(live_commit, "live commit")
    try:
        origin_url = _run_git(
            ["-C", str(repo_root), "remote", "get-url", "origin"],
            check=True,
            text=True,
            capture_output=True,
        ).stdout.strip()
    except subprocess.CalledProcessError as exc:
        raise OpsError("failed to read the local origin remote") from exc
    if canonical_git_repo(origin_url) != canonical_git_repo(expected_repo):
        raise OpsError("local origin remote is not the configured production repository")
    tip = _fetched_tip(repo_root, origin_url, branch, which="configured")
    if not _on_branch(repo_root, commit, tip):
        raise OpsError(f"approved target {commit} is not on {branch} of the configured repository")
    live_here = _on_branch(repo_root, live_commit, tip)
    if from_repository is not None:
        if live_here:
            raise OpsError(
                f"live commit {live_commit} is in the configured repository: nothing moved"
            )
        previous_tip = _fetched_tip(repo_root, from_repository, branch, which="previous")
        if not _on_branch(repo_root, live_commit, previous_tip):
            raise OpsError(
                f"live commit {live_commit} is not on {branch} of the previous repository"
            )
        return
    if not live_here:
        raise OpsError(
            f"live commit {live_commit} is not on {branch} of the configured repository; a first "
            "deploy after the service moved repositories names it with --from-repository"
        )
    if commit == live_commit or not _on_branch(repo_root, live_commit, commit):
        raise OpsError(f"approved target {commit} is not ahead of the live commit {live_commit}")


def current_live(deploys: list[dict[str, Any]]) -> dict[str, Any]:
    unknown = [deploy for deploy in deploys if deploy.get("status") not in KNOWN_STATUSES]
    if unknown:
        raise OpsError(
            f"refusing unknown Render deploy state {unknown[0].get('status')!r}: "
            f"{unknown[0].get('id')}"
        )
    active = [deploy for deploy in deploys if deploy.get("status") in IN_PROGRESS_STATUSES]
    if active:
        raise OpsError(f"another deploy is active: {active[0].get('id')}")
    live = [deploy for deploy in deploys if deploy.get("status") == "live"]
    if len(live) != 1:
        raise OpsError(f"expected exactly one live deploy, found {len(live)}")
    return live[0]


def require_deploy(deploy: dict[str, Any], *, deploy_id: str, commit: str) -> None:
    if deploy.get("id") != deploy_id or deploy_commit(deploy) != commit:
        raise OpsError("deploy ID/commit does not match the approved artifact")


def require_rollback_artifact(deploy: dict[str, Any], *, deploy_id: str, commit: str) -> None:
    require_deploy(deploy, deploy_id=deploy_id, commit=commit)
    if deploy.get("status") not in ROLLBACK_ARTIFACT_STATUSES:
        raise OpsError(f"rollback artifact is not known-good: {deploy.get('status')}")


def wait_for_deploy(
    client: RenderClient,
    config: ProductionConfig,
    deploy_id: str,
    expected_commit: str,
    *,
    timeout_seconds: float = 900,
    interval_seconds: float = 10.0,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        deploy = client.deploy_by_id(config.service_id, deploy_id)
        if deploy_commit(deploy) != expected_commit:
            raise OpsError("Render deploy commit changed while waiting")
        status = str(deploy.get("status") or "")
        if status == "live":
            return deploy
        if status in FAILURE_STATUSES or status == "deactivated":
            raise OpsError(f"Render deploy entered failure state: {status}")
        if status not in IN_PROGRESS_STATUSES:
            raise OpsError(f"Render deploy entered unknown state: {status!r}")
        sleep(interval_seconds)
    raise OpsError(f"timed out waiting for Render deploy {deploy_id}")


def check_health(config: ProductionConfig) -> dict[str, int]:
    """GET the health path on the service's origin and public URLs; each must answer 200."""
    results: dict[str, int] = {}
    for url in _service_urls(config):
        answer = probe(url)
        status = answer["status"]
        if status is None:
            raise OpsError(f"health request to {url} failed: {answer['error']}")
        if status != 200:
            raise OpsError(f"health at {url} answered HTTP {status}")
        results[url] = status
    return results


def confirm_repository_change(from_repository: str | None, confirm_from_repository: str) -> None:
    """A deploy across a repository move repeats the previous repository to confirm it."""
    named = canonical_git_repo(from_repository) if from_repository else ""
    confirmed = canonical_git_repo(confirm_from_repository) if confirm_from_repository else ""
    if named != confirmed:
        raise OpsError(
            "repository move refused: the previous repository confirmation does not match"
        )


def confirm_apply(config: ProductionConfig, *, apply: bool, confirm_service_id: str) -> None:
    if not apply:
        raise OpsError("mutation refused: pass --apply (the Makefile requires APPLY=1)")
    if confirm_service_id != config.service_id:
        raise OpsError("mutation refused: exact service-ID confirmation does not match")


def status(client: RenderClient, config: ProductionConfig) -> dict[str, Any]:
    service = client.service(config.service_id)
    validate_service(service, config)
    live = current_live(client.deploys(config.service_id))
    return {
        "service": {
            "id": service.get("id"),
            "name": service.get("name"),
            "origin_url": config.origin_url,
            "public_url": config.public_url,
        },
        "live_deploy": safe_deploy(live),
    }


def deploy(
    client: RenderClient,
    config: ProductionConfig,
    *,
    commit: str,
    rollback_deploy_id: str,
    rollback_commit: str,
    repo_root: Path,
    from_repository: str | None = None,
    timeout_seconds: float = 900,
    interval_seconds: float = 10.0,
) -> dict[str, Any]:
    """Deploy ``commit``; ``rollback_commit`` is the live commit it moves forward from."""
    require_commit(commit)
    require_commit(rollback_commit, "rollback commit")
    require_deploy_id(rollback_deploy_id, "rollback deploy ID")
    validate_service(client.service(config.service_id), config)
    live = current_live(client.deploys(config.service_id))
    require_rollback_artifact(live, deploy_id=rollback_deploy_id, commit=rollback_commit)
    # The rollback artifact is the live deploy, so its commit is the one to move forward from.
    verify_git_target(
        repo_root,
        commit,
        expected_repo=config.repo,
        branch=config.branch,
        live_commit=rollback_commit,
        from_repository=from_repository,
    )
    created = client.deploy_commit(config.service_id, commit)
    deploy_id = require_deploy_id(str(created.get("id") or ""), "created deploy ID")
    if deploy_commit(created) != commit:
        raise OpsError("Render created a deploy for the wrong commit")
    finished = wait_for_deploy(
        client, config, deploy_id, commit,
        timeout_seconds=timeout_seconds, interval_seconds=interval_seconds,
    )
    require_deploy(current_live(client.deploys(config.service_id)), deploy_id=deploy_id, commit=commit)
    return {"deploy": safe_deploy(finished), "rollback": safe_deploy(live), "health": check_health(config)}


def wait(
    client: RenderClient,
    config: ProductionConfig,
    *,
    deploy_id: str,
    commit: str,
    timeout_seconds: float = 900,
    interval_seconds: float = 10.0,
) -> dict[str, Any]:
    require_deploy_id(deploy_id)
    require_commit(commit)
    validate_service(client.service(config.service_id), config)
    finished = wait_for_deploy(
        client, config, deploy_id, commit,
        timeout_seconds=timeout_seconds, interval_seconds=interval_seconds,
    )
    return {"deploy": safe_deploy(finished)}


def verify(client: RenderClient, config: ProductionConfig, *, deploy_id: str, commit: str) -> dict[str, Any]:
    require_deploy_id(deploy_id)
    require_commit(commit)
    validate_service(client.service(config.service_id), config)
    artifact = client.deploy_by_id(config.service_id, deploy_id)
    require_deploy(artifact, deploy_id=deploy_id, commit=commit)
    require_deploy(current_live(client.deploys(config.service_id)), deploy_id=deploy_id, commit=commit)
    return {"deploy": safe_deploy(artifact), "health": check_health(config)}


def rollback(
    client: RenderClient,
    config: ProductionConfig,
    *,
    rollback_deploy_id: str,
    rollback_commit: str,
    current_deploy_id: str,
    current_commit: str,
    timeout_seconds: float = 900,
    interval_seconds: float = 10.0,
) -> dict[str, Any]:
    """Redeploy an earlier deploy's built artifact. There is deliberately no path that
    deploys a commit here: a commit deploy rebuilds under the current service settings."""
    require_deploy_id(rollback_deploy_id, "rollback deploy ID")
    require_commit(rollback_commit, "rollback commit")
    require_deploy_id(current_deploy_id, "current live deploy ID")
    require_commit(current_commit, "current live commit")
    if current_deploy_id == rollback_deploy_id:
        raise OpsError("current live deploy and rollback artifact must be different")
    validate_service(client.service(config.service_id), config)
    live = current_live(client.deploys(config.service_id))
    require_deploy(live, deploy_id=current_deploy_id, commit=current_commit)
    artifact = client.deploy_by_id(config.service_id, rollback_deploy_id)
    require_rollback_artifact(artifact, deploy_id=rollback_deploy_id, commit=rollback_commit)
    created = client.rollback(config.service_id, rollback_deploy_id)
    created_id = require_deploy_id(str(created.get("id") or ""), "created rollback deploy ID")
    if deploy_commit(created) != rollback_commit:
        raise OpsError("Render created a rollback for the wrong commit")
    finished = wait_for_deploy(
        client, config, created_id, rollback_commit,
        timeout_seconds=timeout_seconds, interval_seconds=interval_seconds,
    )
    require_deploy(
        current_live(client.deploys(config.service_id)), deploy_id=created_id, commit=rollback_commit
    )
    return {"rollback_deploy": safe_deploy(finished), "health": check_health(config)}


class _NoRedirect(HTTPRedirectHandler):
    """Surface a redirect as its own status: a pinned URL must answer directly."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_DIRECT = build_opener(_NoRedirect)


def probe(url: str) -> dict[str, Any]:
    """What ``url`` itself answers, without following redirects: its status,
    content type and, if JSON, its body."""
    request = Request(
        url, method="GET", headers={"Accept": "application/json", "User-Agent": HEALTH_USER_AGENT}
    )
    try:
        with _DIRECT.open(request, timeout=HEALTH_TIMEOUT_SECONDS) as response:
            status, headers, data = response.status, response.headers, response.read()
    except HTTPError as exc:
        with exc:
            status, headers, data = exc.code, exc.headers, exc.read()
    except (URLError, TimeoutError, OSError) as exc:
        return {"status": None, "content_type": "", "body": None, "error": type(exc).__name__}
    content_type = (headers.get("Content-Type") or "").split(";", 1)[0].strip()
    body = None
    if content_type == "application/json":
        try:
            body = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            body = None
    return {"status": status, "content_type": content_type, "body": body}


def app_identity(answer: dict[str, Any], config: ProductionConfig) -> dict[str, Any] | None:
    """The pinned service's identity in a /live answer, or None when the answer is not the app.

    A page Render serves in the app's place, whatever its status, carries no
    deployment naming the pinned service, so it is never taken for the app."""
    body = answer.get("body")
    if answer.get("status") != 200 or not isinstance(body, dict):
        return None
    deployment, build = body.get("deployment"), body.get("build")
    if not isinstance(deployment, dict) or not isinstance(build, dict):
        return None
    if deployment.get("service_id") != config.service_id or not isinstance(build.get("git_sha"), str):
        return None
    return {"status": 200, "service_id": config.service_id, "git_sha": build["git_sha"]}


def _service_urls(config: ProductionConfig) -> list[str]:
    bases = dict.fromkeys((config.origin_url, config.public_url))
    return [f"{base.rstrip('/')}{config.health_path}" for base in bases]


def _safe_service(service: dict[str, Any]) -> dict[str, Any]:
    return {"id": service.get("id"), "name": service.get("name"), "suspended": service.get("suspended")}


def _await_suspended_state(
    client: RenderClient,
    config: ProductionConfig,
    state: str,
    *,
    timeout_seconds: float,
    interval_seconds: float,
    sleep: Callable[[float], None],
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    while True:
        service = client.service(config.service_id)
        validate_service(service, config, suspended=None)
        if service.get("suspended") == state:
            return service
        if time.monotonic() >= deadline:
            raise OpsError(f"Render service did not read back {state!r} within {timeout_seconds}s")
        sleep(interval_seconds)


def suspend(
    client: RenderClient,
    config: ProductionConfig,
    *,
    timeout_seconds: float = 300,
    interval_seconds: float = 5.0,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Suspend the pinned service, read it back, and record what its URLs then serve."""
    validate_service(client.service(config.service_id), config)
    live = current_live(client.deploys(config.service_id))
    client.suspend(config.service_id)
    service = _await_suspended_state(
        client, config, "suspended",
        timeout_seconds=timeout_seconds, interval_seconds=interval_seconds, sleep=sleep,
    )
    while_suspended = {}
    for url in _service_urls(config):
        answer = probe(url)
        while_suspended[url] = {
            "status": answer["status"],
            "content_type": answer["content_type"],
            "serves_app": app_identity(answer, config) is not None,
        }
    return {
        "service": _safe_service(service),
        "live_deploy": safe_deploy(live),
        "while_suspended": while_suspended,
    }


def _resumed(
    client: RenderClient, config: ProductionConfig, commit: str
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]] | str:
    """The resumed service, its deploys and the app's answers, or what is not yet true."""
    service = client.service(config.service_id)
    validate_service(service, config, suspended=None)
    if service.get("suspended") != "not_suspended":
        return "Render service did not read back 'not_suspended'"
    deploys = client.deploys(config.service_id)
    try:
        live = current_live(deploys)
    except OpsError as exc:
        return str(exc)
    if deploy_commit(live) != commit:
        return (
            f"Render's live deploy {live.get('id')} is commit {deploy_commit(live)}, "
            f"expected {commit}"
        )
    app = {}
    for url in _service_urls(config):
        identity = app_identity(probe(url), config)
        if identity is None:
            return f"{url} does not serve the app"
        if identity["git_sha"] != commit:
            return f"{url} serves the app at git_sha {identity['git_sha']}, expected {commit}"
        app[url] = identity
    return service, deploys, app


def resume(
    client: RenderClient,
    config: ProductionConfig,
    *,
    commit: str,
    timeout_seconds: float = 900,
    interval_seconds: float = 10.0,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Resume the pinned service and wait until it serves the app at ``commit``.

    It records whether Render made a new deploy to resume, rather than assume
    either way."""
    require_commit(commit)
    validate_service(client.service(config.service_id), config, suspended="suspended")
    before = client.deploys(config.service_id)
    client.resume(config.service_id)
    deadline = time.monotonic() + timeout_seconds
    while True:
        outcome = _resumed(client, config, commit)
        if not isinstance(outcome, str):
            break
        if time.monotonic() >= deadline:
            raise OpsError(f"resume did not complete within {timeout_seconds}s: {outcome}")
        sleep(interval_seconds)
    service, deploys, app = outcome
    live = current_live(deploys)
    known = {deploy.get("id") for deploy in before}
    return {
        "service": _safe_service(service),
        **redeploy_observation(before, live),
        "live_deploy": safe_deploy(live),
        "new_deploys": [safe_deploy(deploy) for deploy in deploys if deploy.get("id") not in known],
        "app": app,
    }


def redeploy_observation(before: list[dict[str, Any]], live_after: dict[str, Any]) -> dict[str, Any]:
    """Whether resume changed the live deploy, judged by its ID alone.

    Without exactly one live deploy before, it is unknown, and says why."""
    try:
        live_before = current_live(before)
    except OpsError as exc:
        return {
            "live_deploy_before": None,
            "live_deploy_before_unavailable": str(exc),
            "redeployed": None,
        }
    return {
        "live_deploy_before": safe_deploy(live_before),
        "live_deploy_before_unavailable": None,
        "redeployed": live_before.get("id") != live_after.get("id"),
    }


def start_command(argv: list[str]) -> str:
    """The one string Render runs as a job's command; it splits back into ``argv``."""
    return shlex.join(argv)


def _safe_job(job: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": job.get("id"),
        "status": job.get("status"),
        "plan_id": job.get("planId"),
        "created_at": job.get("createdAt"),
        "started_at": job.get("startedAt"),
        "finished_at": job.get("finishedAt"),
    }


def _job_status(job: dict[str, Any]) -> str:
    status = str(job.get("status") or "")
    if status not in JOB_STATUSES:
        raise OpsError(f"refusing unknown one-off job status {status!r} of {job.get('id')}")
    return status


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def job_log_summary(
    client: RenderClient, owner_id: str, job_id: str, *, start_time: str
) -> dict[str, Any]:
    """How many lines the job logged, and when. A job inherits the service's
    environment, so its log text can carry a secret; the text is never kept."""
    timestamps: list[str] = []
    start, end = start_time, _iso(datetime.now(UTC) + timedelta(minutes=1))
    for _page in range(JOB_LOG_MAX_PAGES):
        page = client.logs(owner_id, job_id, start_time=start, end_time=end)
        timestamps.extend(str(entry.get("timestamp")) for entry in page.get("logs") or [])
        if not page.get("hasMore"):
            ordered = sorted(timestamps)
            return {
                "lines": len(ordered),
                "first_at": ordered[0] if ordered else None,
                "last_at": ordered[-1] if ordered else None,
            }
        start, end = page["nextStartTime"], page["nextEndTime"]
    raise OpsError(f"job log has more than {JOB_LOG_MAX_PAGES} pages")


def _api_failure(exc: RenderAPIError | RenderAnswerLost) -> dict[str, Any]:
    """What a failed Render API call can say safely: its status, or the transport error."""
    if isinstance(exc, RenderAPIError):
        return {"http_status": exc.status}
    return {"error": exc.error}


def _read_job(client: RenderClient, config: ProductionConfig, job_id: str) -> dict[str, Any] | None:
    """The job as Render shows it now, or None when this read failed and may be retried."""
    try:
        job = client.job(config.service_id, job_id)
    except (RenderAPIError, RenderAnswerLost):
        return None
    _job_status(job)
    return job


def run_job(
    client: RenderClient,
    config: ProductionConfig,
    argv: list[str],
    *,
    timeout_seconds: float = 600,
    interval_seconds: float = 10.0,
    cancel_timeout_seconds: float = 120,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Start a one-off job on the pinned service, follow it to a terminal status, and
    count its log.

    The job is created once and never retried: a duplicate job on the production
    service is worse than a stop. A create Render rejects (4xx) is
    ``refused_at_create``; one whose answer is lost (5xx, timeout, connection) is
    ``create_indeterminate``, and the operator lists the service's jobs before trying
    again. A failed status read is retried within the job's window.

    A job still pending or running at the timeout is canceled, so it cannot start
    later on its own, and read back until Render shows it terminal: the outcome is
    then ``pending_at_timeout``, ``running_at_timeout`` or, when no read ever
    showed its status, ``unobserved_at_timeout``. If no read shows it
    terminal within the cancellation budget, the outcome is ``cancel_unconfirmed``
    with the job's ID and last observed status. Otherwise the outcome is the job's
    terminal status. A log summary that cannot be read is reported unavailable;
    it never costs the job's result."""
    service = client.service(config.service_id)
    validate_service(service, config, suspended=None)
    owner_id = service.get("ownerId")
    if not isinstance(owner_id, str) or not owner_id:
        raise OpsError("Render service has no ownerId to read job logs with")
    command = start_command(argv)
    result: dict[str, Any] = {
        "argv": argv,
        "start_command": command,
        "service_suspended": service.get("suspended"),
    }
    log_start = _iso(datetime.now(UTC) - timedelta(minutes=1))
    try:
        created = client.create_job(config.service_id, command)
    except RenderAPIError as exc:
        if 400 <= exc.status < 500:
            return {
                **result,
                "outcome": "refused_at_create",
                "refusal": {"http_status": exc.status},
                "log": {"lines": 0, "first_at": None, "last_at": None},
            }
        return {**result, **_indeterminate_create(config, _api_failure(exc))}
    except RenderAnswerLost as exc:
        return {**result, **_indeterminate_create(config, _api_failure(exc))}
    job_id = str(created.get("id") or "")
    if not JOB_RE.fullmatch(job_id):
        return {**result, **_indeterminate_create(config, {"error": "invalid job ID in the answer"})}
    if created.get("startCommand") != command:
        raise OpsError(f"Render created job {job_id} for a different command; cancel it")
    # Render's create answer need not carry a status; until a read shows one, the
    # job's status is unobserved.
    job = created
    if job.get("status") is not None:
        _job_status(job)
    deadline = time.monotonic() + timeout_seconds
    cancel: dict[str, Any] | None = None
    while True:
        observed = _read_job(client, config, job_id)
        if observed is not None:
            job = observed
        status = str(job.get("status") or "unobserved")
        if status in JOB_TERMINAL_STATUSES:
            outcome = status
            break
        if time.monotonic() >= deadline:
            outcome, cancel, job = _cancel(
                client, config, job, status,
                cancel_timeout_seconds=cancel_timeout_seconds,
                interval_seconds=interval_seconds, sleep=sleep,
            )
            break
        sleep(interval_seconds)
    ran = {"succeeded", "failed", "running_at_timeout", "cancel_unconfirmed"}
    attempts = JOB_LOG_ATTEMPTS if outcome in ran else 1
    log: dict[str, Any] = {}
    for attempt in range(attempts):
        try:
            log = job_log_summary(client, owner_id, job_id, start_time=log_start)
        except (RenderAPIError, RenderAnswerLost) as exc:
            log = {"unavailable": _api_failure(exc)}
            break
        if log["lines"] or attempt == attempts - 1:
            break
        sleep(interval_seconds)
    answer = {**result, "outcome": outcome, "job": _safe_job(job), "log": log}
    if cancel is not None:
        answer["cancel"] = cancel
    return answer


def _indeterminate_create(config: ProductionConfig, failure: dict[str, Any]) -> dict[str, Any]:
    return {
        "outcome": "create_indeterminate",
        "create": failure,
        "next_step": (
            "Render may have created the job. Do not run it again until you list the "
            f"service's jobs (GET /services/{config.service_id}/jobs) and find none."
        ),
        "log": {"lines": 0, "first_at": None, "last_at": None},
    }


def _cancel(
    client: RenderClient,
    config: ProductionConfig,
    job: dict[str, Any],
    status: str,
    *,
    cancel_timeout_seconds: float,
    interval_seconds: float,
    sleep: Callable[[float], None],
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """Cancel a job still waiting at the timeout, and read it back until Render shows
    it terminal. A failed cancel request is still read back: it may have landed."""
    job_id = str(job["id"])
    request: Any = "sent"
    try:
        client.cancel_job(config.service_id, job_id)
    except (RenderAPIError, RenderAnswerLost) as exc:
        request = _api_failure(exc)
    cancel_deadline = time.monotonic() + cancel_timeout_seconds
    while True:
        observed = _read_job(client, config, job_id)
        if observed is not None:
            job = observed
            if str(job.get("status")) in JOB_TERMINAL_STATUSES:
                return f"{status}_at_timeout", {"request": request, "confirmed": True}, job
        if time.monotonic() >= cancel_deadline:
            return "cancel_unconfirmed", {"request": request, "confirmed": False}, job
        sleep(interval_seconds)
