"""Production operations for a naapp hosted on Render, pinned by its ops manifest.

Every command first checks the live Render service against the app's
``ops/render-production.json`` and fails closed on any difference. Deploys ship
one exact commit that is the tip of the configured remote branch. Rollback
redeploys an earlier deploy's artifact through Render's rollback; it never
rebuilds an old commit, which would build under the service's current settings.

Standard library only. Nothing here is imported by a naapp at runtime.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, fields
from datetime import UTC, datetime, timedelta
from http.client import HTTPException
from pathlib import Path, PurePosixPath
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

API_BASE = "https://api.render.com/v1"
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
DEPLOY_RE = re.compile(r"^dep-[a-z0-9]+$")
SERVICE_RE = re.compile(r"^srv-[a-z0-9]+$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_REPOSITORY_RE = re.compile(r"^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+$")
IMAGE_REF_RE = re.compile(r"^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}$")
TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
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


_REPOSITORY_BUILD_FIELDS = frozenset({"root_dir", "dockerfile_path", "docker_context"})


@dataclass(frozen=True)
class ProductionConfig:
    """A repository-backed service, which Render builds from ``repo`` at a
    commit, or an image-backed one, which runs an ``image_repository`` image
    by digest. Both name the source ``repo`` and ``branch``: a deploy moves
    production forward along it."""

    service_id: str
    service_name: str
    region: str
    repo: str
    branch: str
    origin_url: str
    public_url: str
    health_path: str
    root_dir: str = ""
    dockerfile_path: str = ""
    docker_context: str = ""
    image_repository: str = ""

    @property
    def image_backed(self) -> bool:
        return bool(self.image_repository)

    @classmethod
    def load(cls, path: Path) -> ProductionConfig:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OpsError(f"invalid production config: {path}") from exc
        names = {item.name for item in fields(cls)}
        repository_backed = names - {"image_repository"}
        image_backed = names - _REPOSITORY_BUILD_FIELDS
        if not isinstance(raw, dict) or set(raw) not in (repository_backed, image_backed):
            raise OpsError(
                "production config must have exactly the fields "
                f"{sorted(repository_backed)} or, for an image-backed service, {sorted(image_backed)}"
            )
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
        if "image_repository" in raw:
            if not IMAGE_REPOSITORY_RE.fullmatch(config.image_repository):
                raise OpsError("image_repository must be a registry repository, without a tag or digest")
            return config
        if not _relative_inside_repository(config.root_dir, allow_root=True):
            raise OpsError("root_dir must be the repository root or a relative path inside it")
        if not _relative_inside_repository(config.dockerfile_path, allow_root=False):
            raise OpsError("dockerfile_path must be a relative path inside the repository")
        if not _relative_inside_repository(config.docker_context, allow_root=True):
            raise OpsError("docker_context must be a relative path inside the repository")
        return config


REVISION_LABEL = "org.opencontainers.image.revision"
_MANIFEST_MEDIA_TYPES = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)
_CHALLENGE_RE = re.compile(r'(\w+)="([^"]*)"')


class RegistryClient:
    """Anonymous reads of a release image from its registry, by digest. Every
    manifest and blob read must hash to the digest it was asked for."""

    def __init__(self, base_url: str, *, timeout: float = 30.0) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._token: str | None = None

    @classmethod
    def for_repository(cls, image_repository: str) -> RegistryClient:
        return cls(f"https://{image_repository.split('/', 1)[0]}")

    def _open(self, url: str, headers: dict[str, str]) -> bytes:
        try:
            # A registry may redirect a blob to its storage; the hash check, not
            # the location, is what makes the content the digest's.
            with urlopen(Request(url, headers=headers), timeout=self._timeout) as response:
                return bytes(response.read())
        except HTTPError as exc:
            exc.close()
            raise
        except (URLError, OSError, HTTPException) as exc:
            raise OpsError(f"the image registry did not answer: {type(exc).__name__}") from exc

    def _pull_token(self, challenge: str) -> str:
        """The anonymous pull token a registry's Bearer challenge names."""
        fields_ = dict(_CHALLENGE_RE.findall(challenge))
        realm = fields_.get("realm", "")
        if not challenge.startswith("Bearer ") or not realm.startswith(self._base_url.split("://")[0] + "://"):
            raise OpsError("the image registry asked for credentials it does not name an anonymous token for")
        query = urlencode({key: fields_[key] for key in ("service", "scope") if key in fields_})
        try:
            answer = json.loads(self._open(f"{realm}?{query}", {"Accept": "application/json"}))
        except (HTTPError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OpsError("the image registry refused an anonymous pull token") from exc
        token = answer.get("token") if isinstance(answer, dict) else None
        if not isinstance(token, str) or not token:
            raise OpsError("the image registry refused an anonymous pull token")
        return token

    def by_digest(self, name: str, kind: str, digest: str) -> Any:
        """The JSON manifest or blob ``digest`` of repository ``name``, verified by its hash."""
        url = f"{self._base_url}/v2/{name}/{kind}/{digest}"
        headers = {"Accept": _MANIFEST_MEDIA_TYPES}
        for attempt in (1, 2):
            if self._token:
                headers["Authorization"] = f"Bearer {self._token}"
            try:
                data = self._open(url, headers)
                break
            except HTTPError as exc:
                if exc.code == 401 and attempt == 1:
                    self._token = self._pull_token(exc.headers.get("WWW-Authenticate", ""))
                    continue
                raise OpsError(f"the image registry answered HTTP {exc.code} for {digest}") from exc
        if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
            raise OpsError(f"the image registry's content for {digest} does not match its digest")
        try:
            return json.loads(data)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OpsError(f"the image registry's content for {digest} is not JSON") from exc

    def revisions(self, image_repository: str, digest: str) -> list[tuple[str, str | None]]:
        """Each entry of the image index ``digest``, in order: its platform
        (os/architecture, with any variant) and its source revision label."""
        name = image_repository.split("/", 1)[1]
        index = _mapping(self.by_digest(name, "manifests", digest))
        entries = index.get("manifests")
        if not isinstance(entries, list) or not entries:
            raise OpsError(f"{digest} is not a multi-platform image index")
        revisions: list[tuple[str, str | None]] = []
        for entry in map(_mapping, entries):
            platform = _mapping(entry.get("platform"))
            key = f"{text(platform.get('os'))}/{text(platform.get('architecture'))}"
            if platform.get("variant") is not None:
                key += f"/{text(platform.get('variant'))}"
            manifest = _mapping(self.by_digest(name, "manifests", str(entry.get("digest"))))
            config = _mapping(
                self.by_digest(name, "blobs", str(_mapping(manifest.get("config")).get("digest")))
            )
            labels = _mapping(_mapping(config.get("config")).get("Labels"))
            revisions.append((key, token(labels.get(REVISION_LABEL), COMMIT_RE)))
        return revisions


def require_image_source(
    registry: RegistryClient, config: ProductionConfig, digest: str, commit: str, field: str
) -> None:
    """The image ``digest`` was built from ``commit``: every entry of its index
    is labelled so, no platform is listed twice (Render would run only one of
    them), and it has the linux/amd64 image Render runs."""
    revisions = registry.revisions(config.image_repository, digest)
    platforms = [platform for platform, _revision in revisions]
    repeated = sorted({platform for platform in platforms if platforms.count(platform) > 1})
    if repeated:
        raise OpsError(f"{field} {digest} lists {', '.join(repeated)} more than once; nothing was changed")
    if "linux/amd64" not in platforms or any(revision != commit for _platform, revision in revisions):
        raise OpsError(
            f"{field} {digest} is not built from {commit}: its revision labels are "
            f"{sorted({str(revision) for _platform, revision in revisions})} "
            f"for {sorted(platforms)}; nothing was changed"
        )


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

    def _request(self, method: str, path: str, payload: dict[str, Any] | None) -> Request:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        return Request(
            f"{self._base_url}{path}",
            method=method,
            data=data,
            headers={
                "Authorization": f"Bearer {self._api_key}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )

    def acknowledge(self, method: str, path: str) -> None:
        """Send a request whose answer is only an acknowledgement: its status counts,
        its body is never read, and the response is closed."""
        try:
            with urlopen(self._request(method, path, None), timeout=self._timeout):
                pass
        except HTTPError as exc:
            exc.close()
            raise RenderAPIError(method, path, exc.code) from exc
        except (URLError, OSError, HTTPException) as exc:
            raise RenderAnswerLost(method, path, type(exc).__name__) from exc

    def request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        request = self._request(method, path, payload)
        try:
            with urlopen(request, timeout=self._timeout) as response:
                body = response.read()
        except HTTPError as exc:
            exc.close()
            raise RenderAPIError(method, path, exc.code) from exc
        except (URLError, OSError, HTTPException) as exc:
            raise RenderAnswerLost(method, path, type(exc).__name__) from exc
        if not body.strip():
            return None
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RenderAnswerLost(method, path, type(exc).__name__) from exc

    def _object(
        self, method: str, path: str, payload: dict[str, Any] | None = None, *, key: str = ""
    ) -> dict[str, Any]:
        """An answer that must be a JSON object, unwrapped from ``key`` when Render wraps it."""
        value = self.request(method, path, payload)
        if key:
            value = _unwrap(value, key)
        if not isinstance(value, dict):
            raise RenderAnswerLost(method, path, f"unusable answer ({type(value).__name__})")
        return value

    def service(self, service_id: str) -> dict[str, Any]:
        return self._object("GET", f"/services/{service_id}", key="service")

    def deploys(self, service_id: str, *, limit: int = 20) -> list[dict[str, Any]]:
        path = f"/services/{service_id}/deploys?limit={limit}"
        response = self.request("GET", path)
        if not isinstance(response, list):
            raise RenderAnswerLost("GET", path, f"unusable answer ({type(response).__name__})")
        deploys = [_unwrap(item, "deploy") for item in response]
        if not all(isinstance(deploy, dict) for deploy in deploys):
            raise RenderAnswerLost("GET", path, "unusable answer (a deploy is not an object)")
        return deploys

    def deploy_by_id(self, service_id: str, deploy_id: str) -> dict[str, Any]:
        return self._object("GET", f"/services/{service_id}/deploys/{deploy_id}", key="deploy")

    def deploy_commit(self, service_id: str, commit: str) -> dict[str, Any]:
        return self._object(
            "POST",
            f"/services/{service_id}/deploys",
            {"clearCache": "clear", "commitId": commit},
            key="deploy",
        )

    def set_image(self, service_id: str, image: dict[str, Any]) -> dict[str, Any]:
        return self._object("PATCH", f"/services/{service_id}", {"image": image}, key="service")

    def deploy_configured_image(self, service_id: str) -> dict[str, Any]:
        return self._object("POST", f"/services/{service_id}/deploys", {}, key="deploy")

    def rollback(self, service_id: str, deploy_id: str) -> dict[str, Any]:
        return self._object(
            "POST", f"/services/{service_id}/rollback", {"deployId": deploy_id}, key="deploy"
        )

    def suspend(self, service_id: str) -> None:
        """Ask Render to suspend; the answer's body, if any, is not read."""
        self.acknowledge("POST", f"/services/{service_id}/suspend")

    def resume(self, service_id: str) -> None:
        """Ask Render to resume; the answer's body, if any, is not read."""
        self.acknowledge("POST", f"/services/{service_id}/resume")

    def create_job(self, service_id: str, start_command: str) -> dict[str, Any]:
        return self._object("POST", f"/services/{service_id}/jobs", {"startCommand": start_command})

    def job(self, service_id: str, job_id: str) -> dict[str, Any]:
        return self._object("GET", f"/services/{service_id}/jobs/{job_id}")

    def cancel_job(self, service_id: str, job_id: str) -> None:
        """Ask Render to cancel; the answer's body is not read, the job is read back instead."""
        self.acknowledge("POST", f"/services/{service_id}/jobs/{job_id}/cancel")

    def logs(
        self,
        owner_id: str,
        resource: str,
        *,
        start_time: str,
        end_time: str,
        log_type: str | None = None,
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "ownerId": owner_id,
            "resource": resource,
            "startTime": start_time,
            "endTime": end_time,
            "direction": "forward",
            "limit": 100,
        }
        if log_type is not None:
            params["type"] = log_type
        query = urlencode(params)
        return self._object("GET", f"/logs?{query}")


def text(value: Any) -> str | None:
    """``value`` when Render sent a string, else None: a field of another type
    never reaches a comparison or a set lookup."""
    return value if isinstance(value, str) else None


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _unwrap(value: Any, key: str) -> Any:
    if isinstance(value, dict) and key in value:
        return value[key]
    return value


def deploy_commit(deploy: dict[str, Any]) -> str:
    return text(_mapping(deploy.get("commit")).get("id")) or text(deploy.get("commitId")) or ""


def deploy_image(deploy: dict[str, Any]) -> str:
    """The image ref an image-backed deploy runs, or "" for a deploy of a commit."""
    return text(_mapping(deploy.get("image")).get("ref")) or ""


def commit_ill_typed(deploy: dict[str, Any]) -> bool:
    """The deploy carries commit metadata of another type. Absent metadata is not
    ill-typed: an image-backed deploy in the history has none."""
    commit, commit_id = deploy.get("commit"), deploy.get("commitId")
    if commit_id is not None and text(commit_id) is None:
        return True
    if commit is None:
        return False
    if not isinstance(commit, dict):
        return True
    return commit.get("id") is not None and text(commit.get("id")) is None


def deploy_status(deploy: dict[str, Any]) -> str | None:
    """The deploy's status when it is one Render documents, else None."""
    status = text(deploy.get("status"))
    return status if status in KNOWN_STATUSES else None


def token(value: Any, pattern: re.Pattern[str]) -> str | None:
    """``value`` when it is a string of the expected shape, else None: nothing else
    Render sends is printed."""
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def safe_deploy(deploy: dict[str, Any]) -> dict[str, Any]:
    safe = {
        "id": token(deploy.get("id"), DEPLOY_RE),
        "status": deploy_status(deploy),
        "commit": token(deploy_commit(deploy), COMMIT_RE),
        "created_at": token(deploy.get("createdAt"), TIMESTAMP_RE),
        "finished_at": token(deploy.get("finishedAt"), TIMESTAMP_RE),
    }
    if deploy_image(deploy):
        safe["image"] = token(deploy_image(deploy), IMAGE_REF_RE)
    return safe


_ABSENT = object()


def validate_service(
    service: dict[str, Any], config: ProductionConfig, *, suspended: str | None = "not_suspended"
) -> None:
    """Fail closed unless the service is the pinned one; ``suspended=None`` accepts either state.

    An image-backed service is pinned by its id, name, region and URL, its
    configured image must be an immutable digest of the configured repository,
    and it runs the image's own command."""
    details = _mapping(service.get("serviceDetails"))
    docker = _mapping(details.get("envSpecificDetails"))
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
    if config.image_backed:
        for key in ("repo", "branch", "rootDir", "dockerfilePath", "dockerContext"):
            del observed[key], expected[key]
        image_path = text(service.get("imagePath")) or ""
        if not (
            IMAGE_REF_RE.fullmatch(image_path)
            and image_path.startswith(f"{config.image_repository}@")
        ):
            raise OpsError(
                "Render service does not match production config: imagePath is not an "
                "immutable digest of the configured image repository"
            )
        if docker.get("dockerCommand"):
            raise OpsError(
                "Render service does not match production config: dockerCommand overrides "
                "the image's own command"
            )
    if suspended is None:
        if text(observed["suspended"]) not in SUSPENDED_STATES:
            raise OpsError("Render service has an unknown suspended state")
        del expected["suspended"]
    else:
        expected["suspended"] = suspended
    # The error names the fields that differ, never the values Render sent.
    mismatches = [key for key in expected if observed[key] != expected[key]]
    if mismatches:
        raise OpsError("Render service does not match production config: " + ", ".join(mismatches))


def require_commit(value: str, field: str = "commit") -> str:
    if not COMMIT_RE.fullmatch(value):
        raise OpsError(f"{field} must be a full lowercase 40-character Git SHA")
    return value


def require_digest(value: str, field: str = "image digest") -> str:
    if not DIGEST_RE.fullmatch(value):
        raise OpsError(f"{field} must be exactly sha256:<64 lowercase hex characters>")
    return value


def require_repository_backed(config: ProductionConfig) -> None:
    if config.image_backed:
        raise OpsError("this service is image-backed: deploy, verify and roll it back by digest")


def require_image_backed(config: ProductionConfig) -> None:
    if not config.image_backed:
        raise OpsError("this service is repository-backed: deploy, verify and roll it back by commit")


def image_ref(config: ProductionConfig, digest: str) -> str:
    return f"{config.image_repository}@{digest}"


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


def read_branch_tip(config: ProductionConfig) -> str:
    """The configured branch's tip as the configured remote has it now, read in one
    step from the remote itself: no local repository or shared FETCH_HEAD is
    involved, so a concurrent fetch cannot change the answer."""
    remote_ref = f"refs/heads/{config.branch}"
    try:
        listed = _run_git(
            ["ls-remote", config.repo, remote_ref], check=True, text=True, capture_output=True
        ).stdout
    except subprocess.CalledProcessError as exc:
        raise OpsError(f"failed to read {remote_ref} from the configured remote") from exc
    # ls-remote matches a pattern by its tail, so keep only the exact ref.
    tips = [
        parts[0]
        for parts in (line.split("\t") for line in listed.splitlines())
        if len(parts) == 2 and parts[1] == remote_ref
    ]
    if len(tips) != 1 or not COMMIT_RE.fullmatch(tips[0]):
        raise OpsError(
            f"failed to read {remote_ref} from the configured remote: expected exactly one full commit"
        )
    return tips[0]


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
    unknown = [deploy for deploy in deploys if deploy_status(deploy) is None]
    if unknown:
        raise OpsError(
            f"refusing an unknown Render deploy state on {token(unknown[0].get('id'), DEPLOY_RE)}"
        )
    active = [deploy for deploy in deploys if deploy_status(deploy) in IN_PROGRESS_STATUSES]
    if active:
        raise OpsError(f"another deploy is active: {token(active[0].get('id'), DEPLOY_RE)}")
    live = [deploy for deploy in deploys if deploy_status(deploy) == "live"]
    if len(live) != 1:
        raise OpsError(f"expected exactly one live deploy, found {len(live)}")
    return live[0]


def require_deploy(deploy: dict[str, Any], *, deploy_id: str, commit: str) -> None:
    if deploy.get("id") != deploy_id or deploy_commit(deploy) != commit:
        raise OpsError("deploy ID/commit does not match the approved artifact")


def require_image_deploy(deploy: dict[str, Any], *, deploy_id: str, ref: str) -> None:
    if deploy.get("id") != deploy_id or deploy_image(deploy) != ref:
        raise OpsError("deploy ID/image does not match the approved artifact")


def require_rollback_artifact(
    deploy: dict[str, Any], *, deploy_id: str, commit: str = "", ref: str = ""
) -> None:
    """The deploy is the named one, of ``ref`` when an image is named, else of
    ``commit``, and it went live."""
    if ref:
        require_image_deploy(deploy, deploy_id=deploy_id, ref=ref)
    else:
        require_deploy(deploy, deploy_id=deploy_id, commit=commit)
    if deploy_status(deploy) not in ROLLBACK_ARTIFACT_STATUSES:
        status = deploy_status(deploy) or "an unknown status"
        raise OpsError(f"rollback artifact is not known-good: {status}")


def wait_for_deploy(
    client: RenderClient,
    config: ProductionConfig,
    deploy_id: str,
    expected_artifact: str,
    *,
    artifact: Callable[[dict[str, Any]], str] = deploy_commit,
    timeout_seconds: float = 900,
    interval_seconds: float = 10.0,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Wait until the deploy is live; ``artifact`` reads what it deploys (its
    commit, or for an image-backed service its image ref), which must stay
    ``expected_artifact``."""
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        deploy = client.deploy_by_id(config.service_id, deploy_id)
        if artifact(deploy) != expected_artifact:
            raise OpsError("Render deploy artifact changed while waiting")
        status = deploy_status(deploy) or ""
        if status == "live":
            return deploy
        if status in FAILURE_STATUSES or status == "deactivated":
            raise OpsError(f"Render deploy entered failure state: {status}")
        if status not in IN_PROGRESS_STATUSES:
            raise OpsError("Render deploy entered an unknown state")
        sleep(interval_seconds)
    raise OpsError(f"timed out waiting for Render deploy {deploy_id}")


def check_health(config: ProductionConfig) -> dict[str, int]:
    """GET the health path on the service's origin and public URLs; each must answer 200."""
    results: dict[str, int] = {}
    for url in service_urls(config):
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
    require_repository_backed(config)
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
    require_repository_backed(config)
    require_deploy_id(deploy_id)
    require_commit(commit)
    validate_service(client.service(config.service_id), config)
    finished = wait_for_deploy(
        client, config, deploy_id, commit,
        timeout_seconds=timeout_seconds, interval_seconds=interval_seconds,
    )
    return {"deploy": safe_deploy(finished)}


def verify(client: RenderClient, config: ProductionConfig, *, deploy_id: str, commit: str) -> dict[str, Any]:
    require_repository_backed(config)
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
    require_repository_backed(config)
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


def require_app(config: ProductionConfig, commit: str) -> dict[str, str]:
    """Every service URL serves the pinned app at ``commit``, by its /live identity."""
    served: dict[str, str] = {}
    for url in service_urls(config):
        identity = app_identity(probe(url), config)
        if identity is None or identity["git_sha"] != commit:
            raise OpsError(f"{url} serves {identity and identity['git_sha']}, not the app at {commit}")
        served[url] = commit
    return served


def wait_for_app(
    config: ProductionConfig,
    commit: str,
    *,
    timeout_seconds: float,
    interval_seconds: float,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, str]:
    """Wait until every service URL serves the app at ``commit``: Render's router
    can serve the previous instance for a short while after a deploy reads live."""
    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            return require_app(config, commit)
        except OpsError:
            if time.monotonic() >= deadline:
                raise
        sleep(interval_seconds)


def run_image(
    client: RenderClient,
    config: ProductionConfig,
    ref: str,
    commit: str,
    *,
    timeout_seconds: float,
    interval_seconds: float,
    app_timeout_seconds: float,
) -> dict[str, Any]:
    """Point the service at ``ref``, read the write back, deploy it and wait until
    it is live and the app serves ``commit``, the image's source commit.

    Render's service update nests the image and ignores fields it does not
    know, so the write is read back before any deploy is created."""
    service = client.service(config.service_id)
    image: dict[str, Any] = {"ownerId": service.get("ownerId"), "imagePath": ref}
    credential = text(_mapping(service.get("registryCredential")).get("id"))
    if credential:
        image["registryCredentialId"] = credential
    client.set_image(config.service_id, image)
    configured = text(client.service(config.service_id).get("imagePath"))
    if configured != ref:
        raise OpsError(
            "the image write did not land: the service is not configured for the approved "
            "image, and no deploy was created"
        )
    created = client.deploy_configured_image(config.service_id)
    deploy_id = require_deploy_id(str(created.get("id") or ""), "created deploy ID")
    finished = wait_for_deploy(
        client, config, deploy_id, ref, artifact=deploy_image,
        timeout_seconds=timeout_seconds, interval_seconds=interval_seconds,
    )
    require_image_deploy(current_live(client.deploys(config.service_id)), deploy_id=deploy_id, ref=ref)
    app = wait_for_app(
        config, commit, timeout_seconds=app_timeout_seconds, interval_seconds=interval_seconds
    )
    return {"deploy": finished, "app": app}


def deploy_digest(
    client: RenderClient,
    config: ProductionConfig,
    *,
    registry: RegistryClient,
    digest: str,
    commit: str,
    rollback_deploy_id: str,
    rollback_digest: str,
    rollback_commit: str,
    repo_root: Path,
    timeout_seconds: float = 900,
    interval_seconds: float = 10.0,
    app_timeout_seconds: float = 300,
) -> dict[str, Any]:
    """Deploy the image ``digest``, built from ``commit``, to an image-backed
    service. The live deploy is the rollback artifact, named by its digest and
    the commit its app serves; ``commit`` must be strictly ahead of that one on
    the configured branch."""
    require_image_backed(config)
    require_digest(digest)
    require_commit(commit)
    require_deploy_id(rollback_deploy_id, "rollback deploy ID")
    require_digest(rollback_digest, "rollback image digest")
    require_commit(rollback_commit, "rollback commit")
    validate_service(client.service(config.service_id), config)
    live = current_live(client.deploys(config.service_id))
    require_rollback_artifact(
        live, deploy_id=rollback_deploy_id, ref=image_ref(config, rollback_digest)
    )
    require_app(config, rollback_commit)
    verify_git_target(
        repo_root, commit, expected_repo=config.repo, branch=config.branch, live_commit=rollback_commit
    )
    require_image_source(registry, config, digest, commit, "image")
    ran = run_image(
        client, config, image_ref(config, digest), commit,
        timeout_seconds=timeout_seconds, interval_seconds=interval_seconds,
        app_timeout_seconds=app_timeout_seconds,
    )
    return {"deploy": safe_deploy(ran["deploy"]), "rollback": safe_deploy(live), "app": ran["app"]}


def verify_digest(
    client: RenderClient, config: ProductionConfig, *, deploy_id: str, digest: str, commit: str
) -> dict[str, Any]:
    """The service is configured for the image ``digest``, the named deploy of it
    is live, and the app serves ``commit``, the image's source commit."""
    require_image_backed(config)
    require_deploy_id(deploy_id)
    require_digest(digest)
    require_commit(commit)
    ref = image_ref(config, digest)
    service = client.service(config.service_id)
    validate_service(service, config)
    if service.get("imagePath") != ref:
        raise OpsError("the configured image is not the approved image")
    artifact = client.deploy_by_id(config.service_id, deploy_id)
    require_image_deploy(artifact, deploy_id=deploy_id, ref=ref)
    require_image_deploy(current_live(client.deploys(config.service_id)), deploy_id=deploy_id, ref=ref)
    return {"deploy": safe_deploy(artifact), "app": require_app(config, commit)}


def rollback_digest(
    client: RenderClient,
    config: ProductionConfig,
    *,
    registry: RegistryClient,
    rollback_deploy_id: str,
    rollback_digest: str,
    rollback_commit: str,
    current_deploy_id: str,
    current_digest: str,
    current_commit: str,
    timeout_seconds: float = 900,
    interval_seconds: float = 10.0,
    app_timeout_seconds: float = 300,
) -> dict[str, Any]:
    """Point an image-backed service back at the image of an earlier deploy that
    went live, and deploy it. Nothing is rebuilt: the earlier deploy names the
    exact image, by digest."""
    require_image_backed(config)
    require_deploy_id(rollback_deploy_id, "rollback deploy ID")
    require_digest(rollback_digest, "rollback image digest")
    require_commit(rollback_commit, "rollback commit")
    require_deploy_id(current_deploy_id, "current live deploy ID")
    require_digest(current_digest, "current image digest")
    require_commit(current_commit, "current live commit")
    if current_deploy_id == rollback_deploy_id:
        raise OpsError("current live deploy and rollback artifact must be different")
    validate_service(client.service(config.service_id), config)
    live = current_live(client.deploys(config.service_id))
    require_image_deploy(live, deploy_id=current_deploy_id, ref=image_ref(config, current_digest))
    artifact = client.deploy_by_id(config.service_id, rollback_deploy_id)
    ref = image_ref(config, rollback_digest)
    require_rollback_artifact(artifact, deploy_id=rollback_deploy_id, ref=ref)
    require_app(config, current_commit)
    require_image_source(registry, config, rollback_digest, rollback_commit, "rollback image")
    ran = run_image(
        client, config, ref, rollback_commit,
        timeout_seconds=timeout_seconds, interval_seconds=interval_seconds,
        app_timeout_seconds=app_timeout_seconds,
    )
    return {"rollback_deploy": safe_deploy(ran["deploy"]), "app": ran["app"]}


class _NoRedirect(HTTPRedirectHandler):
    """Surface a redirect as its own status: a pinned URL must answer directly."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


_DIRECT = build_opener(_NoRedirect)


# The media types a health answer's observation may record; any other is recorded as unknown.
MEDIA_TYPES = {"application/json", "text/html", "text/plain"}


def _media_type(headers: Any) -> str:
    media_type = (headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
    return media_type if media_type in MEDIA_TYPES else ""


def probe(url: str) -> dict[str, Any]:
    """What ``url`` itself answers, without following redirects: its status,
    content type and, for a 200 JSON answer, its body. Any other answer is closed
    without reading its body, which the app check never needs; a 200 body is read
    inside the transport guard, so a truncated answer is a transport failure,
    never an escape."""
    request = Request(
        url, method="GET", headers={"Accept": "application/json", "User-Agent": HEALTH_USER_AGENT}
    )
    try:
        with _DIRECT.open(request, timeout=HEALTH_TIMEOUT_SECONDS) as response:
            status, content_type = response.status, _media_type(response.headers)
            data = response.read() if status == 200 and content_type == "application/json" else b""
    except HTTPError as exc:
        status, content_type = exc.code, _media_type(exc.headers)
        exc.close()
        return {"status": status, "content_type": content_type, "body": None}
    except (URLError, OSError, HTTPException) as exc:
        return {"status": None, "content_type": "", "body": None, "error": type(exc).__name__}
    body = None
    if status == 200 and content_type == "application/json":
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
    if deployment.get("service_id") != config.service_id:
        return None
    if token(build.get("git_sha"), COMMIT_RE) is None:
        return None
    return {"status": 200, "service_id": config.service_id, "git_sha": build["git_sha"]}


def _service_urls(config: ProductionConfig) -> list[str]:
    bases = dict.fromkeys((config.origin_url, config.public_url))
    return [f"{base.rstrip('/')}{config.health_path}" for base in bases]


def safe_service(service: dict[str, Any]) -> dict[str, Any]:
    suspended = text(service.get("suspended"))
    return {
        "id": token(service.get("id"), SERVICE_RE),
        "suspended": suspended if suspended in SUSPENDED_STATES else None,
    }


def service_urls(config: ProductionConfig) -> list[str]:
    bases = dict.fromkeys((config.origin_url, config.public_url))
    return [f"{base.rstrip('/')}{config.health_path}" for base in bases]


def api_failure(exc: RenderAPIError | RenderAnswerLost) -> dict[str, Any]:
    """What a failed Render API call can say safely: its status, or the transport error."""
    if isinstance(exc, RenderAPIError):
        return {"http_status": exc.status}
    return {"error": exc.error}


def definite_refusal(request: str | dict[str, Any]) -> bool:
    """Render answered the request with a 4xx: it was not carried out."""
    status = request.get("http_status") if isinstance(request, dict) else None
    return isinstance(status, int) and 400 <= status < 500


def send(call: Callable[[], Any]) -> str | dict[str, Any]:
    """Send one mutation request, once: ``"sent"``, or why its answer was not a success.
    Only a 4xx means it was not carried out; anything else may have landed."""
    try:
        call()
    except (RenderAPIError, RenderAnswerLost) as exc:
        return api_failure(exc)
    return "sent"


@dataclass
class ReadBack:
    """The answers set aside while reading a mutation back: how many, and the
    reason for the last one. A set-aside answer never replaces a good observation."""

    count: int = 0
    last: dict[str, Any] | None = None

    def discard(self, reason: dict[str, Any]) -> None:
        self.count += 1
        self.last = reason

    def read(self, call: Callable[[], Any]) -> Any:
        """``call()``'s answer, or None when it failed and was set aside."""
        try:
            return call()
        except (RenderAPIError, RenderAnswerLost) as exc:
            self.discard(api_failure(exc))
            return None

    def summary(self) -> dict[str, Any]:
        return {"count": self.count, "last": self.last}


def start_command(argv: list[str]) -> str:
    """The one string Render runs as a job's command; it splits back into ``argv``."""
    return shlex.join(argv)


LOG_MAX_PAGES = 50


def iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


class LineReceipt(Protocol):
    """A reviewed whole-line template that parses a log line into typed fields."""

    @property
    def template(self) -> str: ...

    def match(self, line: str) -> dict[str, Any] | None: ...


def log_summary(
    client: RenderClient,
    owner_id: str,
    resource: str,
    *,
    start_time: str,
    log_type: str | None = None,
    max_pages: int = LOG_MAX_PAGES,
    receipts: Sequence[LineReceipt] = (),
) -> dict[str, Any]:
    """How many lines ``resource`` logged since ``start_time``, and when. Log text
    can carry a secret (a job inherits the service's environment), so no line is
    kept unless one of ``receipts`` matches it whole; such a line is kept, in order,
    as its typed fields. A page that cannot be read makes the summary unavailable;
    more pages than the cap make it truncated, with what was counted."""
    lines = 0
    timestamps: list[str] = []
    matched: list[dict[str, Any]] = []
    start, end = start_time, iso(datetime.now(UTC) + timedelta(minutes=1))
    for _page in range(max_pages):
        try:
            page = client.logs(owner_id, resource, start_time=start, end_time=end, log_type=log_type)
        except (RenderAPIError, RenderAnswerLost) as exc:
            return _unavailable(api_failure(exc), lines, matched)
        entries, more = page.get("logs"), page.get("hasMore")
        if not isinstance(entries, list) or not isinstance(more, bool):
            return _unavailable({"unusable": "a log page is not a list of entries"}, lines, matched)
        lines += len(entries)
        for entry in entries:
            stamp = token(entry.get("timestamp"), TIMESTAMP_RE) if isinstance(entry, dict) else None
            if stamp is not None:
                timestamps.append(stamp)
            message = text(entry.get("message")) if isinstance(entry, dict) else None
            if message is not None:
                matched.extend(_receipt_for(message, receipts))
        if not more:
            return _counted(lines, timestamps, matched, truncated=False)
        next_start, next_end = page.get("nextStartTime"), page.get("nextEndTime")
        if token(next_start, TIMESTAMP_RE) is None or token(next_end, TIMESTAMP_RE) is None:
            return _unavailable({"unusable": "a log page has no usable next window"}, lines, matched)
        start, end = str(next_start), str(next_end)
    return _counted(lines, timestamps, matched, truncated=True)


def _receipt_for(message: str, receipts: Sequence[LineReceipt]) -> list[dict[str, Any]]:
    """The first template that matches the line whole, as its parsed fields."""
    for receipt in receipts:
        fields = receipt.match(message)
        if fields is not None:
            return [{"template": receipt.template, "fields": fields}]
    return []


def _unavailable(reason: dict[str, Any], lines: int, matched: list[dict[str, Any]]) -> dict[str, Any]:
    return {"unavailable": reason, "lines_before": lines, "receipts_before": matched}


def _counted(
    lines: int, timestamps: list[str], matched: list[dict[str, Any]], *, truncated: bool
) -> dict[str, Any]:
    ordered = sorted(timestamps)
    return {
        "lines": lines,
        "first_at": ordered[0] if ordered else None,
        "last_at": ordered[-1] if ordered else None,
        "truncated": truncated,
        "receipts": matched,
    }
