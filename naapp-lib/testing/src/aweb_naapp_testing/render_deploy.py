"""What Render injects into a deploy of a pinned service, for an app's health
contract test: the app's own health answer, built under this environment, must
pass the shared deploy tool's check (aweb_naapp.ops.render.health_identity)."""

from __future__ import annotations

from urllib.parse import urlsplit

from aweb_naapp.ops.render import ProductionConfig, canonical_git_repo


def deployed_environment(config: ProductionConfig, commit: str) -> dict[str, str]:
    """The RENDER_* metadata of ``config``'s service deploying ``commit``."""
    return {
        "RENDER_SERVICE_ID": config.service_id,
        "RENDER_SERVICE_NAME": config.service_slug or config.service_name,
        "RENDER_EXTERNAL_HOSTNAME": urlsplit(config.origin_url).hostname or "",
        "RENDER_GIT_REPO_SLUG": canonical_git_repo(config.repo).removeprefix("github.com/"),
        "RENDER_GIT_BRANCH": config.branch,
        "RENDER_GIT_COMMIT": commit,
    }
