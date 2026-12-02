"""Suspend and resume a naapp's pinned Render service, and read the change back.

Each command runs in three phases, under one rule:

- **Preflight,** before anything is sent: any failure stops the command (exit 2)
  and nothing has changed.
- **The request,** sent once and never retried. A 4xx is a definite refusal
  (outcome ``refused``). Any other failure may have landed, so it is read back
  like a success.
- **Read-back,** until confirmed or the window ends. A read that fails, cannot be
  used or names another service is set aside and counted; it never replaces the
  last good observation. Confirmed is ``suspended`` or ``resumed``; otherwise
  ``suspend_unconfirmed`` or ``resume_unconfirmed``, with the last good
  observation and the reason resume was still waiting.

Nothing raises once the request is sent, and nothing Render sends is printed
except values of an expected shape.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from aweb_naapp.ops.render import (
    COMMIT_RE,
    DEPLOY_RE,
    FAILURE_STATUSES,
    OpsError,
    ProductionConfig,
    ReadBack,
    RenderAnswerLost,
    RenderAPIError,
    RenderClient,
    api_failure,
    app_identity,
    commit_ill_typed,
    current_live,
    definite_refusal,
    deploy_commit,
    deploy_status,
    iso,
    log_summary,
    probe,
    read_branch_tip,
    require_commit,
    require_deploy,
    require_deploy_id,
    require_repository_backed,
    require_rollback_artifact,
    safe_deploy,
    safe_service,
    send,
    service_urls,
    text,
    token,
    validate_service,
)


def _pinned_service(
    reads: ReadBack, client: RenderClient, config: ProductionConfig
) -> dict[str, Any] | None:
    """The pinned service as Render shows it now, or None when this read was set aside."""
    service = reads.read(lambda: client.service(config.service_id))
    if service is None:
        return None
    try:
        validate_service(service, config, suspended=None)
    except OpsError:
        reads.discard({"unusable": "the service differs from the manifest"})
        return None
    return service


def _settled_live(reads: ReadBack, client: RenderClient, config: ProductionConfig) -> Any:
    """The deploy list and its single live deploy, None when the read was set aside,
    or a waiting reason when Render shows no single settled live deploy."""
    deploys = reads.read(lambda: client.deploys(config.service_id))
    if deploys is None:
        return None
    # Every row needs a documented status and well-typed commit metadata, but not a
    # commit: a historical image row has none. Resume then requires the live
    # deploy's commit to be the expected one.
    if any(deploy_status(deploy) is None or commit_ill_typed(deploy) for deploy in deploys):
        reads.discard({"unusable": "a deploy has an unknown or ill-typed field"})
        return None
    try:
        return deploys, current_live(deploys)
    except OpsError:
        return "Render shows no single settled live deploy"


def observe_urls(config: ProductionConfig) -> dict[str, Any]:
    """What each health URL answers, judged against the app's identity."""
    observed = {}
    for url in service_urls(config):
        answer = probe(url)
        observed[url] = {
            "status": answer["status"],
            "content_type": answer["content_type"] or None,
            "serves_app": app_identity(answer, config) is not None,
        }
    return observed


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
    request = send(lambda: client.suspend(config.service_id))
    result: dict[str, Any] = {"request": request, "live_deploy": safe_deploy(live)}
    if definite_refusal(request):
        return {**result, "outcome": "refused"}
    reads = ReadBack()
    last: dict[str, Any] | None = None
    deadline = time.monotonic() + timeout_seconds
    while True:
        service = _pinned_service(reads, client, config)
        if service is not None:
            last = service
            if service.get("suspended") == "suspended":
                outcome = "suspended"
                break
        if time.monotonic() >= deadline:
            outcome = "suspend_unconfirmed"
            break
        sleep(interval_seconds)
    return {
        **result,
        "outcome": outcome,
        "service": safe_service(last) if last is not None else None,
        "while_suspended": observe_urls(config),
        "discarded_reads": reads.summary(),
    }


def _app_at(config: ProductionConfig, commit: str) -> tuple[dict[str, Any], str | None]:
    """Each URL's app identity, and the reason the app is not yet served at
    ``commit`` (None when every URL serves it)."""
    app: dict[str, Any] = {}
    waiting = None
    for url in service_urls(config):
        identity = app_identity(probe(url), config)
        app[url] = identity
        if waiting is not None:
            continue
        if identity is None:
            waiting = f"{url} does not serve the app"
        elif identity["git_sha"] != commit:
            waiting = f"{url} serves the app at git_sha {identity['git_sha']}, expected {commit}"
    return app, waiting


def redeploy_observation(before: list[dict[str, Any]], live_after: dict[str, Any]) -> dict[str, Any]:
    """Whether resume changed the live deploy, judged by its ID alone.

    Without exactly one live deploy before, it is unknown, and says why."""
    try:
        live_before = current_live(before)
    except OpsError:
        return {
            "live_deploy_before": None,
            "live_deploy_before_unavailable": (
                "Render showed no single settled live deploy before resume"
            ),
            "redeployed": None,
        }
    return {
        "live_deploy_before": safe_deploy(live_before),
        "live_deploy_before_unavailable": None,
        "redeployed": live_before.get("id") != live_after.get("id"),
    }


# Render rebuilds the configured branch's tip on resume (observed in R3; its docs
# describe no option that restores the suspended deploy), so resume runs only when
# that tip is the expected commit, and says what that guard cannot cover.
RESUME_LIMITS = [
    "Render rebuilds the branch tip on resume: keep a merge freeze on the branch for the "
    "whole window, because a merge after this check and before Render's build would be built.",
    "A rebuild of the same commit can resolve newer base layers (the base image tag and system "
    "packages): it is the same source, not necessarily the same image.",
]


def resume(
    client: RenderClient,
    config: ProductionConfig,
    *,
    commit: str,
    timeout_seconds: float = 900,
    interval_seconds: float = 10.0,
    sleep: Callable[[float], None] = time.sleep,
    branch_tip: Callable[[ProductionConfig], str] = read_branch_tip,
) -> dict[str, Any]:
    """Resume the pinned service and wait until it serves the app at ``commit``.

    Resumed means: the service reads ``not_suspended``, Render's single live deploy
    is ``commit``, and every health URL answers 200 itself with the pinned service's
    identity at ``commit``. It records whether Render made a new deploy to resume.
    Resume is for a repository-backed service: its completion is a deploy of
    ``commit``, which an image-backed deploy does not name."""
    require_repository_backed(config)
    require_commit(commit)
    validate_service(client.service(config.service_id), config, suspended="suspended")
    tip = branch_tip(config)
    if tip != commit:
        raise OpsError(
            f"resume refused, nothing was sent: Render rebuilds the branch tip on resume, and "
            f"{config.branch}'s tip is {tip}, not the expected commit {commit}"
        )
    before = client.deploys(config.service_id)
    request = send(lambda: client.resume(config.service_id))
    guard = {"branch_tip": tip, "limits": RESUME_LIMITS}
    if definite_refusal(request):
        return {"outcome": "refused", "request": request, **guard}
    reads = ReadBack()
    service: dict[str, Any] | None = None
    deploys: list[dict[str, Any]] | None = None
    live: dict[str, Any] | None = None
    app: dict[str, Any] = dict.fromkeys(service_urls(config))
    deadline = time.monotonic() + timeout_seconds
    while True:
        waiting, confirmed = "the service could not be read", False
        observed = _pinned_service(reads, client, config)
        if observed is not None:
            service = observed
            waiting = "Render service did not read back 'not_suspended'"
        if observed is not None and observed.get("suspended") == "not_suspended":
            # Each stage names itself before it reads, and keeps its last usable
            # observation whatever a later stage finds.
            waiting = "Render's deploy list could not be read"
            settled = _settled_live(reads, client, config)
            this_round, app_waiting = _app_at(config, commit)
            # The receipt keeps each URL's last usable identity; only this round's
            # probes decide whether the app is served.
            app.update({url: identity for url, identity in this_round.items() if identity is not None})
            if isinstance(settled, str):
                waiting = settled
            elif settled is not None:
                deploys, live = settled
                if deploy_commit(live) != commit:
                    waiting = (
                        f"Render's live deploy {token(live.get('id'), DEPLOY_RE)} is commit "
                        f"{token(deploy_commit(live), COMMIT_RE)}, expected {commit}"
                    )
                elif app_waiting is not None:
                    waiting = app_waiting
                else:
                    confirmed = True
        if confirmed:
            break
        if time.monotonic() >= deadline:
            return {
                "outcome": "resume_unconfirmed",
                "request": request,
                **guard,
                "waiting_for": waiting,
                "service": safe_service(service) if service is not None else None,
                "live_deploy": safe_deploy(live) if live is not None else None,
                "app": app,
                "discarded_reads": reads.summary(),
            }
        sleep(interval_seconds)
    assert live is not None and deploys is not None and service is not None
    known = {token(deploy.get("id"), DEPLOY_RE) for deploy in before}
    return {
        "outcome": "resumed",
        "request": request,
        **guard,
        "service": safe_service(service),
        **redeploy_observation(before, live),
        "live_deploy": safe_deploy(live),
        "new_deploys": [
            safe_deploy(deploy) for deploy in deploys if token(deploy.get("id"), DEPLOY_RE) not in known
        ],
        "app": app,
        "discarded_reads": reads.summary(),
    }


DEPLOY_TRIGGERS = {
    "api", "blueprint_sync", "deploy_hook", "deployed_by_render", "manual", "other",
    "new_commit", "rollback", "service_resumed", "service_updated",
}
# Build-log lines are counted from a little before the POST, so a clock difference
# with Render cannot hide a build; a build that finished just before would only
# make the count err towards "built".
BUILD_LOG_LEAD = timedelta(minutes=1)


def _bound_deploy(
    reads: ReadBack, client: RenderClient, config: ProductionConfig, deploy_id: str
) -> dict[str, Any] | None:
    deploy = reads.read(lambda: client.deploy_by_id(config.service_id, deploy_id))
    if deploy is None:
        return None
    if deploy.get("id") != deploy_id or deploy_status(deploy) is None or commit_ill_typed(deploy):
        reads.discard({"unusable": "the answer names another deploy or has an ill-typed field"})
        return None
    return deploy


def rollback_suspended(
    client: RenderClient,
    config: ProductionConfig,
    *,
    rollback_deploy_id: str,
    rollback_commit: str,
    current_deploy_id: str,
    current_commit: str,
    timeout_seconds: float = 900,
    interval_seconds: float = 10.0,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Roll back to an earlier deploy's artifact on a service that may be suspended,
    and observe what Render does: the new deploy's trigger and commit, whether a
    build ran (the service's build-log lines since just before the request), and
    whether the service is still suspended. Nothing is assumed about any of them.

    Preflight failures stop the command before anything is sent; the request is
    sent once; read-back follows the #74 rule, bound to the created deploy."""
    require_deploy_id(rollback_deploy_id, "rollback deploy ID")
    require_commit(rollback_commit, "rollback commit")
    require_deploy_id(current_deploy_id, "current live deploy ID")
    require_commit(current_commit, "current live commit")
    if current_deploy_id == rollback_deploy_id:
        raise OpsError("current live deploy and rollback artifact must be different")
    service = client.service(config.service_id)
    validate_service(service, config, suspended=None)
    owner_id = service.get("ownerId")
    if not isinstance(owner_id, str) or not owner_id:
        raise OpsError("Render service has no ownerId to read build logs with")
    live = current_live(client.deploys(config.service_id))
    require_deploy(live, deploy_id=current_deploy_id, commit=current_commit)
    target = client.deploy_by_id(config.service_id, rollback_deploy_id)
    require_rollback_artifact(target, deploy_id=rollback_deploy_id, commit=rollback_commit)
    result: dict[str, Any] = {
        "target": safe_deploy(target),
        "suspended_before": safe_service(service)["suspended"],
    }
    log_start = iso(datetime.now(UTC) - BUILD_LOG_LEAD)
    try:
        created = client.rollback(config.service_id, rollback_deploy_id)
    except RenderAPIError as exc:
        if 400 <= exc.status < 500:
            return {**result, "outcome": "refused", "request": api_failure(exc)}
        return {**result, **_indeterminate_rollback(config, api_failure(exc))}
    except RenderAnswerLost as exc:
        return {**result, **_indeterminate_rollback(config, api_failure(exc))}
    created_id = token(created.get("id"), DEPLOY_RE)
    if created_id is None:
        unusable = {"unusable": "the answer has no valid deploy ID"}
        return {**result, **_indeterminate_rollback(config, unusable)}
    result["request"] = "sent"
    reads = ReadBack()
    deploy = created
    # The acknowledgement can only show a mismatch: its commit is optional, and only a
    # bound read of the created deploy can show it live at the expected commit.
    acknowledged = deploy_commit(created)
    if acknowledged and acknowledged != rollback_commit:
        outcome = "rollback_mismatch"
    else:
        outcome = "rollback_unconfirmed"
        deadline = time.monotonic() + timeout_seconds
        while True:
            observed = _bound_deploy(reads, client, config, created_id)
            if observed is not None:
                deploy = observed
                commit, status = deploy_commit(observed), deploy_status(observed)
                if commit and commit != rollback_commit:
                    outcome = "rollback_mismatch"
                    break
                if status in FAILURE_STATUSES or status == "deactivated":
                    outcome = "rollback_failed"
                    break
                if status == "live" and commit == rollback_commit:
                    outcome = "rolled_back"
                    break
            if time.monotonic() >= deadline:
                break
            sleep(interval_seconds)
    after = _pinned_service(reads, client, config)
    trigger = text(deploy.get("trigger")) or text(created.get("trigger"))
    return {
        **result,
        "outcome": outcome,
        "rollback_deploy": {**safe_deploy(deploy), "id": created_id},
        "trigger": trigger if trigger in DEPLOY_TRIGGERS else None,
        "suspended_after": safe_service(after)["suspended"] if after is not None else None,
        "build_log": log_summary(
            client, owner_id, config.service_id, start_time=log_start, log_type="build"
        ),
        "discarded_reads": reads.summary(),
    }


def _indeterminate_rollback(config: ProductionConfig, failure: dict[str, Any]) -> dict[str, Any]:
    return {
        "outcome": "rollback_indeterminate",
        "request": failure,
        "next_step": (
            "Render may have started the rollback. Do not send it again until you list the "
            f"service's deploys (GET /services/{config.service_id}/deploys) and find none newer."
        ),
    }
