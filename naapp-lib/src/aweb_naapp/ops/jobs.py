"""The reviewed one-off jobs a naapp's production service may run, and running one.

An app's ``ops/one-off-jobs.json`` maps each job name to its exact argv. An
argv element is either a fixed token or a typed slot, ``{"slot": NAME, "type":
TYPE}``, that the operator fills with a value of that type. Nothing else runs:
a job outside the file, a slot left empty or added, or a value of the wrong
type is refused before Render is called.

Render takes a job's command as one string. Fixed tokens and every slot type
are limited to characters a shell gives no meaning to, so the string the job
runs splits back into exactly the argv that was reviewed.

Running a job follows one rule. Before the create, any failure stops the command.
The create is sent once and never retried, because a duplicate job on the
production service is worse than a stop: a 4xx is ``refused_at_create``; any other
failure, or an answer without a valid job ID, is ``create_indeterminate``, and the
operator lists the service's jobs before trying again. From then on every read and
the cancel are bound to the created job's ID. A read that fails, cannot be used,
names another job or service, or has an unknown status is set aside; it never
replaces the last good observation. The job ID and that observation always reach a
structured result, nothing raises past it, and no text Render or the job sends is
printed except values of an expected shape. The log is only counted.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from aweb_naapp.ops.render import (
    TIMESTAMP_RE,
    OpsError,
    ProductionConfig,
    ReadBack,
    RenderAnswerLost,
    RenderAPIError,
    RenderClient,
    api_failure,
    send,
    start_command,
    text,
    token,
    validate_service,
)

JOB_RE = re.compile(r"^job-[0-9a-z]{20}$")
PLAN_RE = re.compile(r"^plan-[a-z0-9-]+$")
JOB_TERMINAL_STATUSES = {"succeeded", "failed", "canceled"}
JOB_STATUSES = {"pending", "running", *JOB_TERMINAL_STATUSES}
# Render indexes a job's log after the job ends; an empty first read is retried.
JOB_LOG_ATTEMPTS = 6
JOB_LOG_MAX_PAGES = 50
JOB_NAME_RE = re.compile(r"^[a-z][a-z0-9-]*$")
SLOT_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")
FIXED_TOKEN_RE = re.compile(r"^[A-Za-z0-9_./-]+$")
SLOT_TYPES = {
    "sha256": re.compile(r"^[0-9a-f]{64}$"),
    "uuid": re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
}


@dataclass(frozen=True)
class Slot:
    name: str
    type: str


Element = str | Slot


def _element(job: str, raw: object) -> Element:
    if isinstance(raw, str):
        if not FIXED_TOKEN_RE.fullmatch(raw):
            raise OpsError(f"one-off job {job!r} has a fixed token a shell would interpret: {raw!r}")
        return raw
    if isinstance(raw, dict) and set(raw) == {"slot", "type"}:
        name, kind = raw["slot"], raw["type"]
        if isinstance(name, str) and SLOT_NAME_RE.fullmatch(name) and kind in SLOT_TYPES:
            return Slot(name, kind)
    raise OpsError(
        f"one-off job {job!r} has an element that is neither a fixed token nor a typed slot "
        f"({sorted(SLOT_TYPES)}): {raw!r}"
    )


@dataclass(frozen=True)
class JobAllowlist:
    jobs: dict[str, tuple[Element, ...]]

    @classmethod
    def load(cls, path: Path) -> JobAllowlist:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OpsError(f"invalid one-off job file: {path}") from exc
        if not isinstance(raw, dict) or not raw:
            raise OpsError("the one-off job file must map job names to argv lists")
        jobs: dict[str, tuple[Element, ...]] = {}
        for name, argv in raw.items():
            if not JOB_NAME_RE.fullmatch(name):
                raise OpsError(f"one-off job name {name!r} must be lowercase words joined by dashes")
            if not isinstance(argv, list) or not argv:
                raise OpsError(f"one-off job {name!r} must be a nonempty argv list")
            elements = tuple(_element(name, item) for item in argv)
            slots = [element.name for element in elements if isinstance(element, Slot)]
            if len(slots) != len(set(slots)):
                raise OpsError(f"one-off job {name!r} names a slot twice")
            jobs[name] = elements
        return cls(jobs)

    def argv(self, name: str, args: dict[str, str]) -> list[str]:
        """The listed job's argv with each slot filled by its typed value."""
        if name not in self.jobs:
            raise OpsError(f"{name!r} is not a listed job; the file lists {sorted(self.jobs)}")
        elements = self.jobs[name]
        slots = {element.name: element for element in elements if isinstance(element, Slot)}
        if set(args) != set(slots):
            raise OpsError(
                f"job {name!r} takes exactly the slots {sorted(slots)}, given {sorted(args)}"
            )
        for slot_name, value in args.items():
            kind = slots[slot_name].type
            if not SLOT_TYPES[kind].fullmatch(value):
                raise OpsError(f"slot {slot_name!r} must be a {kind}")
        return [element if isinstance(element, str) else args[element.name] for element in elements]


def parse_slot_args(text: str) -> dict[str, str]:
    """Whitespace-separated ``slot=value`` pairs, each slot given once."""
    args: dict[str, str] = {}
    for pair in text.split():
        name, separator, value = pair.partition("=")
        if not separator or not name or name in args:
            raise OpsError(f"job arguments must be distinct slot=value pairs, got {pair!r}")
        args[name] = value
    return args


def _job_status(job: dict[str, Any]) -> str | None:
    """The job's status when it is one Render documents, else None."""
    status = text(job.get("status"))
    return status if status in JOB_STATUSES else None


def _safe_job(job: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": token(job.get("id"), JOB_RE),
        "status": _job_status(job),
        "plan_id": token(job.get("planId"), PLAN_RE),
        "created_at": token(job.get("createdAt"), TIMESTAMP_RE),
        "started_at": token(job.get("startedAt"), TIMESTAMP_RE),
        "finished_at": token(job.get("finishedAt"), TIMESTAMP_RE),
    }


def _bound_job(
    reads: ReadBack, client: RenderClient, config: ProductionConfig, job_id: str
) -> dict[str, Any] | None:
    """The created job as Render shows it now, or None when this read was set aside."""
    job = reads.read(lambda: client.job(config.service_id, job_id))
    if job is None:
        return None
    if job.get("id") != job_id or job.get("serviceId") != config.service_id:
        reads.discard({"unusable": "the answer names another job or service"})
        return None
    if _job_status(job) is None:
        reads.discard({"unusable": "the answer has an unknown job status"})
        return None
    return job


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def job_log_summary(
    client: RenderClient, owner_id: str, job_id: str, *, start_time: str
) -> dict[str, Any]:
    """How many lines the job logged, and when. A job inherits the service's
    environment, so its log text can carry a secret; the text is never kept.
    A page that cannot be read makes the summary unavailable; more pages than the
    cap make it truncated, with what was counted."""
    lines = 0
    timestamps: list[str] = []
    start, end = start_time, _iso(datetime.now(UTC) + timedelta(minutes=1))
    for _page in range(JOB_LOG_MAX_PAGES):
        try:
            page = client.logs(owner_id, job_id, start_time=start, end_time=end)
        except (RenderAPIError, RenderAnswerLost) as exc:
            return _unavailable(api_failure(exc), lines)
        entries, more = page.get("logs"), page.get("hasMore")
        if not isinstance(entries, list) or not isinstance(more, bool):
            return _unavailable({"unusable": "a log page is not a list of entries"}, lines)
        lines += len(entries)
        for entry in entries:
            stamp = token(entry.get("timestamp"), TIMESTAMP_RE) if isinstance(entry, dict) else None
            if stamp is not None:
                timestamps.append(stamp)
        if not more:
            return _counted(lines, timestamps, truncated=False)
        next_start, next_end = page.get("nextStartTime"), page.get("nextEndTime")
        if token(next_start, TIMESTAMP_RE) is None or token(next_end, TIMESTAMP_RE) is None:
            return _unavailable({"unusable": "a log page has no usable next window"}, lines)
        start, end = str(next_start), str(next_end)
    return _counted(lines, timestamps, truncated=True)


def _unavailable(reason: dict[str, Any], lines: int) -> dict[str, Any]:
    return {"unavailable": reason, "lines_before": lines}


def _counted(lines: int, timestamps: list[str], *, truncated: bool) -> dict[str, Any]:
    ordered = sorted(timestamps)
    return {
        "lines": lines,
        "first_at": ordered[0] if ordered else None,
        "last_at": ordered[-1] if ordered else None,
        "truncated": truncated,
    }


NO_LOG = {"lines": 0, "first_at": None, "last_at": None, "truncated": False}


def _indeterminate(config: ProductionConfig, failure: dict[str, Any]) -> dict[str, Any]:
    return {
        "outcome": "create_indeterminate",
        "create": failure,
        "next_step": (
            "Render may have created the job. Do not run it again until you list the "
            f"service's jobs (GET /services/{config.service_id}/jobs) and find none."
        ),
        "log": NO_LOG,
    }


def _cancel(
    reads: ReadBack,
    client: RenderClient,
    config: ProductionConfig,
    job_id: str,
    job: dict[str, Any],
    *,
    cancel_timeout_seconds: float,
    interval_seconds: float,
    sleep: Callable[[float], None],
) -> tuple[bool, dict[str, Any], dict[str, Any]]:
    """Cancel the created job and read it back until Render shows it terminal.
    A cancel request whose answer failed is still read back: it may have landed."""
    request = send(lambda: client.cancel_job(config.service_id, job_id))
    deadline = time.monotonic() + cancel_timeout_seconds
    while True:
        observed = _bound_job(reads, client, config, job_id)
        if observed is not None:
            job = observed
            if job["status"] in JOB_TERMINAL_STATUSES:
                return True, {"request": request, "confirmed": True}, job
        if time.monotonic() >= deadline:
            return False, {"request": request, "confirmed": False}, job
        sleep(interval_seconds)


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

    The outcome is the job's terminal status; ``refused_at_create`` or
    ``create_indeterminate``; ``pending_at_timeout``, ``running_at_timeout`` or
    ``unobserved_at_timeout`` for a job canceled at the timeout and confirmed;
    ``command_mismatch`` for a job Render created with another command, canceled
    and confirmed; or ``cancel_unconfirmed`` when no read showed a canceled job
    terminal within the cancellation budget."""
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
                "log": NO_LOG,
            }
        return {**result, **_indeterminate(config, api_failure(exc))}
    except RenderAnswerLost as exc:
        return {**result, **_indeterminate(config, api_failure(exc))}
    job_id = token(created.get("id"), JOB_RE)
    if job_id is None:
        return {**result, **_indeterminate(config, {"unusable": "the answer has no valid job ID"})}
    if created.get("serviceId") not in (None, config.service_id):
        unusable = {"unusable": "the answer names another service"}
        return {**result, "job_id": job_id, **_indeterminate(config, unusable)}
    job: dict[str, Any] = {"id": job_id, "serviceId": config.service_id}
    if _job_status(created) is not None:
        job = {**created, "id": job_id, "serviceId": config.service_id}
    reads = ReadBack()
    cancel: dict[str, Any] | None = None
    if created.get("startCommand") != command:
        confirmed, cancel, job = _cancel(
            reads, client, config, job_id, job,
            cancel_timeout_seconds=cancel_timeout_seconds,
            interval_seconds=interval_seconds, sleep=sleep,
        )
        outcome = "command_mismatch" if confirmed else "cancel_unconfirmed"
    else:
        deadline = time.monotonic() + timeout_seconds
        while True:
            observed = _bound_job(reads, client, config, job_id)
            if observed is not None:
                job = observed
            status = _job_status(job) or "unobserved"
            if status in JOB_TERMINAL_STATUSES:
                outcome = status
                break
            if time.monotonic() >= deadline:
                confirmed, cancel, job = _cancel(
                    reads, client, config, job_id, job,
                    cancel_timeout_seconds=cancel_timeout_seconds,
                    interval_seconds=interval_seconds, sleep=sleep,
                )
                outcome = f"{status}_at_timeout" if confirmed else "cancel_unconfirmed"
                break
            sleep(interval_seconds)
    ran = {"succeeded", "failed", "running_at_timeout", "cancel_unconfirmed", "command_mismatch"}
    attempts = JOB_LOG_ATTEMPTS if outcome in ran else 1
    log: dict[str, Any] = NO_LOG
    for attempt in range(attempts):
        log = job_log_summary(client, owner_id, job_id, start_time=log_start)
        if log.get("lines") or "unavailable" in log or attempt == attempts - 1:
            break
        sleep(interval_seconds)
    answer = {
        **result,
        "outcome": outcome,
        "job": _safe_job(job),
        "log": log,
        "discarded_reads": reads.summary(),
    }
    if cancel is not None:
        answer["cancel"] = cancel
    return answer
