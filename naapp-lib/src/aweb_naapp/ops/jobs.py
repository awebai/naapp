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
printed except values of an expected shape. The log is counted, and a line is
printed only when an entry's reviewed receipt template matches it whole, parsed
into typed fields. Render exposes no job exit code, only the job's status.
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
    iso,
    log_summary,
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


# A receipt template's slot types: each matches only text of a known shape. Role
# names are narrower than PostgreSQL allows, so an unusual name fails closed: its
# line is only counted.
_ROLE = r"[A-Za-z0-9_$-]{1,63}"
_SCOPE = r"'[a-z][a-z0-9._-]{0,62}'"
RECEIPT_TYPES: dict[str, tuple[str, Callable[[str], Any]]] = {
    "sha256": (r"[0-9a-f]{64}", str),
    "uint": (r"0|[1-9][0-9]{0,18}", int),
    "code": (r"[a-z_]{1,63}", str),
    "role": (_ROLE, str),
    "role_or_empty": (f"(?:{_ROLE})?", str),
    "role_list": (f"{_ROLE}(?:, {_ROLE})*", lambda value: value.split(", ")),
    "object": (r'[A-Za-z0-9_.(), "$-]{0,256}', str),
    # A team id, "<team>:<namespace>" as awid builds it, lowercase.
    "team_id": (r"[a-z0-9][a-z0-9_-]{0,62}:[a-z0-9][a-z0-9.-]{0,252}", str),
    # Granted scopes as Python prints a sorted list of them.
    "scope_list": (
        rf"\[(?:{_SCOPE}(?:, {_SCOPE})*)?\]",
        lambda value: [scope.strip("'") for scope in value[1:-1].split(", ") if scope],
    ),
}
_TEMPLATE_PART = re.compile(r"\{([^{}]*)\}")
_RECEIPT_FIELD = re.compile(r"^([a-z][a-z0-9_]*):([a-z_0-9]+)$")


@dataclass(frozen=True)
class Receipt:
    """A reviewed whole-line template: fixed text and typed ``{name:type}`` slots."""

    template: str
    pattern: re.Pattern[str]
    fields: tuple[tuple[str, str], ...]

    def match(self, line: str) -> dict[str, Any] | None:
        """The line's typed fields when it matches the template whole, else None."""
        if line.endswith("\r\n"):
            line = line[:-2]
        elif line.endswith("\n"):
            line = line[:-1]
        found = self.pattern.fullmatch(line)
        if found is None:
            return None
        return {name: RECEIPT_TYPES[kind][1](found.group(name)) for name, kind in self.fields}


def _receipt(job: str, template: object) -> Receipt:
    if not isinstance(template, str) or not template:
        raise OpsError(f"one-off job {job!r} has a receipt template that is not nonempty text")
    parts: list[str] = []
    fields: list[tuple[str, str]] = []
    position = 0
    for found in _TEMPLATE_PART.finditer(template):
        literal = template[position:found.start()]
        slot = _RECEIPT_FIELD.fullmatch(found.group(1))
        if "{" in literal or "}" in literal or slot is None or slot.group(2) not in RECEIPT_TYPES:
            raise OpsError(f"one-off job {job!r} has a receipt template with a bad slot: {template!r}")
        name, kind = slot.group(1), slot.group(2)
        if name in dict(fields):
            raise OpsError(f"one-off job {job!r} has a receipt template naming {name!r} twice")
        parts += [re.escape(literal), f"(?P<{name}>{RECEIPT_TYPES[kind][0]})"]
        fields.append((name, kind))
        position = found.end()
    tail = template[position:]
    if "{" in tail or "}" in tail:
        raise OpsError(f"one-off job {job!r} has a receipt template with a stray brace: {template!r}")
    parts.append(re.escape(tail))
    return Receipt(template, re.compile("".join(parts)), tuple(fields))


def compile_receipts(job: str, templates: object) -> tuple[Receipt, ...]:
    if not isinstance(templates, list):
        raise OpsError(f"one-off job {job!r} must list its receipt templates")
    return tuple(_receipt(job, template) for template in templates)


def _completes(job: str, completes: object, receipts: tuple[Receipt, ...]) -> tuple[str, ...]:
    listed = {receipt.template for receipt in receipts}
    if not isinstance(completes, list) or not all(item in listed for item in completes):
        raise OpsError(f"one-off job {job!r} must name completing receipts from its own receipts")
    return tuple(completes)


@dataclass(frozen=True)
class ListedJob:
    """A listed job as it runs: its exact argv and its receipt templates."""

    argv: list[str]
    receipts: tuple[Receipt, ...] = ()
    # The receipt templates whose line means the job's result has been logged;
    # empty when any logged line will do.
    completes: tuple[str, ...] = ()


@dataclass(frozen=True)
class JobAllowlist:
    jobs: dict[str, tuple[Element, ...]]
    receipts: dict[str, tuple[Receipt, ...]]
    completes: dict[str, tuple[str, ...]]

    @classmethod
    def load(cls, path: Path) -> JobAllowlist:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OpsError(f"invalid one-off job file: {path}") from exc
        if not isinstance(raw, dict) or not raw:
            raise OpsError("the one-off job file must map job names to argv lists")
        jobs: dict[str, tuple[Element, ...]] = {}
        receipts: dict[str, tuple[Receipt, ...]] = {}
        completes: dict[str, tuple[str, ...]] = {}
        for name, entry in raw.items():
            if not JOB_NAME_RE.fullmatch(name):
                raise OpsError(f"one-off job name {name!r} must be lowercase words joined by dashes")
            # An entry is its argv, or an object with argv and receipts, and optionally
            # the receipts that complete its result.
            argv: object = entry
            receipts[name], completes[name] = (), ()
            if isinstance(entry, dict):
                if set(entry) not in ({"argv", "receipts"}, {"argv", "receipts", "completes"}):
                    raise OpsError(
                        f"one-off job {name!r} must be an argv list or {{argv, receipts[, completes]}}"
                    )
                argv = entry["argv"]
                receipts[name] = compile_receipts(name, entry["receipts"])
                completes[name] = _completes(name, entry.get("completes", []), receipts[name])
            if not isinstance(argv, list) or not argv:
                raise OpsError(f"one-off job {name!r} must be a nonempty argv list")
            elements = tuple(_element(name, item) for item in argv)
            slots = [element.name for element in elements if isinstance(element, Slot)]
            if len(slots) != len(set(slots)):
                raise OpsError(f"one-off job {name!r} names a slot twice")
            jobs[name] = elements
        return cls(jobs, receipts, completes)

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


    def job(self, name: str, args: dict[str, str]) -> ListedJob:
        """The listed job with its slots filled, carrying its receipt templates."""
        return ListedJob(self.argv(name, args), self.receipts[name], self.completes[name])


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


def _no_log() -> dict[str, Any]:
    """The log summary of a job that never ran: nothing counted, nothing printed."""
    return {"lines": 0, "first_at": None, "last_at": None, "truncated": False, "receipts": []}


def _indeterminate(config: ProductionConfig, failure: dict[str, Any]) -> dict[str, Any]:
    return {
        "outcome": "create_indeterminate",
        "create": failure,
        "next_step": (
            "Render may have created the job. Do not run it again until you list the "
            f"service's jobs (GET /services/{config.service_id}/jobs) and find none."
        ),
        "log": _no_log(),
    }


def _logged(log: dict[str, Any], listed: ListedJob) -> bool:
    """The job's result is in the log: any line, or a completing receipt from any
    read, whole or failed part-way."""
    if not listed.completes:
        return bool(log.get("lines"))
    seen = [
        *log.get("receipts", []),
        *log.get("receipts_before", []),
        *log.get("prefix_receipts", []),
    ]
    return _completed(seen, listed)


def _completed(receipts: list[dict[str, Any]], listed: ListedJob) -> bool:
    return any(receipt["template"] in listed.completes for receipt in receipts)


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
    listed: ListedJob,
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
    and confirmed; ``cancel_unconfirmed`` when no read showed a canceled job
    terminal within the cancellation budget; or ``receipts_incomplete`` when the job
    ended but no completing receipt reached its log within the read attempts."""
    service = client.service(config.service_id)
    validate_service(service, config, suspended=None)
    owner_id = service.get("ownerId")
    if not isinstance(owner_id, str) or not owner_id:
        raise OpsError("Render service has no ownerId to read job logs with")
    argv = listed.argv
    command = start_command(argv)
    result: dict[str, Any] = {
        "argv": argv,
        "start_command": command,
        "service_suspended": service.get("suspended"),
    }
    log_start = iso(datetime.now(UTC) - timedelta(minutes=1))
    try:
        created = client.create_job(config.service_id, command)
    except RenderAPIError as exc:
        if 400 <= exc.status < 500:
            return {
                **result,
                "outcome": "refused_at_create",
                "refusal": {"http_status": exc.status},
                "log": _no_log(),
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
    # Render indexes a job's log after the fact and not all at once, so the log is
    # read again, within the bounded attempts, until the result is there: any line,
    # or for an entry that names completing receipts, one of those. An unreadable
    # read uses an attempt but never replaces the last readable one.
    log: dict[str, Any] = _no_log()
    readable: dict[str, Any] | None = None
    prefix: list[dict[str, Any]] = []
    for attempt in range(attempts):
        read = log_summary(
            client, owner_id, job_id, start_time=log_start, max_pages=JOB_LOG_MAX_PAGES,
            receipts=listed.receipts,
        )
        # The result is the latest whole read, or the latest failed read when no read
        # was whole; a failed read after a whole one is its last_read. Receipts parsed
        # from a failed read's readable prefix are kept as prefix_receipts, whatever
        # any later read finds.
        if "unavailable" in read:
            prefix = read["receipts_before"] or prefix
            log = {**readable, "last_read": {"unavailable": read["unavailable"]}} if readable else read
        else:
            readable = log = read
        if prefix:
            log = {**log, "prefix_receipts": prefix}
        if _logged(log, listed):
            break
        if attempt < attempts - 1:
            sleep(interval_seconds)
    if listed.completes and outcome in JOB_TERMINAL_STATUSES - {"canceled"}:
        if not _logged(log, listed):
            outcome = "receipts_incomplete"
        elif not _completed(log.get("receipts", []), listed):
            # The completing receipt was parsed from a read that failed part-way.
            log["partial"] = True
    answer = {
        **result,
        "outcome": outcome,
        "job": _safe_job(job),
        "log": log,
        # Render's job object carries a status, never the command's exit code.
        "exit_code": None,
        "discarded_reads": reads.summary(),
    }
    if cancel is not None:
        answer["cancel"] = cancel
    return answer
