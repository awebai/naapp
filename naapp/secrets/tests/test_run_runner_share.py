"""One member cannot hold a runner against the rest of the installation.

A runner releases one assignment at a time (runner protocol). Other members'
runs queue while one runs, and members take turns at the queue.
"""

import asyncio
import json
from dataclasses import replace

import pytest
from aweb_naapp.hooks.commitment import RequestBytes
from aweb_naapp.runtime.authorization import Authorization
from aweb_naapp_testing.standing import no_standing_decision

from aweb_secrets import records
from aweb_secrets.grant import GrantRecord
from aweb_secrets.member_types import MemberSubmission
from aweb_secrets.runner_protocol import RunnerRefused, canonical
from tests.run_world import RUN
from tests.test_run_dispatch_service import report, setup
from tests.test_use_approvals import REQUESTER, TEAM, _member
from tests.test_use_approvals import uses as uses
from tests.test_use_approvals import world as world

OTHER = _member(8)


async def grant_other_member(context):
    db, scope = context.uses.world.db, context.uses.world.admitted
    source = await db.fetch_one(
        "SELECT secret_id,policy_digest FROM {{tables.grants}} WHERE grant_id='grt_durable001'"
    )
    async with db.transaction() as tx:
        await records.create_grant(
            tx,
            scope.installation_id,
            TEAM,
            GrantRecord.from_after(
                {
                    "v": 1,
                    "grant_id": "grt_other001",
                    "secret_id": source["secret_id"],
                    "subject": {"principal": OTHER.did_aw},
                    "capability": "run",
                    "operations": [],
                    "open_request": False,
                    "jobs": [{"job_id": context.job.job_id, "digest": context.job.digest}],
                    "policy_digest": source["policy_digest"],
                }
            ),
        )


def run(context, principal, request_id):
    return MemberSubmission(
        Authorization(
            principal, RUN, replace(context.uses.grant, scopes=frozenset({"secrets:run"}))
        ),
        RequestBytes(
            "POST",
            f"/v1/jobs/{context.job.job_id}/runs".encode(),
            (b"application/json",),
            canonical(
                {
                    "request_id": request_id,
                    "runner": context.runner.runner_id,
                    "params": {"database": "orders"},
                }
            ),
        ),
        standing_guard=no_standing_decision,
    )


async def submit(context, principal, request_id):
    return await context.service.submit(
        job=context.job.job_id, submission=run(context, principal, request_id)
    )


async def finish(context, wire):
    dispatch_ref = wire["assignment"]["dispatch_id"]
    target = f"/runner/v1/dispatches/{dispatch_ref}"
    started = await context.service.started(dispatch_ref, context.signed(target + "/started"))
    assert started.status == 204
    result = await context.service.result(
        dispatch_ref, context.signed(target + "/result", report(context.credential))
    )
    assert result.status == 204


async def requester_of(context, wire):
    return await context.uses.world.db.fetch_value(
        "SELECT principal_did FROM {{tables.run_contexts}} WHERE dispatch_ref=$1",
        wire["assignment"]["dispatch_id"],
    )


async def test_another_members_run_queues_while_one_member_runs(uses):
    context = await setup(uses)
    await grant_other_member(context)
    await context.assigned()  # the requester's run is dispatching

    queued = await submit(context, OTHER, "other-1")

    assert queued.status == 202, queued.body
    assert queued.body["state"] == "admitted"


async def test_members_take_turns_at_a_runner(uses):
    context = await setup(uses)
    await grant_other_member(context)
    first = await submit(context, REQUESTER, "mine-1")
    second = await submit(context, REQUESTER, "mine-2")
    assert first.body["state"] == second.body["state"] == "admitted"
    claim = await context.service.claim(context.signed("/runner/v1/claim"))
    await finish(context, json.loads(claim.body))
    theirs = await submit(context, OTHER, "other-1")
    assert theirs.body["state"] == "admitted"

    claim = await context.service.claim(context.signed("/runner/v1/claim"))

    wire = json.loads(claim.body)
    assert await requester_of(context, wire) == OTHER.did_aw


async def dispatching_on_runner(context):
    return await context.uses.world.db.fetch_value(
        "SELECT count(*) FROM {{tables.run_contexts}} c JOIN {{tables.dispatches}} d"
        " USING(dispatch_id) WHERE c.runner_id=$1 AND d.state='dispatching'",
        context.runner.runner_id,
    )


async def held_claim(context):
    """Start a claim that waits after opening its selected run's values."""
    real_open, opened, resume = context.service._open, asyncio.Event(), asyncio.Event()

    async def paused(original):
        values = await real_open(original)
        context.service._open = real_open
        opened.set()
        await resume.wait()
        return values

    context.service._open = paused
    task = asyncio.create_task(context.service.claim(context.signed("/runner/v1/claim")))
    async with asyncio.timeout(10):
        await opened.wait()
    return task, resume


async def served_then_queued(context):
    """The requester was served once on this runner and has one run queued."""
    await grant_other_member(context)
    assert (await submit(context, REQUESTER, "mine-0")).body["state"] == "admitted"
    claim = await context.service.claim(context.signed("/runner/v1/claim"))
    await finish(context, json.loads(claim.body))
    assert (await submit(context, REQUESTER, "mine-1")).body["state"] == "admitted"


async def test_a_claim_that_loses_a_race_replays_the_runners_released_assignment(uses):
    context = await setup(uses)
    await served_then_queued(context)
    first, resume = await held_claim(context)  # selected mine-1, opening it
    assert (await submit(context, OTHER, "other-1")).body["state"] == "admitted"
    second = await context.service.claim(context.signed("/runner/v1/claim"))
    released = json.loads(second.body)
    assert await requester_of(context, released) == OTHER.did_aw

    resume.set()
    replayed = await first

    assert await dispatching_on_runner(context) == 1
    assert json.loads(replayed.body) == released


async def test_a_claim_that_loses_a_race_to_an_unknown_outcome_is_refused(uses):
    context = await setup(uses)
    await served_then_queued(context)
    first, resume = await held_claim(context)
    assert (await submit(context, OTHER, "other-1")).body["state"] == "admitted"
    await context.service.claim(context.signed("/runner/v1/claim"))
    async with uses.world.db.transaction() as tx:
        await tx.execute(
            "UPDATE {{tables.dispatches}} SET sweep_after=clock_timestamp()-interval '1 second'"
            " WHERE state='dispatching'"
        )
    assert await context.service.sweep() == 1

    resume.set()
    with pytest.raises(RunnerRefused) as refused:
        await first

    assert refused.value.code == "runner_reconciliation_required"
    assert await dispatching_on_runner(context) == 0


async def an_older_generations_run(context, *, unknown):
    """A run released before the installation moved to a newer generation."""
    assert (await submit(context, REQUESTER, "mine-0")).body["state"] == "admitted"
    await context.service.claim(context.signed("/runner/v1/claim"))
    if unknown:
        async with context.uses.world.db.transaction() as tx:
            await tx.execute(
                "UPDATE {{tables.dispatches}} SET sweep_after=clock_timestamp()-interval '1 second'"
            )
        assert await context.service.sweep() == 1
    context.arguments["fence"].grants.generation += 1
    context.uses = replace(
        context.uses,
        grant=replace(context.uses.grant, generation=context.uses.grant.generation + 1),
    )
    await grant_other_member(context)
    assert (await submit(context, OTHER, "other-1")).body["state"] == "admitted"


def counted_opens(context):
    real_open, opens = context.service._open, []

    async def counting(original):
        opens.append(original.dispatch_id)
        return await real_open(original)

    context.service._open = counting
    return opens


@pytest.mark.parametrize(
    ("unknown", "code", "dispatching"),
    [(True, "runner_reconciliation_required", 0), (False, "runner_dispatch_state_conflict", 1)],
)
async def test_a_runner_held_by_an_older_generations_run_refuses_the_claim(
    uses, unknown, code, dispatching
):
    context = await setup(uses)
    await an_older_generations_run(context, unknown=unknown)
    opens = counted_opens(context)

    with pytest.raises(RunnerRefused) as refused:
        async with asyncio.timeout(5):
            await context.service.claim(context.signed("/runner/v1/claim"))

    assert refused.value.code == code
    assert len(opens) <= 1
    assert await dispatching_on_runner(context) == dispatching


def refusal_lines(caplog, code):
    return [
        r.getMessage()
        for r in caplog.records
        if r.name.startswith("aweb_secrets") and code in r.getMessage()
    ]


async def test_a_run_fence_refusal_leaves_one_value_free_log_line(uses, caplog):
    context = await setup(uses)
    newer = replace(context.uses.grant, generation=context.uses.grant.generation + 1)
    async with uses.world.db.transaction() as tx:
        await context.arguments["fence"].admit(tx, newer)

    with caplog.at_level("WARNING"):
        refused = await submit(context, REQUESTER, "mine-stale")

    assert refused.body["code"] == "generation_superseded"
    [line] = refusal_lines(caplog, "generation_superseded")
    assert "mine-stale" not in line and context.job.job_id not in line


async def test_a_run_context_refusal_leaves_one_value_free_log_line(uses, caplog):
    context = await setup(uses)
    assert (await submit(context, REQUESTER, "mine-0")).body["state"] == "admitted"
    await uses.world.db.execute(
        "UPDATE {{tables.idempotency_keys}} SET expires_at=now()-interval '1 second'"
    )

    with caplog.at_level("WARNING"):
        refused = await submit(context, REQUESTER, "mine-0")

    assert refused.body["code"] == "idempotency_expired"
    [line] = refusal_lines(caplog, "idempotency_expired")
    assert "mine-0" not in line and context.job.job_id not in line
