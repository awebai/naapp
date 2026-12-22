"""One member cannot hold a runner against the rest of the installation.

A runner releases one assignment at a time (runner protocol). Other members'
runs queue while one runs, and members take turns at the queue.
"""

import json
from dataclasses import replace

from aweb_naapp.hooks.commitment import RequestBytes
from aweb_naapp.runtime.authorization import Authorization

from aweb_secrets import records
from aweb_secrets.grant import GrantRecord
from aweb_secrets.member_types import MemberSubmission
from aweb_secrets.runner_protocol import canonical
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
