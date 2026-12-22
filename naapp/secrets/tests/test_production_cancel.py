"""A member withdraws its own waiting request through the production root.

A use or a run that still waits for approval is cancelled: its approval is
revoked, nothing is dispatched afterwards and the owner has nothing left to
decide. One that was admitted is past withdrawal and keeps its state.
"""

import json
from uuid import uuid4

import pytest

from tests.test_production_bootstrap import approval_request
from tests.test_production_bootstrap import root as root
from tests.test_production_dispatch import admitted_run, decide_run, member_replay
from tests.test_production_settlement import member_post, member_status


async def cancel(root, request_id):
    return await member_post(root, f"/v1/requests/{request_id}/cancel", {})


@pytest.mark.parametrize("kind", ["use", "run"])
async def test_a_member_cancels_its_own_request_that_awaits_approval(root, kind):
    service, client, configured, *_ = root
    db = service.runtime.db()
    pending = await approval_request(root, kind)
    request_id = json.loads(pending.raw)["request_id"]
    ref = pending.reply["request_ref"]
    assert (await member_status(root, ref)).json()["state"] == "awaiting_approval"

    for _ in range(2):
        cancelled = await cancel(root, request_id)
        assert cancelled.status_code == 200, cancelled.text
        assert cancelled.json()["state"] == "cancelled"
        assert cancelled.json()["request_ref"] == ref

    assert (await member_status(root, ref)).json()["state"] == "cancelled"
    assert await db.fetch_value("SELECT state FROM dispatches") == "cancelled"
    approvals = await db.fetch_all("SELECT state FROM approvals")
    assert approvals and {row["state"] for row in approvals} == {"revoked"}
    decided = await db.fetch_all(
        "SELECT payload->>'approval_decision' AS decision FROM broker_use_events"
        " WHERE action='approval_decided'"
    )
    assert decided and {row["decision"] for row in decided} == {"revoked"}
    # The same request sent again is not admitted, and the owner's link is dead.
    again = await member_replay(root, pending)
    assert again.status_code != 202 and again.json()["state"] not in {"admitted", "completed"}
    assert await db.fetch_value("SELECT state FROM dispatches") == "cancelled"
    assert await db.fetch_value("SELECT count(*) FROM dispatches") == 1


async def test_an_admitted_run_is_past_cancelling_and_keeps_its_state(root):
    service, *_ = root
    db = service.runtime.db()
    pending = await admitted_run(root)
    request_id = json.loads(pending.raw)["request_id"]

    refused = await cancel(root, request_id)

    assert refused.status_code == 409
    assert refused.json()["state"] == "admitted"
    assert await db.fetch_value("SELECT state FROM dispatches") == "admitted"
    assert (await member_status(root, pending.reply["request_ref"])).json()["state"] == "admitted"


async def test_cancelling_a_request_that_is_not_the_members_finds_nothing(root):
    refused = await cancel(root, uuid4().hex)
    assert refused.status_code == 404


async def test_cancelling_after_the_approver_rejected_reports_the_rejection(root):
    service, *_ = root
    pending = await decide_run(root, decision="reject")
    request_id = json.loads(pending.raw)["request_id"]

    refused = await cancel(root, request_id)

    assert refused.status_code == 409
    assert refused.json()["state"] == "refused" and refused.json()["code"] == "approval_denied"
    db = service.runtime.db()
    assert await db.fetch_value("SELECT state FROM dispatches") == "approval_denied"
    assert await db.fetch_value("SELECT state FROM approvals") == "rejected"
