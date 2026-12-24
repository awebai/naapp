"""With mail unset (aweb-aekf), an approval that owes a mailed link refuses
before it is recorded, naming the reason; one confirmed in place owes no mail
and works. Nothing is recorded, audited or sent by a refused act."""

from __future__ import annotations

import pytest

from aweb_naapp.email import MailNotConfigured
from aweb_naapp.runtime.approvals import ApprovalState
from tests.runtime.approvals.support import APPROVER, World, policy
from tests.runtime.approvals.test_approvals import REQUEST


async def _approvals(world: World) -> int:
    return await world.store.db.fetch_value("SELECT count(*) FROM {{tables.approvals}}")


async def test_an_approval_that_owes_a_mailed_link_refuses_before_it_is_recorded(world: World):
    world.mailbox.configured = False

    with pytest.raises(MailNotConfigured, match="mail not configured"):
        await world.approvals.mint(request=REQUEST, policy_ref="send-charge", requested_by="agent-1")

    assert await _approvals(world) == 0
    assert await world.audit.kinds() == []
    assert world.mailbox.sent == []


async def test_inside_a_callers_transaction_the_refusal_rolls_the_whole_act_back(world: World):
    world.mailbox.configured = False

    with pytest.raises(MailNotConfigured):
        async with world.store.db.transaction() as tx:
            await world.audit.emit_marker(tx)
            await world.approvals.mint(
                request=REQUEST, policy_ref="send-charge", requested_by="agent-1", tx=tx
            )

    assert await _approvals(world) == 0
    assert await world.audit.kinds() == []


async def test_an_approval_confirmed_in_place_owes_no_mail_and_works(world: World):
    world.mailbox.configured = False
    world.policies.set(policy(allow_requester_approval=True))

    view = await world.approvals.mint(
        request=REQUEST,
        policy_ref="send-charge",
        requested_by=APPROVER.subject,
        in_place=APPROVER.subject,
    )

    approval = await world.approvals.for_request(view.request_id)
    assert approval.state is ApprovalState.PENDING
    assert world.mailbox.sent == []


async def test_mail_lost_after_the_commit_is_raised_and_logged_not_recorded_as_failed(
    world: World, caplog: pytest.LogCaptureFixture
):
    # Can't happen while the check guards every mint; if it ever does, the
    # approval has committed, so the operator must see it in the log.
    async def unset(*_: object) -> None:
        raise MailNotConfigured()

    world.mailbox.deliver_approval_link = unset  # type: ignore[method-assign]

    with pytest.raises(MailNotConfigured):
        await world.approvals.mint(request=REQUEST, policy_ref="send-charge", requested_by="agent-1")

    assert await _approvals(world) == 1
    assert [r.levelname for r in caplog.records if r.name == "aweb_naapp.runtime.approvals.service"] == [
        "ERROR"
    ]
