"""The second presentation (aweb-aejz): the requester, signed in to the app's
own console, decides their own approval in place, with a fresh assertion and no
link. The assertion over the frozen request is still the authority; the session
only locates the candidate, and only the requester's own candidate.
"""

from __future__ import annotations

from aweb_naapp.runtime.approvals import (
    ApprovalState,
    Assurance,
    Decision,
    Refusal,
    SessionPresentation,
)
from tests.runtime.approvals.support import APPROVER, SCOPE, World, policy, sign
from tests.runtime.approvals.test_approvals import REQUEST, link_of, refusal

OWN = SessionPresentation(scope=SCOPE, subject=APPROVER.subject)


async def _own(world: World):
    """An approval the approver requested and may decide themselves."""
    world.policies.set(policy(allow_requester_approval=True))
    view = await world.approvals.mint(
        request=REQUEST, policy_ref="send-charge", requested_by=APPROVER.subject
    )
    return await world.approvals.for_request(view.request_id)


async def _decide(world: World, approval, *, key=None, **presentation):
    issued = await world.approvals.challenge(
        approval.approval_id, Decision.APPROVE, Assurance.PASSKEY, **presentation
    )
    proof = sign(key or world.approver_key, APPROVER.subject, issued)
    return await world.approvals.decide(
        approval.approval_id, Decision.APPROVE, Assurance.PASSKEY, proof, **presentation
    )


async def test_the_requester_decides_their_own_approval_in_place(world: World):
    approval = await _own(world)
    token = link_of(world, approval)

    decided = await _decide(world, approval, session=OWN)

    assert decided.state is ApprovalState.APPROVED
    assert decided.decided_by is not None and decided.decided_by.subject == APPROVER.subject
    # Single use: the decision spends every link, including the unused mailed one.
    assert await refusal(world.approvals.open_link(token)) is Refusal.LINK_UNAVAILABLE


async def test_a_candidate_who_did_not_request_it_cannot_present_a_session(world: World):
    view = await world.approvals.mint(
        request=REQUEST, policy_ref="send-charge", requested_by="agent-1"
    )
    approval = await world.approvals.for_request(view.request_id)

    assert await refusal(_decide(world, approval, session=OWN)) is Refusal.PRESENTATION_MISMATCH
    assert (await world.approvals.get(approval.approval_id)).state is ApprovalState.PENDING


async def test_a_session_of_another_scope_or_subject_is_not_the_candidate(world: World):
    approval = await _own(world)
    for session in (
        SessionPresentation(scope="other-scope", subject=APPROVER.subject),
        SessionPresentation(scope=SCOPE, subject="someone-else"),
    ):
        assert await refusal(_decide(world, approval, session=session)) is (
            Refusal.PRESENTATION_MISMATCH
        )


async def test_a_call_presents_a_link_or_a_session_never_both(world: World):
    approval = await _own(world)

    both = _decide(world, approval, session=OWN, link_token=link_of(world, approval))

    assert await refusal(both) is Refusal.PRESENTATION_MISMATCH


async def test_the_session_never_replaces_the_assertion(world: World):
    approval = await _own(world)

    forged = _decide(world, approval, session=OWN, key=world.approver_session_key)

    assert await refusal(forged) in (Refusal.AUTHENTICATION_FAILED, Refusal.APPROVER_MISMATCH)
    assert (await world.approvals.get(approval.approval_id)).state is ApprovalState.PENDING


async def test_a_session_is_refused_where_the_policy_forbids_requester_approval(world: World):
    # Four-eyes rests on this: once the policy excludes the requester, their
    # session locates a candidate who may not decide.
    approval = await _own(world)
    world.policies.set(policy(allow_requester_approval=False))

    refused = await refusal(_decide(world, approval, session=OWN))

    assert refused in (Refusal.PRESENTATION_MISMATCH, Refusal.NO_ELIGIBLE_APPROVER)
    assert (await world.approvals.get(approval.approval_id)).state is ApprovalState.PENDING
