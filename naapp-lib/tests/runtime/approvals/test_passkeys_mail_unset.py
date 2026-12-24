"""With mail unset (aweb-aekf), every passkey act that owes mail refuses,
naming the reason, and rolls back whole: an enrolment link, a reissued link,
a contact change's proof and notices. Nothing is recorded, audited or sent."""

from __future__ import annotations

import pytest

from aweb_naapp.email import MailNotConfigured
from tests.runtime.approvals.support import SCOPE
from tests.runtime.approvals.test_passkeys import (
    designate,
    enrol,
    finance_approver,
    owner_changes_contact,
)
from tests.runtime.approvals.test_passkeys import pw as pw  # noqa: F401 (the fixture)


async def test_a_designation_that_owes_an_enrolment_link_refuses_and_rolls_back(pw):
    pw.contacts.configured = False
    before = await pw.audit.rows()

    with pytest.raises(MailNotConfigured, match="mail not configured"):
        await designate(pw, "human@example.com")

    assert await pw.audit.rows() == before
    assert pw.contacts.inbox == {}
    assert await pw.passkeys.designated_approver(SCOPE) is None


async def test_a_reissued_enrolment_link_refuses_and_rolls_back(pw):
    await designate(pw, "human@example.com")
    pw.contacts.configured = False
    before = await pw.audit.rows()

    with pytest.raises(MailNotConfigured):
        async with pw.passkeys.db.transaction() as tx:
            await pw.passkeys.reissue_enrolment(tx, scope=SCOPE)

    assert await pw.audit.rows() == before


async def test_a_recovery_that_owes_notices_refuses_and_rolls_back(pw):
    await enrol(pw, "human@example.com")
    pw.contacts.configured = False
    before = await pw.audit.rows()

    with pytest.raises(MailNotConfigured):
        await designate(pw, "new-phone@example.com")

    assert await pw.audit.rows() == before
    assert pw.contacts.notices.get("human@example.com", []) == []


async def test_a_contact_change_refuses_and_rolls_back(pw):
    await finance_approver(pw)
    pw.contacts.configured = False
    before = await pw.audit.rows()

    with pytest.raises(MailNotConfigured):
        await owner_changes_contact(pw, "approvers.finance", "finance-new@example.com", attempt=2)

    assert await pw.audit.rows() == before
    assert pw.contacts.proofs == {}
    assert (await pw.passkeys.designated_approver("approvers.finance")).contact == (
        "finance@example.com"
    )
