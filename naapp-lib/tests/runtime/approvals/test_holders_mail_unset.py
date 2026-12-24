"""Holders with mail unset (aweb-aekf): a holder designated without a notice
contact needs no mail, so a single owner works; a replacement that owes a
recovery notice to a proven contact refuses, naming the reason, and leaves the
holding as it was."""

from __future__ import annotations

import pytest

from aweb_naapp.email import MailNotConfigured
from aweb_naapp.runtime.passkeys import NoticeKind
from tests.runtime.approvals.test_human_role_holders import (
    NOTICE,
    designate,
    holder,
    holding,
    log_in,
    replace,
)
from tests.runtime.approvals.test_human_role_holders import pw as pw  # noqa: F401 (the fixture)


async def test_a_holder_without_a_notice_contact_is_designated_and_replaced_with_mail_unset(pw):
    pw.contacts.configured = False
    first = holder()
    designated = await designate(pw, first)
    assert designated.notices == ()
    assert (await log_in(pw, first)).subject == designated.approver.subject

    replaced = await replace(pw, holder())

    assert replaced.notices == ()


async def test_a_replacement_owing_a_recovery_notice_refuses_until_mail_is_set(pw):
    """The designation stores its notice contact with mail unset; the recovery
    that owes that contact a notice refuses by name and writes nothing, and
    once mail is set it succeeds and the notice reaches the stored contact."""
    pw.contacts.configured = False
    first = holder()
    designated = await designate(pw, first, notice=NOTICE)
    assert designated.notices == ()
    before = await pw.audit.rows()

    with pytest.raises(MailNotConfigured, match="mail not configured"):
        await replace(pw, holder(), notice=NOTICE)

    assert await pw.audit.rows() == before
    assert (await holding(pw)).subject == designated.approver.subject
    assert (await log_in(pw, first)).subject == designated.approver.subject

    pw.contacts.configured = True
    replaced = await replace(pw, holder(), notice=NOTICE)
    await pw.passkeys.deliver(replaced)
    assert [n.kind for n in pw.contacts.notices[NOTICE]] == [NoticeKind.RECOVERY_STARTED]
