"""A restored content database never accepts an owner act again, and never
serves a console session closed after its backup (aweb-acyp head 5b-3;
naapp-review design reads 8a8c8a0e F2 and 5b-3).

The owner act's nonce is deferred in the act's transaction: an act that
commits is never accepted twice, however the database is restored; one never
confirmed, or rolled back, leaves its nonce unburnt, so the owner can retry it.
"""

from __future__ import annotations

from dataclasses import replace

import pytest
import pytest_asyncio
from aweb_naapp_testing.owner_acts import designation_subject

from aweb_naapp.hooks.owner_act import Refused
from tests.runtime.approvals.support import SCOPE
from tests.runtime.approvals.test_passkey_restore import Restorable, RolledBack, _world

CONTACT = "human@example.com"


@pytest_asyncio.fixture
async def world(test_db_factory, registry) -> Restorable:
    built = await _world(test_db_factory, registry)
    # The owner's verifier consumes nonces in the app's database and defers
    # them to the app's restore ledger.
    owner = replace(built.pw.owner, reductions=built.reductions, nonces=built.db)
    built.pw.owner = owner.for_acts(owner.verifier.acts)
    return built


async def _designate(world: Restorable, prepared, *, roll_back: bool = False) -> None:
    subject = designation_subject(SCOPE, CONTACT)
    try:
        async with world.reductions.transaction(world.db) as tx:
            evidence = await world.pw.owner.consume(tx, prepared, subject)
            await world.pw.passkeys.designate(tx, scope=SCOPE, contact=CONTACT, evidence=evidence)
            if roll_back:
                raise RolledBack()
    except RolledBack:
        return


async def _prepared(world: Restorable):
    return await world.pw.owner.prepare("app-role.designate", designation_subject(SCOPE, CONTACT))


async def test_an_owner_act_is_never_accepted_again_after_a_restore(world):
    taken = await world.backup()
    prepared = await _prepared(world)
    await _designate(world, prepared)

    await world.put_back(taken)
    await world.restore.reapply()  # the next start

    with pytest.raises(Refused) as replayed:
        await _designate(world, prepared)
    assert replayed.value.code == "nonce_reused"
    assert await world.pw.passkeys.designated_approver(SCOPE) is None


async def test_an_owner_act_never_confirmed_can_be_retried(world):
    taken = await world.backup()
    prepared = await _prepared(world)
    await _designate(world, prepared)
    await world.crash_before_confirmation("owner-act-nonce-consumed")

    await world.put_back(taken)
    await world.restore.reapply()

    await _designate(world, prepared)
    assert await world.db.fetch_value(
        "SELECT count(*) FROM {{tables.passkey_approvers}} WHERE scope = $1", SCOPE
    ) == 1


async def test_an_owner_act_rolled_back_burns_no_nonce_at_the_next_start(world):
    prepared = await _prepared(world)
    await _designate(world, prepared, roll_back=True)

    await world.restore.reapply()

    await _designate(world, prepared)
    assert await world.db.fetch_value(
        "SELECT count(*) FROM {{tables.passkey_approvers}} WHERE scope = $1", SCOPE
    ) == 1
