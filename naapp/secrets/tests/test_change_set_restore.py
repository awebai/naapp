"""A refused change set leaves no destroy for a restart to apply (aweb-acyp
head 4b; naapp-review F1 on #148).

The world's custody records to a restore ledger in a database of its own.
Each confirmation runs in custody's restore transaction, as the console's
does, so the destroys it makes reach the ledger only if it completes.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import timedelta

import asyncpg
import pytest
from aweb_naapp.restore_ledger import RestoreLedger

from aweb_secrets.custody.opening import active_binding
from aweb_secrets.custody.restore import CustodyLedger
from tests.test_change_set_onepassword import (
    apply,
    binding_item,
    initial,
    pending,
    staged,
    token_item,
)
from tests.test_change_sets import World, build_world


@pytest.fixture
async def ledger_world(
    change_set_databases, test_db_factory, tmp_path, passkey_origin
) -> AsyncIterator[World]:
    db, registry_db = change_set_databases
    restore = RestoreLedger(
        db, await test_db_factory.create_db(suffix="change_set_ledger"), name="custody ledger"
    )
    custody_ledger = CustodyLedger(restore, max_backup_age=timedelta(days=30))
    await restore.migrate()
    async with build_world(
        db, registry_db, tmp_path, origin=passkey_origin, custody_ledger=custody_ledger
    ) as world:
        world.restore = restore
        yield world


async def test_a_refused_backend_replacement_destroys_nothing_at_the_next_start(ledger_world):
    w = ledger_world
    scope, record, old_token, old, _, first, _ = await initial(w)
    await apply(w, first)
    _, new_token, _, _ = await staged(w, create=False)
    change, _ = await pending(w, scope, [token_item(new_token)], [new_token])
    # The replacement destroys the dependent's binding and the old token, then
    # a later step of the same confirmation fails, so it is refused.
    await w.db.execute(
        "ALTER TABLE {{tables.outbox_events}} ADD CONSTRAINT reject_new_governance"
        " CHECK(kind <> 'post-governance-hook') NOT VALID"
    )
    with pytest.raises(asyncpg.CheckViolationError):
        await apply(w, change)

    await w.restore.reapply()  # the next start

    assert (await active_binding(w.db, old.context)).credential_context == old_token
    await w.custody.backend_credential_opener.open(old_token)


async def test_a_refused_rebinding_destroys_nothing_at_the_next_start(ledger_world):
    w = ledger_world
    scope, _, token, binding, _, first, _ = await initial(w)
    await apply(w, first)
    _, _, replacement, _ = await staged(w, token=token, create=False)
    rebind, _ = await pending(w, scope, [binding_item(replacement)], [replacement.context])
    await w.db.execute(
        "ALTER TABLE {{tables.outbox_events}} ADD CONSTRAINT reject_new_governance"
        " CHECK(kind <> 'post-governance-hook') NOT VALID"
    )
    with pytest.raises(asyncpg.CheckViolationError):
        await apply(w, rebind)

    await w.restore.reapply()

    assert (await active_binding(w.db, binding.context)).credential_context == token


async def test_a_refused_reconciliation_destroys_nothing_at_the_next_start(ledger_world):
    from tests.test_onepassword_reconciliation import observe, reconciler

    w = ledger_world
    _, _, _, old, _, first, _ = await initial(w)
    await apply(w, first)
    observation = await observe(w, old.context)
    await w.db.execute(
        "ALTER TABLE {{tables.outbox_events}} ADD CONSTRAINT reject_observation CHECK ("
        "convert_from(payload,'UTF8') NOT LIKE '%resource.version_observed%')"
    )
    with pytest.raises(asyncpg.CheckViolationError):
        await reconciler(w).reconcile(observation, admitted=w.admitted)

    await w.restore.reapply()

    assert (await active_binding(w.db, old.context)).version_ref == old.version_ref
