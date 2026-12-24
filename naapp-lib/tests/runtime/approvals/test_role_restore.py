"""A restored content database never serves a role assignment removed after
its backup (aweb-acyp head 5c; design note section 8.8 item 1, naapp-review
83d1b853).

A removal is a restore tombstone naming the assignment's own never-reused
``assignment_id``. Ending a human-role holding removes its assignment the same
way: a holding is its assignment and its record together, so a record whose
assignment is gone is not held, whatever its ``ended_in``. A reducer runs at
every start, so plain restarts after a re-assignment touch nothing of it.
"""

from __future__ import annotations

import asyncpg
import pytest

from aweb_naapp.roles import (
    ASSIGNMENT_REMOVED,
    MIGRATIONS_MODULE,
    PrincipalKey,
    apply_roles_migrations,
    assign,
    has_role,
    unassign,
)
from tests.runtime.approvals.test_human_role_holders import (
    PRINCIPAL,
    TEAM_ID,
    holder,
    holding,
    revoke,
)
from tests.runtime.approvals.test_passkey_restore import (
    Restorable,
    _designate_holder,
)
from tests.runtime.approvals.test_passkey_restore import holders as holders

MEMBER = PrincipalKey(team_id=TEAM_ID, principal_did="did:aw:3Xr8nYo5lQ0sU2wZ6aB9cD4eF7")
ROLE = "example.deployers"


async def _assign(world: Restorable) -> None:
    async with world.reductions.transaction(world.db) as tx:
        await assign(tx, MEMBER, ROLE)


async def _unassign(world: Restorable) -> None:
    async with world.reductions.transaction(world.db) as tx:
        await unassign(tx, MEMBER, ROLE, reductions=world.reductions)


async def _entries(world: Restorable) -> int:
    return await world.ledger.fetch_value(
        "SELECT count(*) FROM {{tables.restore_entries}} WHERE kind = $1", ASSIGNMENT_REMOVED
    )


async def test_a_role_removed_after_the_backup_stays_removed(holders):
    world = holders
    await _assign(world)
    taken = await world.backup()
    await _unassign(world)

    await world.put_back(taken)
    assert await has_role(world.db, MEMBER, ROLE)
    await world.restore.reapply()

    assert not await has_role(world.db, MEMBER, ROLE)


async def test_a_role_assigned_again_after_its_removal_survives_every_start(holders):
    world = holders
    await _assign(world)
    await _unassign(world)
    await _assign(world)

    await world.restore.reapply()
    await world.restore.reapply()

    assert await has_role(world.db, MEMBER, ROLE)


async def test_a_removal_never_confirmed_is_completed(holders):
    world = holders
    await _assign(world)
    taken = await world.backup()
    await _unassign(world)
    await world.crash_before_confirmation(ASSIGNMENT_REMOVED)

    await world.put_back(taken)
    await world.restore.reapply()

    assert not await has_role(world.db, MEMBER, ROLE)


async def test_a_removal_rolled_back_records_nothing(holders):
    world = holders
    await _assign(world)
    with pytest.raises(RuntimeError):
        async with world.reductions.transaction(world.db) as tx:
            await unassign(tx, MEMBER, ROLE, reductions=world.reductions)
            raise RuntimeError("a later step of the act fails")

    assert await _entries(world) == 0
    await world.restore.reapply()
    assert await has_role(world.db, MEMBER, ROLE)


async def test_a_revoked_holding_stays_ended_and_a_new_holding_stands(holders):
    world = holders
    await _designate_holder(world, holder())
    taken = await world.backup()
    async with world.reductions.transaction(world.db) as tx:
        await revoke(world.pw, tx)

    await world.put_back(taken)
    assert (await holding(world.pw)) is not None
    await world.restore.reapply()

    # The record is back with ended_in NULL; without its assignment it is not held.
    assert await world.db.fetch_value(
        "SELECT ended_in IS NULL FROM {{tables.role_holdings}} WHERE principal_did = $1",
        PRINCIPAL,
    )
    assert (await holding(world.pw)) is None

    await _designate_holder(world, holder())
    await world.restore.reapply()  # the next start
    assert (await holding(world.pw)) is not None


async def _before_assignment_ids(world: Restorable) -> None:
    """The content as a backup taken before migration 004 holds it: no
    assignment_id column and no record of the migration."""
    async with world.db.transaction() as tx:
        await tx.execute("ALTER TABLE {{tables.role_assignments}} DROP COLUMN assignment_id")
        await tx.execute(
            "DELETE FROM {{tables.schema_migrations}} WHERE module_name = $1 AND filename = $2",
            MIGRATIONS_MODULE,
            "004_assignment_id.sql",
        )


async def test_a_role_removed_after_a_backup_older_than_its_identity_stays_removed(holders):
    """naapp-review 83d1b853 (1): the assignment existed before migration 004
    ran, the backup was taken then, and the removal came after. Every
    database that migrates the row gives it the same id, so the restored row
    migrated again is the one the tombstone names. The start migrates before
    it reapplies: reapplying first refuses, it never serves."""
    world = holders
    await _before_assignment_ids(world)
    async with world.db.transaction() as tx:
        await tx.execute(
            "INSERT INTO {{tables.role_assignments}} (team_id, principal_did, role)"
            " VALUES ($1, $2, $3)",
            MEMBER.team_id,
            MEMBER.principal_did,
            ROLE,
        )
    taken = await world.backup()
    await apply_roles_migrations(world.db)  # the deploy
    await _unassign(world)

    await world.put_back(taken)
    await _before_assignment_ids(world)
    with pytest.raises(asyncpg.UndefinedColumnError):
        await world.restore.reapply()
    await apply_roles_migrations(world.db)  # the next start: migrations, then reapply
    await world.restore.reapply()

    assert not await has_role(world.db, MEMBER, ROLE)
