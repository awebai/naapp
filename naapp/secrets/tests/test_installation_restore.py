"""An uninstalled installation stays destroyed after any restore (aweb-acyp
5b-3 item 3; secrets 9d4cb0f2, naapp-review aae873c8 and 891b57f1).

The retirement is a restore tombstone. A backup taken at the last moment
before the uninstall is put back and the next start reapplies the ledger: the
installation's sealed values, credentials, sessions and pins are gone again,
whatever the registry answers later, and nothing can use it. A reducer runs at
every start, so plain restarts after a reinstall touch nothing of the new
installation.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from aweb_naapp.restore_ledger import Reductions, RestoreLedger, RestoringManager
from aweb_naapp.roles import assign, has_role
from aweb_naapp.runtime.installation import InstallationRefused

from aweb_secrets.app import installation_fence
from tests.test_authority_restore import world as world
from tests.test_reinstall import (
    ALICE,
    APP,
    OWNER,
    TEAM,
    PrincipalKey,
    TeamServer,
    _grant,
)
from tests.test_reinstall import db as db
from tests.test_reinstall import schema_template as schema_template
from tests.test_uninstall_cleanup import staged

MATERIAL = ("sealed_versions", "passkey_credentials", "console_sessions")
BOB = PrincipalKey(team_id=TEAM, principal_did="did:aw:bob")


async def _backup(db) -> dict[str, list]:
    tables = await db.fetch_all(
        "SELECT table_name FROM information_schema.tables"
        " WHERE table_schema = $1 AND table_type = 'BASE TABLE'",
        db.schema,
    )
    return {
        row["table_name"]: await db.fetch_all(f'SELECT * FROM "{db.schema}"."{row["table_name"]}"')
        for row in tables
    }


async def _put_back(db, taken) -> None:
    async with db.transaction() as tx:
        await tx.execute("SET LOCAL session_replication_role = replica")
        for table, rows in taken.items():
            name = f'"{db.schema}"."{table}"'
            await tx.execute(f"DELETE FROM {name}")
            for row in rows:
                columns = ", ".join(f'"{c}"' for c in row.keys())
                marks = ", ".join(f"${i}" for i in range(1, len(row) + 1))
                await tx.execute(
                    f"INSERT INTO {name} ({columns}) OVERRIDING SYSTEM VALUE VALUES ({marks})",
                    *row.values(),
                )


async def _counts(db) -> dict[str, int]:
    return {t: await db.fetch_value(f"SELECT count(*) FROM {{{{tables.{t}}}}}") for t in MATERIAL}


def _restoring_fence(restore: RestoreLedger, grants):
    """The fence as production composes it: on the restoring manager, with the
    app's restore ledger."""
    return installation_fence(
        RestoringManager(restore),
        app_id=APP,
        grants=grants,
        reductions=Reductions(restore, max_backup_age=timedelta(days=30)),
    )


@pytest.mark.parametrize("registry_after", ["uninstalled", "key not registered"])
async def test_an_uninstalled_installation_stays_destroyed_after_a_restore(world, registry_after):
    _, authority = await staged(world)
    fence = _restoring_fence(world.restore, authority)
    team = world.admitted.team_id
    assert all(count > 0 for count in (await _counts(world.db)).values())
    taken = await _backup(world.db)  # the last moment before the uninstall

    authority.state = "uninstalled"
    await fence.refresh(team)
    assert set((await _counts(world.db)).values()) == {0}

    await _put_back(world.db, taken)
    assert all(count > 0 for count in (await _counts(world.db)).values())
    if registry_after == "key not registered":
        authority.grant = None
    await world.restore.reapply()  # the next start, at once

    assert set((await _counts(world.db)).values()) == {0}
    with pytest.raises(InstallationRefused):
        await fence.permit(team)


async def test_a_key_rotation_after_the_restore_rewraps_nothing_of_the_retired_installation(world):
    _, authority = await staged(world)
    fence = _restoring_fence(world.restore, authority)
    taken = await _backup(world.db)
    authority.state = "uninstalled"
    await fence.refresh(world.admitted.team_id)
    await _put_back(world.db, taken)
    await world.restore.reapply()

    await world.custody.rotate()

    assert await world.db.fetch_value(
        "SELECT count(*) FROM {{tables.sealed_versions}} WHERE installation_id = $1",
        world.admitted.installation_id,
    ) == 0


async def _reinstalled(db, test_db_factory):
    restore = RestoreLedger(
        db, await test_db_factory.create_db(suffix="reinstall_ledger"), name="custody ledger"
    )
    await restore.migrate()
    server = TeamServer()
    fence = _restoring_fence(restore, server)
    restoring = RestoringManager(restore)
    async with restoring.transaction() as tx:
        await fence.admit(tx, _grant("inst_old", 1))
        await assign(tx, ALICE, OWNER)
    return restore, fence, server, restoring


async def test_plain_restarts_after_a_reinstall_keep_the_new_installations_roles(
    db, test_db_factory
):
    restore, fence, server, restoring = await _reinstalled(db, test_db_factory)
    server.grant = _grant("inst_new", 2)
    async with restoring.transaction() as tx:
        await fence.admit(tx, _grant("inst_new", 2))
        await assign(tx, BOB, OWNER)

    await restore.reapply()  # a start
    await restore.reapply()  # and another

    assert await has_role(db, BOB, OWNER)
    assert not await has_role(db, ALICE, OWNER)


async def test_a_pre_uninstall_backup_restored_after_a_reinstall_retires_only_the_old_installation(
    db, test_db_factory
):
    restore, fence, server, restoring = await _reinstalled(db, test_db_factory)
    taken = await _backup(db)
    server.grant = _grant("inst_new", 2)
    async with restoring.transaction() as tx:
        await fence.admit(tx, _grant("inst_new", 2))

    await _put_back(db, taken)
    assert await has_role(db, ALICE, OWNER)
    await restore.reapply()

    assert not await has_role(db, ALICE, OWNER)
    async with restoring.transaction() as tx:
        await fence.admit(tx, _grant("inst_new", 2))
        await assign(tx, BOB, OWNER)
    assert await has_role(db, BOB, OWNER)
