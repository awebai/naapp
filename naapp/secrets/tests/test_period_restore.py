"""A restored content database never serves a secret, an installation or a
runner key that was disabled or ended after its backup (aweb-acyp head 5d;
design read agreed with naapp-review, f94d800d).

These are states an owner can reverse. Each enabled period of a secret or an
installation, and each registration of a runner's keys, has its own
never-reused id, and the reduction names the period it ended. A reducer runs
at every start, so a re-enable or a new registration, which draws a new id, is
never touched by an earlier period's tombstone. Re-enabling records nothing: a
restore from before a later re-enable comes up disabled, and the owner
re-enables.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta

import asyncpg
import pytest
from aweb_naapp.restore_ledger import RestoreLedger
from pgdbm import AsyncMigrationManager

from aweb_secrets.containment_state import ContainmentRefused, require_enabled
from aweb_secrets.custody import CustodyUnavailable
from aweb_secrets.runners import active_runner, deregister_runner, replace_runner
from aweb_secrets.tombstones import (
    INSTALLATION_DISABLED,
    RUNNER_REGISTRATION_ENDED,
    SECRET_DISABLED,
    Tombstones,
)
from tests.restore_support import backup, restore
from tests.test_authority_restore import uses as uses
from tests.test_authority_restore import world as world
from tests.test_change_sets import MIGRATIONS_PATH, MODULE_NAME
from tests.test_containment import seal
from tests.test_containment_service import act, service
from tests.test_runners import NOW, keys, redeem, setup_runner
from tests.test_use_approval_lineage import INSTALLATION_ID, SECRET_ID, TEAM, seed

SECRET_STATE = "SELECT state FROM {{tables.secrets}} WHERE secret_id = $1"
SECRET_TABLES = ("secrets", "custody_secrets")


async def _pending(ledger: RestoreLedger, kind: str) -> None:
    """Leave the act's entries as a crash between the ledger commit and the
    content commit leaves them: pending, with no marker."""
    await ledger.ledger.execute(
        "UPDATE {{tables.restore_entries}} SET state = 'pending' WHERE kind = $1", kind
    )


async def _reenable_secret(uses, svc) -> None:
    async with uses.world.tombstones.transaction(uses.world.db) as tx:
        await uses.world.fence.admit(tx, uses.grant)
        await svc.prepare_replacements(
            tx, installation_id=INSTALLATION_ID, team_id=TEAM, secret_ids=(SECRET_ID,)
        )
        await svc.reenable(
            tx,
            installation_id=INSTALLATION_ID,
            team_id=TEAM,
            target_kind="secret",
            target_ref="staging-api",
        )


async def _reenable_installation(uses, svc) -> None:
    async with uses.world.tombstones.transaction(uses.world.db) as tx:
        await uses.world.fence.admit(tx, uses.grant)
        await svc.reenable(
            tx,
            installation_id=INSTALLATION_ID,
            team_id=TEAM,
            target_kind="installation",
            target_ref=INSTALLATION_ID,
        )


async def _installation_enabled(db) -> bool:
    async with db.transaction() as tx:
        try:
            await require_enabled(tx, INSTALLATION_ID, TEAM)
        except ContainmentRefused:
            return False
    return True


# --- A secret ----------------------------------------------------------------


async def test_a_secret_disabled_after_the_backup_stays_disabled(uses):
    db = uses.world.db
    await seed(uses)
    svc = await service(uses)
    sealed = await seal(uses, SECRET_ID)
    taken = await backup(db, *SECRET_TABLES)
    await act(svc, uses, "disable-secret", SECRET_ID)

    await restore(db, taken)
    assert await db.fetch_value(SECRET_STATE, SECRET_ID) == "active"
    assert await uses.world.custody.opener.open(sealed) is not None
    await uses.world.restore.reapply()

    assert await db.fetch_value(SECRET_STATE, SECRET_ID) == "disabled"
    with pytest.raises(CustodyUnavailable):
        await uses.world.custody.opener.open(sealed)


async def test_a_start_touches_nothing_of_a_secret_already_disabled(uses):
    """A reducer runs at every start, so on a database that already shows the
    act it changes no row and no timestamp, and discards no pin again."""
    db = uses.world.db
    await seed(uses)
    svc = await service(uses)
    await seal(uses, SECRET_ID)
    await act(svc, uses, "disable-secret", SECRET_ID)

    async def rows() -> list:
        return [
            await db.fetch_all(f"SELECT * FROM {{{{tables.{table}}}}} ORDER BY 1, 2, 3")
            for table in (*SECRET_TABLES, "authority_records", "run_redaction_pins")
        ]

    shown = await rows()
    await uses.world.restore.reapply()
    await uses.world.restore.reapply()

    assert await rows() == shown


async def test_a_secret_enabled_again_survives_every_start(uses):
    db = uses.world.db
    await seed(uses)
    svc = await service(uses)
    sealed = await seal(uses, SECRET_ID)
    await act(svc, uses, "disable-secret", SECRET_ID)
    await _reenable_secret(uses, svc)

    await uses.world.restore.reapply()
    await uses.world.restore.reapply()

    assert await db.fetch_value(SECRET_STATE, SECRET_ID) == "active"
    assert await uses.world.custody.opener.open(sealed) is not None


async def test_a_restore_from_before_a_later_reenable_comes_up_disabled(uses):
    """The re-enable happened after the backup, and a restore never brings
    back what was added after it: the owner re-enables."""
    db = uses.world.db
    await seed(uses)
    svc = await service(uses)
    taken = await backup(db, *SECRET_TABLES)
    await act(svc, uses, "disable-secret", SECRET_ID)
    await _reenable_secret(uses, svc)

    await restore(db, taken)
    await uses.world.restore.reapply()

    assert await db.fetch_value(SECRET_STATE, SECRET_ID) == "disabled"


async def test_a_secret_disable_never_confirmed_is_completed(uses):
    db = uses.world.db
    await seed(uses)
    svc = await service(uses)
    taken = await backup(db, *SECRET_TABLES)
    await act(svc, uses, "disable-secret", SECRET_ID)
    await _pending(uses.world.restore, SECRET_DISABLED)

    await restore(db, taken)
    await uses.world.restore.reapply()

    assert await db.fetch_value(SECRET_STATE, SECRET_ID) == "disabled"


async def test_a_disable_racing_a_reenable_is_left_as_it_ended_by_every_start(uses):
    """Two opposite acts on one secret. Each tombstone names its own period,
    so whichever order they commit in, a start changes nothing."""
    db = uses.world.db
    await seed(uses)
    svc = await service(uses)
    await act(svc, uses, "disable-secret", SECRET_ID)

    await asyncio.gather(
        _reenable_secret(uses, svc),
        act(svc, uses, "disable-secret", SECRET_ID, "contain-again"),
    )
    ended = await db.fetch_value(SECRET_STATE, SECRET_ID)

    await uses.world.restore.reapply()
    await uses.world.restore.reapply()

    assert await db.fetch_value(SECRET_STATE, SECRET_ID) == ended


async def test_a_secret_disabled_after_a_backup_older_than_its_period_id_stays_disabled(uses):
    """The backup was taken before migration 012. The restored row, migrated
    again, gets the id the tombstone names; reapplying before the migration
    refuses, it never serves."""
    db = uses.world.db
    await seed(uses)
    svc = await service(uses)

    async def before_period_ids() -> None:
        async with db.transaction() as tx:
            for table, trigger in (
                ("secrets", "secrets_enabled_period"),
                ("containment_installations", "containment_installations_enabled_period"),
            ):
                await tx.execute(f"DROP TRIGGER {trigger} ON {{{{tables.{table}}}}}")
                await tx.execute(f"ALTER TABLE {{{{tables.{table}}}}} DROP COLUMN enabled_id")
            await tx.execute(
                "DELETE FROM {{tables.schema_migrations}} WHERE filename = $1",
                "012_enabled_periods.sql",
            )

    async def migrate() -> None:
        await AsyncMigrationManager(
            db, migrations_path=str(MIGRATIONS_PATH), module_name=MODULE_NAME
        ).apply_pending_migrations()

    await before_period_ids()
    taken = await backup(db, *SECRET_TABLES)
    await migrate()  # the deploy
    await act(svc, uses, "disable-secret", SECRET_ID)

    await restore(db, taken)
    await before_period_ids()
    with pytest.raises(asyncpg.UndefinedColumnError):
        await uses.world.restore.reapply()
    await migrate()  # the next start: migrations, then reapply
    await uses.world.restore.reapply()

    assert await db.fetch_value(SECRET_STATE, SECRET_ID) == "disabled"


# --- An installation ---------------------------------------------------------


async def test_an_installation_disabled_after_the_backup_stays_disabled(uses):
    """The backup holds no row for the installation: it had never been disabled."""
    db = uses.world.db
    await seed(uses)
    svc = await service(uses)
    taken = await backup(db, "containment_installations")
    await act(svc, uses, "disable-installation", None)

    await restore(db, taken)
    assert await _installation_enabled(db)
    await uses.world.restore.reapply()

    assert not await _installation_enabled(db)


async def test_an_installation_enabled_again_survives_every_start(uses):
    db = uses.world.db
    await seed(uses)
    svc = await service(uses)
    await act(svc, uses, "disable-installation", None)
    await _reenable_installation(uses, svc)

    await uses.world.restore.reapply()
    await uses.world.restore.reapply()

    assert await _installation_enabled(db)


async def test_an_installation_disabled_twice_names_each_period(uses):
    """A second disable ends the period the re-enable began; a restore from
    inside that period is disabled again, and one from before the first
    disable comes up disabled too."""
    db = uses.world.db
    await seed(uses)
    svc = await service(uses)
    never_disabled = await backup(db, "containment_installations")
    await act(svc, uses, "disable-installation", None)
    await _reenable_installation(uses, svc)
    second_period = await backup(db, "containment_installations")
    await act(svc, uses, "disable-installation", None, "contain-again")

    for taken in (second_period, never_disabled):
        await restore(db, taken)
        await uses.world.restore.reapply()
        assert not await _installation_enabled(db)


async def test_an_installation_disable_never_confirmed_is_completed(uses):
    db = uses.world.db
    await seed(uses)
    svc = await service(uses)
    taken = await backup(db, "containment_installations")
    await act(svc, uses, "disable-installation", None)
    await _pending(uses.world.restore, INSTALLATION_DISABLED)

    await restore(db, taken)
    await uses.world.restore.reapply()

    assert not await _installation_enabled(db)


# --- A runner ----------------------------------------------------------------


@pytest.fixture
async def runners(runners_database, test_db_factory):
    """The runner store, recording to a restore ledger of its own."""
    ledger = RestoreLedger(
        runners_database,
        await test_db_factory.create_db(suffix="runner_ledger"),
        name="custody ledger",
    )
    await ledger.migrate()
    return runners_database, ledger, Tombstones(ledger, max_backup_age=timedelta(days=30))


async def _active(db, runner_id: str) -> bool:
    async with db.transaction() as tx:
        return await active_runner(tx, runner_id) is not None


async def _deregister(db, tombstones, runner_id: str) -> None:
    async with tombstones.transaction(db) as tx:
        assert await deregister_runner(
            tx, "install-one", runner_id, now=NOW, tombstones=tombstones
        )


async def _rotate(db, tombstones, record) -> str:
    async with tombstones.transaction(db) as tx:
        return await replace_runner(
            tx, "install-one", "team:acme.test", record, now=NOW, tombstones=tombstones
        )


async def test_a_runner_deregistered_after_the_backup_stays_without_keys(runners):
    db, ledger, tombstones = runners
    record, code = await setup_runner(db)
    await redeem(db, code)
    taken = await backup(db, "runners")
    await _deregister(db, tombstones, record.runner_id)

    await restore(db, taken)
    assert await _active(db, record.runner_id)
    await ledger.reapply()

    assert not await _active(db, record.runner_id)


async def test_a_rotated_runners_old_keys_stay_ended_and_its_old_code_registers_nothing(runners):
    db, ledger, tombstones = runners
    record, code = await setup_runner(db)
    await redeem(db, code)
    taken = await backup(db, "runners")
    new_code = await _rotate(db, tombstones, record)
    await redeem(db, new_code)

    await restore(db, taken)
    await ledger.reapply()

    assert not await _active(db, record.runner_id)
    # The restored row is deregistered: a new owner act issues the next code.
    assert await db.fetch_value(
        "SELECT deregistered_at IS NOT NULL AND code_hash IS NULL FROM {{tables.runners}}"
        " WHERE runner_id = $1",
        record.runner_id,
    )


async def test_a_runner_registered_again_with_the_same_key_survives_every_start(runners):
    db, ledger, tombstones = runners
    record, code = await setup_runner(db)
    pair = keys()
    await redeem(db, code, pair=pair)
    await redeem(db, await _rotate(db, tombstones, record), pair=pair)

    await ledger.reapply()
    await ledger.reapply()

    assert await _active(db, record.runner_id)


async def test_a_rotation_of_a_runner_that_never_registered_records_nothing(runners):
    db, ledger, tombstones = runners
    record, _ = await setup_runner(db)
    await _rotate(db, tombstones, record)

    assert (
        await ledger.ledger.fetch_value(
            "SELECT count(*) FROM {{tables.restore_entries}} WHERE kind = $1",
            RUNNER_REGISTRATION_ENDED,
        )
        == 0
    )


async def test_a_runner_deregistered_after_a_backup_older_than_its_registration_id(runners):
    """The backup was taken before the runner migration. The restored row,
    migrated again, gets the id the tombstone names."""
    from aweb_secrets.runners import apply_runner_migrations

    db, ledger, tombstones = runners
    record, code = await setup_runner(db)
    await redeem(db, code)

    async def before_registration_ids() -> None:
        async with db.transaction() as tx:
            await tx.execute("DROP TRIGGER runners_registration ON {{tables.runners}}")
            await tx.execute("ALTER TABLE {{tables.runners}} DROP COLUMN registration_id")
            await tx.execute(
                "DELETE FROM {{tables.schema_migrations}} WHERE filename = $1",
                "002_registration_id.sql",
            )

    await before_registration_ids()
    taken = await backup(db, "runners")
    await apply_runner_migrations(db)  # the deploy
    await _deregister(db, tombstones, record.runner_id)

    await restore(db, taken)
    await before_registration_ids()
    with pytest.raises(asyncpg.UndefinedColumnError):
        await ledger.reapply()
    await apply_runner_migrations(db)  # the next start: migrations, then reapply
    await ledger.reapply()

    assert not await _active(db, record.runner_id)

