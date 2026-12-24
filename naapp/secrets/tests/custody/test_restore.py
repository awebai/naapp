"""A restored content database never serves a destroyed value again, and never
reuses a version number (aweb-acyp head 4b; design note sections 3 and 8).

Custody records each version it allocates and each it destroys in the restore
ledger, a database of its own, before the content changes. A restore is the
custody tables put back as an older backup holds them; reapplying the ledger
reduces them again before anything is served.
"""

from __future__ import annotations

import asyncio
import os
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from aweb_naapp.restore_ledger import RestoreGate, RestoreLedger

from aweb_secrets.custody import Custody, CustodyUnavailable, SealContext
from aweb_secrets.custody.restore import CustodyLedger
from tests.custody.conftest import initial_record, value_bytes

INSTALLATION = "installation-1"
TEAM = "team-1"
SECRET = "sec_restore01"
TABLES = ("custody_secrets", "sealed_versions", "restore_high_water", "restore_applied")


@pytest.fixture
async def ledger(db, test_db_factory):
    restore = RestoreLedger(
        db, await test_db_factory.create_db(suffix="custody_ledger"), name="custody ledger"
    )
    custody_ledger = CustodyLedger(restore, max_backup_age=timedelta(days=30))
    await restore.migrate()
    return custody_ledger


async def _ingest(custody: Custody, db, value: bytes) -> int:
    async with db.transaction() as tx:
        return await custody.sealer.ingest(
            tx,
            installation_id=INSTALLATION,
            team_id=TEAM,
            secret_id=SECRET,
            value=value_bytes(value),
            initial=initial_record(SECRET),
        )


async def _backup(db) -> dict:
    return {t: await db.fetch_all(f"SELECT * FROM {{{{tables.{t}}}}}") for t in TABLES}


async def _restore(db, backup: dict) -> None:
    async with db.transaction() as tx:
        for table in reversed(TABLES):
            await tx.execute(f"DELETE FROM {{{{tables.{table}}}}}")
        for table in TABLES:
            for row in backup[table]:
                columns = list(row.keys())
                marks = ", ".join(f"${i}" for i in range(1, len(columns) + 1))
                await tx.execute(
                    f"INSERT INTO {{{{tables.{table}}}}} ({', '.join(columns)}) VALUES ({marks})",
                    *row.values(),
                )


async def test_a_restore_never_serves_a_destroyed_version_or_reuses_its_number(
    db, provider, ledger, canary
):
    custody = Custody(provider, db, ledger=ledger)
    first = await _ingest(custody, db, b"first")
    backup = await _backup(db)
    second = await _ingest(custody, db, canary)
    async with custody.transaction() as tx:
        await custody.destroy(tx, SealContext(INSTALLATION, TEAM, SECRET, first))

    await _restore(db, backup)
    assert (await custody.opener.open(SealContext(INSTALLATION, TEAM, SECRET, first))).reveal()
    gate = RestoreGate()
    gate.register(ledger.restore.reapply)
    await gate.reapply()

    with pytest.raises(CustodyUnavailable):
        await custody.opener.open(SealContext(INSTALLATION, TEAM, SECRET, first))
    # The version the lost timeline allocated after the backup is never issued again.
    assert await _ingest(custody, db, b"third") == second + 1


async def test_a_secret_created_after_the_backup_is_never_reissued(db, provider, ledger):
    custody = Custody(provider, db, ledger=ledger)
    backup = await _backup(db)
    await _ingest(custody, db, b"created after the backup")

    await _restore(db, backup)
    await ledger.restore.reapply()

    # Its counter survives without a shape: the id takes no new initial record,
    # and nothing opens under it.
    with pytest.raises(CustodyUnavailable):
        await _ingest(custody, db, b"again")
    with pytest.raises(CustodyUnavailable):
        await custody.opener.open(SealContext(INSTALLATION, TEAM, SECRET, 1))


# The process dies between the ledger commit and the content commit of a
# replacement: SIGKILL while a deferred trigger holds its content commit open,
# then its content backend is terminated, so the transaction aborts.
HOLD_COMMIT = """
CREATE TABLE {{tables.release_commit}} (released BOOLEAN PRIMARY KEY);
CREATE FUNCTION {{tables.hold_commit}}() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    LOOP
        EXIT WHEN EXISTS (SELECT 1 FROM {{tables.release_commit}});
        PERFORM pg_sleep(0.05);
    END LOOP;
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER hold_commit AFTER UPDATE ON {{tables.secrets}}
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {{tables.hold_commit}}();
"""


async def _until(condition, seconds: float = 20) -> None:
    async with asyncio.timeout(seconds):
        while not await condition():
            await asyncio.sleep(0.05)


async def test_a_crash_mid_replacement_keeps_the_value_that_was_live(
    db, provider, ledger, kek_file
):
    from aweb_secrets import records

    custody = Custody(provider, db, ledger=ledger)
    async with custody.transaction() as tx:
        await records.create_secret(tx, INSTALLATION, TEAM, initial_record(SECRET))
    old = await _ingest(custody, db, b"live")
    async with db.transaction() as tx:
        await records.set_active_version(tx, INSTALLATION, TEAM, SECRET, old)
    await db.execute(HOLD_COMMIT)
    actor = await asyncio.create_subprocess_exec(
        sys.executable, "-P", str(Path(__file__).with_name("restore_crash_actor.py")),
        db.config.get_dsn(), ledger.restore.ledger.config.get_dsn(), db.config.schema_name,
        str(kek_file), INSTALLATION, TEAM, SECRET,
    )

    async def held() -> bool:
        return bool(await db.fetch_value(
            "SELECT count(*) FROM pg_stat_activity"
            " WHERE datname = current_database() AND application_name = 'custody-crash-actor' AND wait_event = 'PgSleep'"
        ))

    try:
        await _until(held)
    finally:
        actor.kill()
        await actor.wait()
    await db.execute(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
        " WHERE datname = current_database() AND application_name = 'custody-crash-actor'"
    )

    async def gone() -> bool:
        return not await db.fetch_value(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND application_name = 'custody-crash-actor'"
        )

    await _until(gone)

    await ledger.restore.reapply()  # the next start

    assert (await custody.opener.open(SealContext(INSTALLATION, TEAM, SECRET, old))).reveal()


async def test_a_crash_mid_rebinding_keeps_the_binding_that_was_live(
    db, provider, ledger, kek_file, canary
):
    from aweb_secrets.custody.opening import active_binding
    from tests.custody.test_onepassword_opening import active_fixture

    custody, record, token, staged = await active_fixture(db, provider, canary)
    await db.execute(HOLD_COMMIT)
    package_root = Path(__file__).resolve().parents[2]
    actor = await asyncio.create_subprocess_exec(
        sys.executable, "-P", str(Path(__file__).with_name("binding_crash_actor.py")),
        db.config.get_dsn(), ledger.restore.ledger.config.get_dsn(), db.config.schema_name,
        str(kek_file), record.secret_id, str(token.version),
        env={**os.environ, "PYTHONPATH": str(package_root)},
    )

    async def held() -> bool:
        return bool(await db.fetch_value(
            "SELECT count(*) FROM pg_stat_activity"
            " WHERE datname = current_database() AND application_name = 'binding-crash-actor' AND wait_event = 'PgSleep'"
        ))

    try:
        await _until(held)
    finally:
        actor.kill()
        await actor.wait()
    await db.execute(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
        " WHERE datname = current_database() AND application_name = 'binding-crash-actor'"
    )

    async def gone() -> bool:
        return not await db.fetch_value(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND application_name = 'binding-crash-actor'"
        )

    await _until(gone)

    await ledger.restore.reapply()  # the next start

    assert (await active_binding(db, staged.context)).credential_context == token


@pytest.mark.parametrize(
    "lock",
    [
        "FOR UPDATE",  # the backend credential and binding confirmations
        "FOR SHARE",  # the value replacement's read (records.secret_by_ref)
    ],
)
async def test_an_unconfirmed_destroy_waits_for_a_confirmation_activating_its_version(
    db, provider, ledger, lock
):
    """Two processes on one database (a rolling deploy): reapply on the new
    one settles an unconfirmed destroy of a candidate while the old one's
    confirmation is making that candidate active. The destroy must see the
    confirmation's outcome, not the active version before it."""
    import json

    from aweb_secrets import records

    custody = Custody(provider, db, ledger=ledger)
    async with custody.transaction() as tx:
        await records.create_secret(tx, INSTALLATION, TEAM, initial_record(SECRET))
    live = await _ingest(custody, db, b"live")
    candidate = await _ingest(custody, db, b"candidate")
    async with db.transaction() as tx:
        await records.set_active_version(tx, INSTALLATION, TEAM, SECRET, live)
    # The candidate's destroy, left unconfirmed by a close that crashed in its
    # commit window, as the ledger holds it.
    await ledger.restore.ledger.execute(
        "INSERT INTO {{tables.restore_entries}} (kind, key, record, state)"
        " VALUES ('custody-destroyed', $1::jsonb, '{}', 'unconfirmed')",
        json.dumps({"installation_id": INSTALLATION, "team_id": TEAM,
                    "secret_id": SECRET, "version": candidate}),
    )

    async with db.transaction() as confirmation:
        # The old instance's confirmation locks the secret and activates the candidate.
        await confirmation.fetch_value(
            f"SELECT active_version FROM {{{{tables.secrets}}}} WHERE secret_id = $1 {lock}",
            SECRET,
        )
        # It has validated the candidate under that lock; reapply starts now.
        reapplying = asyncio.create_task(ledger.restore.reapply())

        async def blocked_or_done() -> bool:
            return reapplying.done() or bool(await db.fetch_value(
                "SELECT count(*) FROM pg_stat_activity"
                " WHERE datname = current_database() AND wait_event_type = 'Lock'"
            ))

        await _until(blocked_or_done)
        await records.set_active_version(confirmation, INSTALLATION, TEAM, SECRET, candidate)
    await asyncio.wait_for(reapplying, 20)

    opened = await custody.opener.open(SealContext(INSTALLATION, TEAM, SECRET, candidate))
    assert opened.reveal()


@pytest.mark.parametrize("name", ["custody-crash-actor", "binding-crash-actor"])
async def test_the_crash_cleanup_never_touches_another_databases_backends(
    db, provider, ledger, kek_file, canary, test_db_factory, name
):
    """A backend of another database carrying a crash actor's application
    name survives the crash test's cleanup and waits (secrets dc12d693)."""
    other = await test_db_factory.create_db(suffix="bystander")
    import asyncpg

    bystander = await asyncpg.connect(other.config.get_dsn())
    try:
        await bystander.execute(f"SET application_name = '{name}'")
        if name == "custody-crash-actor":
            await test_a_crash_mid_replacement_keeps_the_value_that_was_live(
                db, provider, ledger, kek_file
            )
        else:
            await test_a_crash_mid_rebinding_keeps_the_binding_that_was_live(
                db, provider, ledger, kek_file, canary
            )
        assert await bystander.fetchval("SELECT 1") == 1
    finally:
        await bystander.close()
