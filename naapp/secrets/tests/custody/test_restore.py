"""A restored content database never serves a destroyed value again, and never
reuses a version number (aweb-acyp head 4b; design note sections 3 and 8).

Custody records each version it allocates and each it destroys in the restore
ledger, a database of its own, before the content changes. A restore is the
custody tables put back as an older backup holds them; reapplying the ledger
reduces them again before anything is served.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from aweb_naapp.restore_ledger import RestoreGate, RestoreLedger
from aweb_secrets.custody import Custody, CustodyUnavailable, SealContext
from aweb_secrets.custody.restore import CustodyLedger
from tests.custody.conftest import initial_record, value_bytes

INSTALLATION = "installation-1"
TEAM = "team-1"
SECRET = "sec_restore01"
TABLES = ("custody_secrets", "sealed_versions", "restore_high_water")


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
    async with db.transaction() as tx:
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
