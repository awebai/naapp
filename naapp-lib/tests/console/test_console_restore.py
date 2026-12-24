"""A console session closed after a backup stays closed after a restore
(aweb-acyp head 5b-3): an old cookie never works again."""

from __future__ import annotations

from datetime import timedelta

from aweb_naapp.restore_ledger import Reductions, RestoreLedger
from tests.console.support import OWNER_A, Console
from tests.console.test_console_login import _app, _client, _cookie, _limiter, _login

TABLES = ("console_sessions", "restore_high_water", "restore_applied")


async def _backup(db):
    return {t: await db.fetch_all(f"SELECT * FROM {{{{tables.{t}}}}}") for t in TABLES}


async def _put_back(db, taken) -> None:
    async with db.transaction() as tx:
        await tx.execute("SET LOCAL session_replication_role = replica")
        for table in TABLES:
            await tx.execute(f"DELETE FROM {{{{tables.{table}}}}}")
            for row in taken[table]:
                columns = list(row.keys())
                marks = ", ".join(f"${i}" for i in range(1, len(columns) + 1))
                await tx.execute(
                    f"INSERT INTO {{{{tables.{table}}}}} ({', '.join(columns)}) VALUES ({marks})",
                    *row.values(),
                )


async def test_a_closed_console_session_stays_closed_after_a_restore(
    console: Console, test_db_factory
) -> None:
    restore = RestoreLedger(
        console.db, await test_db_factory.create_db(suffix="console_ledger"), name="console ledger"
    )
    await restore.migrate()
    sessions = console.sessions(
        reductions=Reductions(restore, max_backup_age=timedelta(days=30))
    )
    _, device = await console.enrol(OWNER_A)
    async with _client(_app(console, _limiter(console), sessions=sessions)) as client:
        response = await _login(client, device, OWNER_A)
        cookie, csrf = _cookie(response), response.json()["csrf_token"]
        taken = await _backup(console.db)
        logout = await client.post("/logout", headers={"Cookie": cookie, "X-CSRF-Token": csrf})
        assert logout.status_code == 200

        await _put_back(console.db, taken)
        assert (await client.get("/whoami", headers={"Cookie": cookie})).status_code == 200
        await restore.reapply()  # the next start

        after = await client.get("/whoami", headers={"Cookie": cookie})
    assert after.status_code == 401
