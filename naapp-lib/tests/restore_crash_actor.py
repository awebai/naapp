"""Run one ledger transaction that deletes a row, then wait to be killed.

The crash tests start this as its own process and SIGKILL it at a chosen
point, so no handler of the process runs: a real crash. Arguments: content
DSN, ledger DSN, schema, row id, the reduction's kind.
"""

import asyncio
import sys

from pgdbm import AsyncDatabaseManager, DatabaseConfig

from aweb_naapp.restore_ledger import RestoreLedger


async def main(content_dsn: str, ledger_dsn: str, schema: str, row_id: int, kind: str) -> None:
    content = AsyncDatabaseManager(DatabaseConfig(connection_string=content_dsn, schema=schema))
    ledger = AsyncDatabaseManager(DatabaseConfig(connection_string=ledger_dsn, schema=schema))
    await content.connect()
    await ledger.connect()
    restore = RestoreLedger(content, ledger, name="example ledger")
    async with restore.transaction() as tx:
        await tx.execute(
            "SELECT set_config('application_name', 'restore-crash-actor', true)"
        )
        await restore.defer(tx, kind, {"id": row_id}, {})
        await tx.execute("DELETE FROM {{tables.rows}} WHERE id = $1", row_id)
    await asyncio.sleep(3600)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]))
