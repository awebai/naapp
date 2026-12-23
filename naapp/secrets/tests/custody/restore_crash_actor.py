"""Replace a secret's value in custody's restore transaction, then wait to be
killed. Run as its own process by the crash test. Arguments: content DSN,
ledger DSN, schema, custody key file, installation, team, secret id."""

import asyncio
import os
import sys
from datetime import timedelta
from pathlib import Path

from aweb_naapp.restore_ledger import RestoreLedger
from pgdbm import AsyncDatabaseManager, DatabaseConfig

from aweb_secrets import records
from aweb_secrets.custody import Custody, LocalKeyFileProvider, SealContext, encode_value
from aweb_secrets.custody.restore import CustodyLedger


async def main(content_dsn, ledger_dsn, schema, key_file, installation, team, secret) -> None:
    content = AsyncDatabaseManager(DatabaseConfig(connection_string=content_dsn, schema=schema))
    ledger = AsyncDatabaseManager(DatabaseConfig(connection_string=ledger_dsn, schema=schema))
    await content.connect()
    await ledger.connect()
    custody_ledger = CustodyLedger(
        RestoreLedger(content, ledger, name="custody ledger"), max_backup_age=timedelta(days=30)
    )
    custody = Custody(LocalKeyFileProvider(Path(key_file)), content, ledger=custody_ledger)
    async with custody.transaction() as tx:
        await tx.execute("SELECT set_config('application_name', 'custody-crash-actor', true)")
        old = await tx.fetch_value(
            "SELECT active_version FROM {{tables.secrets}} WHERE secret_id = $1", secret
        )
        new = await custody.sealer.ingest(
            tx,
            installation_id=installation,
            team_id=team,
            secret_id=secret,
            value=encode_value("bearer", {"value": os.urandom(24).hex()}),
        )
        await records.set_active_version(tx, installation, team, secret, new)
        await custody.destroy(tx, SealContext(installation, team, secret, old))
    await asyncio.sleep(3600)


if __name__ == "__main__":
    asyncio.run(main(*sys.argv[1:8]))
