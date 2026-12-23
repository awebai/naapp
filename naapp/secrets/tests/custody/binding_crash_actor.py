"""Rebind a secret's 1Password reference in custody's restore transaction,
then wait to be killed. Run as its own process by the crash test, with the
package root on PYTHONPATH. Arguments: content DSN, ledger DSN, schema,
custody key file, secret id, backend credential version."""

import asyncio
import os
import sys
from datetime import timedelta
from pathlib import Path

from aweb_naapp.restore_ledger import RestoreLedger
from pgdbm import AsyncDatabaseManager, DatabaseConfig

from aweb_secrets import records
from aweb_secrets.custody import Custody, LocalKeyFileProvider, SealContext
from aweb_secrets.custody.restore import CustodyLedger
from aweb_secrets.custody.store import BACKEND_CREDENTIAL_ID
from tests.custody.test_onepassword_staging import observation
from tests.custody.test_store import INSTALLATION, TEAM


async def main(content_dsn, ledger_dsn, schema, key_file, secret, credential) -> None:
    content = AsyncDatabaseManager(DatabaseConfig(connection_string=content_dsn, schema=schema))
    ledger = AsyncDatabaseManager(DatabaseConfig(connection_string=ledger_dsn, schema=schema))
    await content.connect()
    await ledger.connect()
    custody_ledger = CustodyLedger(
        RestoreLedger(content, ledger, name="custody ledger"), max_backup_age=timedelta(days=30)
    )
    custody = Custody(LocalKeyFileProvider(Path(key_file)), content, ledger=custody_ledger)
    token = SealContext(INSTALLATION, TEAM, BACKEND_CREDENTIAL_ID, int(credential))
    async with custody.transaction() as tx:
        await tx.execute("SELECT set_config('application_name', 'binding-crash-actor', true)")
        old = await tx.fetch_value(
            "SELECT active_version FROM {{tables.secrets}} WHERE secret_id = $1", secret
        )
        staged = await custody.stage_onepassword_reference(
            tx,
            installation_id=INSTALLATION,
            team_id=TEAM,
            secret_id=secret,
            observed=observation(token, os.urandom(12).hex().encode()),
        )
        await records.set_active_version(tx, INSTALLATION, TEAM, secret, staged.context.version)
        await custody.destroy(tx, SealContext(INSTALLATION, TEAM, secret, old))
    await asyncio.sleep(3600)


if __name__ == "__main__":
    asyncio.run(main(*sys.argv[1:7]))
