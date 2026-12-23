"""Custody's reductions on the restore ledger (aweb-acyp; design note §3, §8).

Each version custody allocates and each it destroys is committed to the
restore ledger, a database of its own, before the content transaction commits.
Before a restored content database serves, :meth:`RestoreLedger.reapply` runs
them again: a destroyed version's rows go, and every secret's version counter
is raised past what the lost timeline allocated, so a number is never issued
twice. Both reducers only remove or raise; neither adds authority.

An entry stays until ``max_backup_age`` after it was made: by then every
backup that may be restored was taken after it, and a content database older
than the pruning is refused.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

from aweb_naapp.restore_ledger import RestoreLedger
from pgdbm.core import TransactionManager

from .sealing import SealContext

ALLOCATED = "custody-allocated"
DESTROYED = "custody-destroyed"


class CustodyLedger:
    def __init__(self, restore: RestoreLedger, *, max_backup_age: timedelta) -> None:
        if max_backup_age <= timedelta(0):
            raise ValueError("max_backup_age must be positive")
        self.restore, self._age = restore, max_backup_age
        restore.reducer(ALLOCATED, _raise_allocation)
        restore.reducer(DESTROYED, _destroy)

    async def allocated(self, tx: TransactionManager, context: SealContext) -> None:
        await self._record(tx, ALLOCATED, _key(context))

    async def destroyed(self, tx: TransactionManager, context: SealContext) -> None:
        await self._record(tx, DESTROYED, _key(context))

    async def _record(self, tx: TransactionManager, kind: str, key: Mapping[str, Any]) -> None:
        seq = await self.restore.record(
            kind, key, {}, recoverable_until=datetime.now(UTC) + self._age
        )
        await self.restore.seen(tx, seq)


def _key(context: SealContext) -> dict[str, Any]:
    return {
        "installation_id": context.installation_id,
        "team_id": context.team_id,
        "secret_id": context.secret_id,
        "version": context.version,
    }


def _context(key: Mapping[str, Any]) -> SealContext:
    return SealContext(key["installation_id"], key["team_id"], key["secret_id"], key["version"])


async def _raise_allocation(
    tx: TransactionManager, key: Mapping[str, Any], record: Mapping[str, Any]
) -> None:
    # A secret created after the backup gets a counter with no shape: its id
    # can never be allocated again, and nothing opens under it.
    await tx.execute(
        "INSERT INTO {{tables.custody_secrets}} (installation_id, team_id, secret_id, last_version)"
        " VALUES ($1, $2, $3, $4) ON CONFLICT (installation_id, team_id, secret_id) DO UPDATE"
        " SET last_version = greatest({{tables.custody_secrets}}.last_version, EXCLUDED.last_version)",
        key["installation_id"],
        key["team_id"],
        key["secret_id"],
        key["version"],
    )


async def _destroy(
    tx: TransactionManager, key: Mapping[str, Any], record: Mapping[str, Any]
) -> None:
    from .store import destroy_rows

    await destroy_rows(tx, _context(key))
