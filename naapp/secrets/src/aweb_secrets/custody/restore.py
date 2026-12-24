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
        # Raising a counter replaces nothing: a pure reduction.
        restore.reducer(ALLOCATED, _raise_allocation, unconfirmed=_raise_allocation)
        # A destroy may have been half of a replacement whose content was lost:
        # unconfirmed, it keeps a version that is still the active one.
        restore.reducer(DESTROYED, _destroy, unconfirmed=_destroy_unless_active)

    async def prune(self) -> int:
        return await self.restore.prune(datetime.now(UTC))

    async def allocated(self, tx: TransactionManager, context: SealContext) -> None:
        """Record at once: a rolled-back allocation only skips a number."""
        seq = await self.restore.record(
            ALLOCATED, _key(context), {}, recoverable_until=self._horizon()
        )
        await self.restore.seen(tx, seq)

    async def destroyed(self, tx: TransactionManager, context: SealContext) -> None:
        """Defer to the end of the flow's restore transaction: a destroy in an
        act refused later in the same transaction reaches no ledger."""
        await self.restore.defer(
            tx, DESTROYED, _key(context), {}, recoverable_until=self._horizon()
        )

    def _horizon(self) -> datetime:
        return datetime.now(UTC) + self._age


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


async def _destroy_unless_active(
    tx: TransactionManager, key: Mapping[str, Any], record: Mapping[str, Any]
) -> None:
    """Destroy, unless the version is still the active one of its secret, or
    of the installation's backend credential: then the act that would have
    replaced it never committed, and destroying it would lose a live value.

    The active version is read FOR UPDATE in the transaction that deletes. A
    confirmation activating a version locks that row before it validates the
    candidate (FOR UPDATE for the backend credential and a binding, FOR SHARE
    for a value replacement), so the two serialise: either the confirmation
    commits first and the destroy sees the version it activated, or the
    destroy commits first and the confirmation finds its candidate gone and is
    refused. A second process's reapply never deletes a just-activated version."""
    from .store import BACKEND_CREDENTIAL_ID, destroy_rows

    if key["secret_id"] == BACKEND_CREDENTIAL_ID:
        active = await tx.fetch_value(
            "SELECT active_version FROM {{tables.onepassword_credentials}}"
            " WHERE installation_id = $1 AND team_id = $2 FOR UPDATE",
            key["installation_id"],
            key["team_id"],
        )
    else:
        active = await tx.fetch_value(
            "SELECT active_version FROM {{tables.secrets}}"
            " WHERE installation_id = $1 AND team_id = $2 AND secret_id = $3 FOR UPDATE",
            key["installation_id"],
            key["team_id"],
            key["secret_id"],
        )
    if active == key["version"]:
        return
    await destroy_rows(tx, _context(key))
