"""Secrets' authority tombstones on the restore ledger (aweb-acyp head 5;
design note sections 6.1, 8.4 and 10).

A restored content database brings back authority removed after its backup.
Each act below commits its reduction to the restore ledger at the write, before
its content transaction commits, keyed by the row's own never-reused id. Before
a restored database serves, the ledger is reapplied and each reducer sets the
same marker again. A reducer only reduces: it changes a row only from a state
the act moved it out of, so it never adds authority and never undoes a later
act.

Every kind here is a pure reduction (section 10): it replaces nothing, so its
unconfirmed reducer is the reducer itself. If the act's content transaction
fails after the record, the next start completes the act; it only ever takes
away what the act took away.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from aweb_naapp.restore_ledger import RestoreLedger
from pgdbm.core import TransactionManager

GRANT_REVOKED = "secrets-grant-revoked"
CHANGE_SET_CLOSED = "secrets-change-set-closed"
DISPATCH_CLOSED = "secrets-dispatch-closed"

# The states a change set closes into, and a never-sent dispatch.
CHANGE_SET_CLOSINGS = frozenset({"applied", "cancelled", "expired"})
DISPATCH_CLOSINGS = frozenset({"approval_denied", "approval_expired", "cancelled"})
# A dispatch a closing can still move: never sent.
_UNSENT = ("received", "awaiting_approval", "admitted")


class Tombstones:
    """Records Secrets' authority reductions; ``recording_nothing()`` for a
    caller that keeps no restore ledger, named at its call site."""

    def __init__(self, restore: RestoreLedger, *, max_backup_age: timedelta) -> None:
        if max_backup_age <= timedelta(0):
            raise ValueError("max_backup_age must be positive")
        self._restore: RestoreLedger | None = restore
        self._age = max_backup_age
        for kind, reduce in (
            (GRANT_REVOKED, _revoke_grant),
            (CHANGE_SET_CLOSED, _close_change_set),
            (DISPATCH_CLOSED, _close_dispatch),
        ):
            restore.reducer(kind, reduce, unconfirmed=reduce)

    @classmethod
    def recording_nothing(cls) -> Tombstones:
        tombstones = cls.__new__(cls)
        tombstones._restore, tombstones._age = None, timedelta(0)
        return tombstones

    async def grant_revoked(
        self, tx: TransactionManager, installation_id: str, grant_id: str
    ) -> None:
        await self._record(tx, GRANT_REVOKED, {"installation_id": installation_id, "grant_id": grant_id}, {})

    async def change_set_closed(self, tx: TransactionManager, change_id: str, state: str) -> None:
        if state not in CHANGE_SET_CLOSINGS:
            raise ValueError(f"{state} does not close a change set")
        await self._record(tx, CHANGE_SET_CLOSED, {"change_id": change_id}, {"state": state})

    async def dispatch_closed(self, tx: TransactionManager, dispatch_id: UUID, state: str) -> None:
        if state not in DISPATCH_CLOSINGS:
            raise ValueError(f"{state} does not close a dispatch")
        await self._record(tx, DISPATCH_CLOSED, {"dispatch_id": str(dispatch_id)}, {"state": state})

    async def _record(
        self,
        tx: TransactionManager,
        kind: str,
        key: Mapping[str, Any],
        record: Mapping[str, Any],
    ) -> None:
        """Commit at once, before ``tx`` commits; mark it seen in ``tx``."""
        if self._restore is None:
            return
        seq = await self._restore.record(
            kind, key, record, recoverable_until=datetime.now(UTC) + self._age
        )
        await self._restore.seen(tx, seq)


async def _revoke_grant(
    tx: TransactionManager, key: Mapping[str, Any], record: Mapping[str, Any]
) -> None:
    await tx.execute(
        "UPDATE {{tables.grants}} SET revoked_at = NOW()"
        " WHERE installation_id = $1 AND grant_id = $2 AND revoked_at IS NULL",
        key["installation_id"],
        key["grant_id"],
    )


async def _close_change_set(
    tx: TransactionManager, key: Mapping[str, Any], record: Mapping[str, Any]
) -> None:
    await tx.execute(
        "UPDATE {{tables.change_sets}} SET state = $2, closed_at = NOW()"
        " WHERE change_id = $1 AND state = 'pending'",
        key["change_id"],
        record["state"],
    )


async def _close_dispatch(
    tx: TransactionManager, key: Mapping[str, Any], record: Mapping[str, Any]
) -> None:
    await tx.execute(
        "UPDATE {{tables.dispatches}} SET state = $2, updated_at = clock_timestamp()"
        " WHERE dispatch_id = $1 AND state = ANY($3::text[])",
        UUID(key["dispatch_id"]),
        record["state"],
        list(_UNSENT),
    )
