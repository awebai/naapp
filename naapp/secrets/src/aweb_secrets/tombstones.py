"""Secrets' authority tombstones on the restore ledger (aweb-acyp head 5;
design note sections 6.1, 8.4 and 10).

A restored content database brings back authority removed after its backup.
Each act below commits its reduction to the restore ledger at the write, before
its content transaction commits, keyed by the row's own never-reused id. Before
a restored database serves, the ledger is reapplied and each reducer sets the
same marker again. A reducer only reduces: it changes a row only from a state
the act moved it out of, so it never adds authority and never undoes a later
act.

Two ways to record, by what a failed act may leave behind:

- **Recorded at once, with its from-state** (:meth:`RestoreLedger.record`): a
  reduction the act verified under lock. The entry carries the state the act
  moved the row from, and the reducer moves a row only from that state, or
  from one that can precede it and cannot follow it (:func:`restorable`): a
  restore puts rows back to earlier states. So it can do no more than the act
  did. A change set's first state is pending, so pending alone is its guard. If the act's transaction fails after the
  record, the next start completes the act on a row still in that state, and
  changes nothing on a row that moved on. These kinds replace nothing, so the
  unconfirmed reducer is the reducer.
- **Deferred** (:meth:`RestoreLedger.defer`, in the act's restore
  transaction): a closing that claims an effect, such as a change set
  applied. It reaches the ledger only if the transaction's body completes, is
  confirmed by its commit or its marker, and, unconfirmed, changes nothing.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from aweb_naapp.dispatch import TRANSITIONS, State
from aweb_naapp.restore_ledger import RestoreLedger
from pgdbm.core import TransactionManager

GRANT_REVOKED = "secrets-grant-revoked"
CHANGE_SET_CLOSED = "secrets-change-set-closed"
CHANGE_SET_APPLIED = "secrets-change-set-applied"
DISPATCH_CLOSED = "secrets-dispatch-closed"

# The states a change set is withdrawn into, and a never-sent dispatch closes into.
CHANGE_SET_CLOSINGS = frozenset({"cancelled", "expired"})
DISPATCH_CLOSINGS = frozenset({"approval_denied", "approval_expired", "cancelled"})
# The states a dispatch closing moves a row from: never sent.
DISPATCH_OPEN = frozenset({"awaiting_approval", "admitted", "not_sent"})


def _reachable(state: State) -> frozenset[State]:
    """The states a dispatch can move to from ``state``, in one or more steps."""
    seen: set[State] = set()
    frontier = set(TRANSITIONS.get(state, ()))
    while frontier:
        seen |= frontier
        frontier = {after for s in frontier for after in TRANSITIONS.get(s, ())} - seen
    return frozenset(seen)


def restorable(from_state: str) -> frozenset[str]:
    """The states a restored row may hold when the act moved it from
    ``from_state``: that state, or one that can precede it and cannot follow
    it. A restore puts a row back to an earlier state, never a later one;
    live, a row never returns to a predecessor, so this matches only
    ``from_state`` until a restore. States that can follow it are excluded, so
    a closing whose transaction failed never lands on a later live attempt."""
    origin = State(from_state)
    after = _reachable(origin)
    return frozenset(
        {origin.value}
        | {s.value for s in State if origin in _reachable(s) and s not in after}
    )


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
        # Unconfirmed, the confirm may never have committed: the set stays
        # pending, to be confirmed again or to expire.
        restore.reducer(CHANGE_SET_APPLIED, _close_change_set, unconfirmed=_unchanged)

    @classmethod
    def recording_nothing(cls) -> Tombstones:
        tombstones = cls.__new__(cls)
        tombstones._restore, tombstones._age = None, timedelta(0)
        return tombstones

    async def grant_revoked(
        self, tx: TransactionManager, installation_id: str, grant_id: str, *, from_state: str
    ) -> None:
        """A grant revoked while active (``revoked_at`` NULL, under the act's lock)."""
        if from_state != "active":
            raise ValueError("a grant is revoked only from active")
        await self._record(
            tx,
            GRANT_REVOKED,
            {"installation_id": installation_id, "grant_id": grant_id},
            {"from_state": from_state},
        )

    async def change_set_closed(
        self, tx: TransactionManager, change_id: str, state: str, *, from_state: str
    ) -> None:
        """A change set withdrawn (cancelled or expired) from ``from_state``,
        which the act checked under FOR UPDATE."""
        if state not in CHANGE_SET_CLOSINGS or from_state != "pending":
            raise ValueError(f"a change set is not withdrawn from {from_state} to {state}")
        await self._record(
            tx, CHANGE_SET_CLOSED, {"change_id": change_id}, {"state": state, "from_state": from_state}
        )

    async def change_set_applied(self, tx: TransactionManager, change_id: str, *, from_state: str) -> None:
        """A change set applied in ``tx``, the confirm's restore transaction:
        deferred, so a confirm refused later in that transaction records nothing."""
        if from_state != "pending":
            raise ValueError(f"a change set is not applied from {from_state}")
        if self._restore is not None:
            await self._restore.defer(
                tx,
                CHANGE_SET_APPLIED,
                {"change_id": change_id},
                {"state": "applied", "from_state": from_state},
                recoverable_until=self._horizon(),
            )

    async def dispatch_closed(
        self, tx: TransactionManager, dispatch_id: UUID, state: str, *, from_state: str
    ) -> None:
        """A never-sent dispatch closed from ``from_state``. A closing that then
        loses its transition (a concurrent admission won) leaves an entry that
        cannot apply: the row is no longer in ``from_state``."""
        if state not in DISPATCH_CLOSINGS or from_state not in DISPATCH_OPEN:
            raise ValueError(f"a dispatch is not closed from {from_state} to {state}")
        await self._record(
            tx,
            DISPATCH_CLOSED,
            {"dispatch_id": str(dispatch_id)},
            {"state": state, "from_state": from_state},
        )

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
        seq = await self._restore.record(kind, key, record, recoverable_until=self._horizon())
        await self._restore.seen(tx, seq)

    def _horizon(self) -> datetime:
        return datetime.now(UTC) + self._age


async def _revoke_grant(
    tx: TransactionManager, key: Mapping[str, Any], record: Mapping[str, Any]
) -> None:
    if record["from_state"] != "active":
        return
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
        " WHERE change_id = $1 AND state = $3",
        key["change_id"],
        record["state"],
        record["from_state"],
    )


async def _unchanged(
    tx: TransactionManager, key: Mapping[str, Any], record: Mapping[str, Any]
) -> None:
    return None


async def _close_dispatch(
    tx: TransactionManager, key: Mapping[str, Any], record: Mapping[str, Any]
) -> None:
    await tx.execute(
        "UPDATE {{tables.dispatches}} SET state = $2, updated_at = clock_timestamp()"
        " WHERE dispatch_id = $1 AND state = ANY($3::text[])",
        UUID(key["dispatch_id"]),
        record["state"],
        sorted(restorable(record["from_state"])),
    )
