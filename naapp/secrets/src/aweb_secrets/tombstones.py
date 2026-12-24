"""Secrets' authority tombstones on the restore ledger (aweb-acyp head 5;
design note sections 6.1, 8.4 and 10).

A restored content database brings back authority removed after its backup.
Each act below defers its reduction in its own restore transaction
(:meth:`Tombstones.transaction`), keyed by the row's own never-reused id: it
is staged in the act's transaction, or savepoint, and reaches the ledger only
if the act's body completes, so an act refused at any later step (an audit
emit, a fence check, a revision bump) records nothing. Before
a restored database serves, the ledger is reapplied and each reducer sets the
same marker again. A reducer only reduces: it changes a row only from a state
the act moved it out of, so it never adds authority and never undoes a later
act.

Each entry carries the state the act verified under lock and moved the row
from; the reducer moves a row only from that state, or from one that can
precede it and cannot follow it (:func:`restorable`): a restore puts rows back
to earlier states. A change set's first state is pending, so pending alone is
its guard. What an entry whose commit was never confirmed does is its kind's
unconfirmed reducer:

- **Pure reductions** (a grant revoked, a change set withdrawn, a never-sent
  dispatch closed) replace nothing: unconfirmed, the act is completed.
- **A removed approver record** is named by its never-reused ``approver_id``;
  unconfirmed, the removal is completed.
- **A state an owner can reverse** (a secret or an installation disabled, a
  runner's keys ended) is named by the never-reused id of the period the act
  ended: the enabled period, or the key registration. The reducer acts only on
  a row still in that period, so a later re-enable or registration, which
  draws a new id, is never touched. Re-enabling records nothing: a restore
  from before it comes up disabled, and the owner re-enables. Unconfirmed, the
  reduction is completed.
- **A closing that claims an effect** (a change set applied): unconfirmed,
  nothing changes.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from aweb_naapp.dispatch import TRANSITIONS, State, Transition
from aweb_naapp.restore_ledger import NO_RESTORE_LEDGER, Reductions, RestoreLedger
from pgdbm import AsyncDatabaseManager
from pgdbm.core import TransactionManager

GRANT_REVOKED = "secrets-grant-revoked"
CHANGE_SET_CLOSED = "secrets-change-set-closed"
CHANGE_SET_APPLIED = "secrets-change-set-applied"
DISPATCH_CLOSED = "secrets-dispatch-closed"
APPROVER_REMOVED = "secrets-approver-removed"
SECRET_DISABLED = "secrets-secret-disabled"
INSTALLATION_DISABLED = "secrets-installation-disabled"
RUNNER_REGISTRATION_ENDED = "secrets-runner-registration-ended"

# The states a change set is withdrawn into, and a never-sent dispatch closes into.
CHANGE_SET_CLOSINGS = frozenset({"cancelled", "expired"})
DISPATCH_CLOSINGS = frozenset({"approval_denied", "approval_expired", "cancelled", "refused"})
# The states a dispatch closing moves a row from: never sent.
DISPATCH_OPEN = frozenset({"received", "awaiting_approval", "admitted", "not_sent"})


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
            (APPROVER_REMOVED, _remove_approver),
            (SECRET_DISABLED, _disable_secret),
            (INSTALLATION_DISABLED, _disable_installation),
            (RUNNER_REGISTRATION_ENDED, _end_runner_registration),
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

    @asynccontextmanager
    async def transaction(self, db: AsyncDatabaseManager) -> AsyncIterator[TransactionManager]:
        """The top-level transaction of an act that reduces authority, rendered
        by ``db``, a manager on the ledger's content database: its tombstones
        are deferred in it. Recording nothing, a plain transaction."""
        if self._restore is None:
            async with db.transaction() as tx:
                yield tx
            return
        async with self._restore.transaction() as tx:
            yield TransactionManager(tx.connection, db)

    async def grant_revoked(
        self, tx: TransactionManager, installation_id: str, grant_id: str, *, from_state: str
    ) -> None:
        """A grant revoked while active (``revoked_at`` NULL, under the act's lock)."""
        if from_state != "active":
            raise ValueError("a grant is revoked only from active")
        await self._defer(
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
        await self._defer(
            tx, CHANGE_SET_CLOSED, {"change_id": change_id}, {"state": state, "from_state": from_state}
        )

    async def change_set_applied(self, tx: TransactionManager, change_id: str, *, from_state: str) -> None:
        """A change set applied in ``tx``, the confirm's restore transaction:
        deferred, so a confirm refused later in that transaction records nothing."""
        if from_state != "pending":
            raise ValueError(f"a change set is not applied from {from_state}")
        await self._defer(
            tx, CHANGE_SET_APPLIED, {"change_id": change_id}, {"state": "applied", "from_state": from_state}
        )

    async def dispatch_closed(self, tx: TransactionManager, moved: Transition) -> None:
        """A never-sent dispatch closed by ``moved``, the machine's transition:
        its ``from_state`` is the state the row held under the move's lock,
        never one read before it. Deferred after the move in its transaction;
        a move that loses (a concurrent admission won) raises first."""
        if (
            moved.to_state not in DISPATCH_CLOSINGS
            or moved.from_state not in DISPATCH_OPEN
            or moved.to_state not in TRANSITIONS.get(moved.from_state, ())
        ):
            raise ValueError(f"a dispatch is not closed from {moved.from_state} to {moved.to_state}")
        await self._defer(
            tx,
            DISPATCH_CLOSED,
            {"dispatch_id": str(moved.dispatch_id)},
            {"state": moved.to_state.value, "from_state": moved.from_state.value},
        )

    async def approver_removed(self, tx: TransactionManager, approver_id: UUID) -> None:
        """An approver record deleted in ``tx``, named by its own id."""
        await self._defer(tx, APPROVER_REMOVED, {"approver_id": str(approver_id)}, {})

    async def secret_disabled(
        self,
        tx: TransactionManager,
        installation_id: str,
        team_id: str,
        secret_id: str,
        enabled_id: UUID,
    ) -> None:
        """A secret disabled in ``tx``, ending the enabled period ``enabled_id``."""
        await self._defer(
            tx,
            SECRET_DISABLED,
            {
                "installation_id": installation_id,
                "team_id": team_id,
                "secret_id": secret_id,
                "enabled_id": str(enabled_id),
            },
            {},
        )

    async def installation_disabled(
        self, tx: TransactionManager, installation_id: str, team_id: str, enabled_id: UUID
    ) -> None:
        """An installation disabled in ``tx``, ending the enabled period ``enabled_id``."""
        await self._defer(
            tx,
            INSTALLATION_DISABLED,
            {
                "installation_id": installation_id,
                "team_id": team_id,
                "enabled_id": str(enabled_id),
            },
            {},
        )

    async def runner_registration_ended(
        self, tx: TransactionManager, runner_id: str, registration_id: UUID
    ) -> None:
        """A runner's keys ended in ``tx`` (rotated or deregistered): the
        registration ``registration_id`` is over."""
        await self._defer(
            tx,
            RUNNER_REGISTRATION_ENDED,
            {"runner_id": runner_id, "registration_id": str(registration_id)},
            {},
        )

    def records_to(self, reductions: Reductions) -> bool:
        """Whether ``reductions`` records to this ledger: both record nothing,
        or both record to the same restore ledger."""
        if self._restore is None:
            return reductions is NO_RESTORE_LEDGER
        return isinstance(reductions, Reductions) and reductions.restore is self._restore

    async def _defer(
        self,
        tx: TransactionManager,
        kind: str,
        key: Mapping[str, Any],
        record: Mapping[str, Any],
    ) -> None:
        """Stage in ``tx``, a transaction of :meth:`transaction` or a savepoint
        of one."""
        if self._restore is None:
            return
        await self._restore.defer(tx, kind, key, record, recoverable_until=self._horizon())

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


async def _remove_approver(
    tx: TransactionManager, key: Mapping[str, Any], record: Mapping[str, Any]
) -> None:
    await tx.execute(
        "DELETE FROM {{tables.approvers}} WHERE approver_id = $1", UUID(key["approver_id"])
    )


async def _disable_secret(
    tx: TransactionManager, key: Mapping[str, Any], record: Mapping[str, Any]
) -> None:
    """Disable the secret only while it is enabled in the period the act
    ended, as the act did: its state, its active-state evidence, its custody
    marker and its pins. On a database that already shows the disable it
    touches nothing."""
    from aweb_secrets import run_pin_store
    from aweb_secrets.authority_integrity import invalidate_authority
    from aweb_secrets.custody.store import BACKEND_CREDENTIAL_ID

    scope = (key["installation_id"], key["team_id"], key["secret_id"])
    in_period = await tx.fetch_value(
        "UPDATE {{tables.secrets}} SET state = 'disabled', updated_at = NOW()"
        " WHERE installation_id = $1 AND team_id = $2 AND secret_id = $3 AND enabled_id = $4"
        " AND state <> 'disabled' RETURNING 1",
        *scope,
        UUID(key["enabled_id"]),
    )
    if in_period is None:
        return
    await invalidate_authority(tx, scope[0], scope[1], "secret_state", (scope[2],))
    await run_pin_store.discard_secret(
        tx,
        installation_id=scope[0],
        team_id=scope[1],
        secret_id=scope[2],
        backend_credential=scope[2] == BACKEND_CREDENTIAL_ID,
    )
    await tx.execute(
        "UPDATE {{tables.custody_secrets}} SET disabled_at = NOW()"
        " WHERE installation_id = $1 AND team_id = $2 AND secret_id = $3"
        " AND disabled_at IS NULL",
        *scope,
    )


async def _disable_installation(
    tx: TransactionManager, key: Mapping[str, Any], record: Mapping[str, Any]
) -> None:
    """Disable the installation only while it is in the period the act ended.
    A restored database with no row for it gets the disabled row: closed, even
    for an installation the restored content does not hold."""
    from aweb_secrets import run_pin_store

    disabled = await tx.fetch_value(
        "INSERT INTO {{tables.containment_installations}} AS c"
        " (installation_id, team_id, disabled_at, enabled_id) VALUES ($1, $2, NOW(), $3)"
        " ON CONFLICT (installation_id, team_id) DO UPDATE SET disabled_at = NOW()"
        " WHERE c.enabled_id = $3 AND c.disabled_at IS NULL RETURNING 1",
        key["installation_id"],
        key["team_id"],
        UUID(key["enabled_id"]),
    )
    if disabled is not None:
        await run_pin_store.discard_installation(
            tx, installation_id=key["installation_id"], team_id=key["team_id"]
        )


async def _end_runner_registration(
    tx: TransactionManager, key: Mapping[str, Any], record: Mapping[str, Any]
) -> None:
    """End the registration the act ended, with what a deregistration writes:
    no keys, no unused code, and deregistered, so an old code registers nothing."""
    await tx.execute(
        "UPDATE {{tables.runners}} SET deregistered_at = COALESCE(deregistered_at, NOW()),"
        " signing_key = NULL, encryption_key = NULL, code_hash = NULL, code_expires_at = NULL"
        " WHERE runner_id = $1 AND registration_id = $2 AND signing_key IS NOT NULL",
        key["runner_id"],
        UUID(key["registration_id"]),
    )
