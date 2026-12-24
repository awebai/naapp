"""A restore ledger: what a restored content database must never serve again.

The ledger is a database of its own beside the content database, so a content
backup can never restore it. Each reduction (an erasure, a revocation) is
committed to the ledger before the content changes. Before the content
database serves, every registered reapply step runs again, in order, and
readiness waits for the pass (:class:`RestoreGate`).

:class:`RestoreLedger` keeps such reductions for its consumers: a sequence,
the content database's high-water of what it has seen, pruning past each
entry's recoverable horizon, and a reducer registered per kind. The page
store and Logs keep their own deletion and purge ledgers and use the gate and
the separate-database binding; Secrets records through RestoreLedger.
"""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from pgdbm import AsyncDatabaseManager, AsyncMigrationManager
from pgdbm.core import TransactionManager

Reapply = Callable[[], Awaitable[None]]
# Applies one recorded reduction to the content database, in its transaction.
# A reducer must be monotone: applied again, or after a later and stronger
# reduction of the same thing, it changes nothing and never adds authority.
Reducer = Callable[[TransactionManager, Mapping[str, Any], Mapping[str, Any]], Awaitable[None]]

_ROOT = Path(__file__).resolve().parent
_LOG = logging.getLogger(__name__)


async def require_separate_database(
    content: AsyncDatabaseManager, ledger: AsyncDatabaseManager, *, ledger_name: str
) -> None:
    """Refuse a ``ledger`` that is not a database of its own beside ``content``.

    A ledger records what was reduced so that a restored content database can
    be reduced again before it is served. It works only while a content backup
    can never restore it, so it must be another database, not another schema
    or another manager of the same one."""
    if content is ledger:
        raise ValueError(f"the {ledger_name} must be outside the content restore database")
    content_id = await content.fetch_value("SELECT current_database()")
    ledger_id = await ledger.fetch_value("SELECT current_database()")
    if content_id == ledger_id:
        raise ValueError(f"the {ledger_name} must use a separate database")


class RestoreGate:
    """Readiness of a content database after its ledger has been reapplied.

    Not ready until :meth:`reapply` has run every registered step, in the
    order registered; not ready again while a later pass runs."""

    def __init__(self) -> None:
        self._steps: list[Reapply] = []
        self.ready = False

    def register(self, step: Reapply) -> None:
        self._steps.append(step)

    async def reapply(self) -> None:
        self.ready = False
        for step in self._steps:
            await step()
        self.ready = True


class RestoreRefused(RuntimeError):
    """The content database and its ledger cannot be reconciled; do not serve."""


class RestoreLedger:
    """Reductions recorded in a ledger database before the content changes,
    and reapplied to the content database before it serves.

    A reduction made inside a content transaction is deferred
    (:meth:`defer`) in a :meth:`transaction`, which records it to the ledger
    after the body's last step and before the commit. :meth:`record` commits
    one at once, for a caller with no failing step after it. :meth:`reapply` runs every recorded reduction
    through its kind's registered reducer, in sequence order, and refuses a
    content database older than the ledger's pruning or a ledger older than
    the content database."""

    def __init__(
        self, content: AsyncDatabaseManager, ledger: AsyncDatabaseManager, *, name: str
    ) -> None:
        if isinstance(content, RestoringManager):
            # Its transactions open this ledger's: as content it would recurse.
            raise ValueError("a restore ledger's content is the raw manager")
        self.content, self.ledger, self.name = content, ledger, name
        self._lock_name = f"aweb_naapp.restore_ledger:{name}"
        self._reducers: dict[str, tuple[Reducer, Reducer]] = {}
        # The connection of each open ledger transaction's body, by identity.
        self._open: set[Any] = set()
        # Those of them on which something was deferred.
        self._deferred: set[Any] = set()

    def reducer(self, kind: str, reduce: Reducer, *, unconfirmed: Reducer) -> None:
        """Register ``kind``'s reducers. ``reduce`` applies a confirmed entry.
        ``unconfirmed`` applies an entry whose content transaction may never
        have committed (a crash in its commit window) to a restored database:
        it must not take away anything the act would have replaced, so that
        no crash loses a live value. Pass ``reduce`` itself for a pure
        reduction, which replaces nothing."""
        if kind in self._reducers:
            raise ValueError(f"a reducer for {kind} is already registered")
        self._reducers[kind] = (reduce, unconfirmed)

    async def migrate(self) -> None:
        await require_separate_database(self.content, self.ledger, ledger_name=self.name)
        for manager, directory, module in (
            (self.ledger, "ledger_migrations", "aweb_naapp_restore_ledger"),
            (self.content, "content_migrations", "aweb_naapp_restore_content"),
        ):
            await AsyncMigrationManager(
                manager, migrations_path=str(_ROOT / directory), module_name=module
            ).apply_pending_migrations()

    @asynccontextmanager
    async def transaction(
        self, *, before_commit: Callable[[], None] | None = None,
    ) -> AsyncIterator[TransactionManager]:
        """A top-level content transaction whose deferred reductions reach the
        ledger only if the act that deferred them survives.

        It always opens its own transaction on the content database: no caller
        can hand it one, so a savepoint, whose release is not a commit, can
        never be confirmed. Code below the opener receives the transaction,
        or a savepoint of it, and defers there (:meth:`defer`). A deferral is
        staged in the content database in that transaction or savepoint, so
        one rolled back takes its deferral with it. After the body's last
        step, before the commit, every staged reduction is recorded to the
        ledger in one ledger transaction, all or none, in the order of the
        acts, deleted from the staging table and marked seen in this
        transaction. A body that raises records nothing. If the content commit
        fails after the ledger commit, its entries stay pending and, with no
        marker, are settled unconfirmed: the next start applies each kind's
        unconfirmed reducer, never the reducer. A synchronous before_commit
        guard can refuse both ledger recording and the content commit."""
        recorded: list[int] = []
        committing = False
        try:
            async with self.content.transaction() as tx:
                connection = tx.connection
                self._open.add(connection)
                try:
                    yield tx
                finally:
                    # Nothing defers once the body has returned or raised, and
                    # the connection is forgotten either way.
                    self._open.discard(connection)
                    deferred = connection in self._deferred
                    self._deferred.discard(connection)
                # One statement: this transaction's staged rows, deleted, and
                # whether any other staged row is left. A data-modifying CTE's
                # outer query sees the table before the DELETE, so a leftover
                # is a visible row of another transaction id: one that
                # outlived its transaction, since a live one's rows are
                # invisible until it commits, and it deletes them first.
                # A transaction that deferred nothing (a read-only one
                # included) runs only the leftover check, which writes nothing.
                rows = await tx.fetch_all(
                    "WITH staged AS ("
                    " DELETE FROM {{tables.restore_deferred}}"
                    " WHERE txid = pg_current_xact_id_if_assigned()"
                    " RETURNING ord, kind, key, record, recoverable_until)"
                    " SELECT EXISTS (SELECT 1 FROM {{tables.restore_deferred}}"
                    "   WHERE txid IS DISTINCT FROM pg_current_xact_id_if_assigned()) AS leftover,"
                    " staged.* FROM (SELECT 1) AS one LEFT JOIN staged ON TRUE"
                    if deferred
                    else "SELECT EXISTS (SELECT 1 FROM {{tables.restore_deferred}}) AS leftover,"
                    " NULL::bigint AS ord"
                )
                if rows[0]["leftover"]:
                    raise RestoreRefused(
                        f"staged reductions of the {self.name} outlived their transaction"
                    )
                staged = [row for row in rows if row["ord"] is not None]
                if staged:
                    # Held until this transaction ends: reapply settles
                    # pending entries only when no writer is in flight.
                    await tx.execute(
                        "SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))",
                        self._lock_name,
                    )
                    if before_commit is not None:
                        before_commit()
                    recorded = await self._record_all(
                        [
                            (row["kind"], dict(_json(row["key"])), dict(_json(row["record"])),
                             row["recoverable_until"])
                            for row in sorted(staged, key=lambda row: row["ord"])
                        ]
                    )
                    await self._applied(tx, recorded)
                if before_commit is not None:
                    before_commit()
                committing = True
        except BaseException:
            # Abandon only what this transaction failed before its commit. A
            # commit that raises may still have committed: those entries stay
            # pending, for reapply to settle by their markers.
            if recorded and not committing:
                await self._settle(recorded, "abandoned")
            raise
        if recorded:
            await self._settle(recorded, "confirmed")

    async def defer(
        self,
        tx: TransactionManager,
        kind: str,
        key: Mapping[str, Any],
        record: Mapping[str, Any],
        *,
        recoverable_until: datetime | None = None,
    ) -> None:
        """Stage a reduction made in ``tx``: the body of an open
        :meth:`transaction`, or a savepoint of it, through any manager's view
        of its connection. The staged row is written in this ledger's content
        schema, whatever schema ``tx`` renders."""
        connection = tx.connection
        if connection not in self._open or not connection.is_in_transaction():
            raise RuntimeError(
                f"a reduction on the {self.name} is deferred only in RestoreLedger.transaction()"
            )
        self._deferred.add(connection)
        await connection.execute(
            self.content.prepare_query(
                "INSERT INTO {{tables.restore_deferred}} (kind, key, record, recoverable_until)"
                " VALUES ($1, $2::jsonb, $3::jsonb, $4)"
            ),
            kind,
            json.dumps(dict(key), sort_keys=True),
            json.dumps(dict(record), sort_keys=True),
            recoverable_until,
        )

    async def record(
        self,
        kind: str,
        key: Mapping[str, Any],
        record: Mapping[str, Any],
        *,
        recoverable_until: datetime | None = None,
    ) -> int:
        """Commit one pure reduction to the ledger, confirmed, before the
        content changes; its sequence number. Only a kind whose unconfirmed
        reducer is its reducer may: a caller that then fails cannot have
        replaced anything. Others defer in :meth:`transaction`."""
        reducers = self._reducers.get(kind)
        if reducers is None:
            raise ValueError(f"{kind} has no reducer registered")
        if reducers[0] is not reducers[1]:
            raise ValueError(f"{kind} is not a pure reduction: defer it in a transaction")
        seq = await self.ledger.fetch_value(
            "INSERT INTO {{tables.restore_entries}} (kind, key, record, recoverable_until)"
            " VALUES ($1, $2::jsonb, $3::jsonb, $4) RETURNING seq",
            kind,
            json.dumps(dict(key), sort_keys=True),
            json.dumps(dict(record), sort_keys=True),
            recoverable_until,
        )
        return int(seq)

    async def _record_all(
        self, pending: list[tuple[str, dict[str, Any], dict[str, Any], datetime | None]]
    ) -> list[int]:
        """Commit every pending reduction, pending, in one ledger transaction."""
        recorded = []
        async with self.ledger.transaction() as ledger_tx:
            for kind, key, record, horizon in pending:
                seq = await ledger_tx.fetch_value(
                    "INSERT INTO {{tables.restore_entries}}"
                    " (kind, key, record, recoverable_until, state)"
                    " VALUES ($1, $2::jsonb, $3::jsonb, $4, 'pending') RETURNING seq",
                    kind,
                    json.dumps(key, sort_keys=True),
                    json.dumps(record, sort_keys=True),
                    horizon,
                )
                recorded.append(int(seq))
        return recorded

    async def _applied(self, tx: TransactionManager, recorded: list[int]) -> None:
        await tx.execute(
            "INSERT INTO {{tables.restore_applied}} (seq) SELECT unnest($1::bigint[])"
            " ON CONFLICT DO NOTHING",
            recorded,
        )
        await self.seen(tx, max(recorded))

    async def _settle(self, recorded: list[int], state: str) -> None:
        """After a commit: mark its entries. A failure here leaves them
        pending, which is safe; reapply settles them by their markers."""
        try:
            await self._mark(recorded, state)
        except Exception as exc:
            _LOG.warning("restore ledger entries left pending: %s", type(exc).__name__)

    async def _mark(self, recorded: list[int], state: str) -> None:
        if recorded:
            await self.ledger.execute(
                "UPDATE {{tables.restore_entries}} SET state = $2"
                " WHERE seq = ANY($1::bigint[]) AND state = 'pending'",
                recorded,
                state,
            )

    async def seen(self, tx: TransactionManager, seq: int) -> None:
        """Mark ``seq`` applied, in the content transaction that applied it,
        in this ledger's content schema whatever schema ``tx`` renders: a
        component may hand its own manager's view of the connection."""
        await tx.connection.execute(
            self.content.prepare_query(
                "INSERT INTO {{tables.restore_high_water}} (singleton, seq) VALUES (TRUE, $1)"
                " ON CONFLICT (singleton) DO UPDATE"
                " SET seq = greatest({{tables.restore_high_water}}.seq, EXCLUDED.seq)"
            ),
            seq,
        )

    async def prune(self, now: datetime) -> int:
        """Delete entries past their recoverable horizon; how many."""
        async with self.ledger.transaction() as tx:
            pruned = await tx.fetch_all(
                "DELETE FROM {{tables.restore_entries}}"
                " WHERE recoverable_until IS NOT NULL AND recoverable_until < $1 RETURNING seq",
                now,
            )
            if pruned:
                await tx.execute(
                    "INSERT INTO {{tables.restore_pruned}} (singleton, through) VALUES (TRUE, $1)"
                    " ON CONFLICT (singleton) DO UPDATE"
                    " SET through = greatest({{tables.restore_pruned}}.through, EXCLUDED.through)",
                    max(row["seq"] for row in pruned),
                )
        if pruned:
            await self.content.execute(
                "DELETE FROM {{tables.restore_applied}} WHERE seq = ANY($1::bigint[])",
                [row["seq"] for row in pruned],
            )
        return len(pruned)

    async def reapply(self) -> None:
        if await self.content.fetch_value("SELECT EXISTS (SELECT 1 FROM {{tables.restore_deferred}})"):
            raise RestoreRefused(
                f"the content database holds staged reductions of the {self.name}:"
                " it is not a backup of a committed state"
            )
        seen = await self.content.fetch_value("SELECT seq FROM {{tables.restore_high_water}}")
        pruned = await self.ledger.fetch_value("SELECT through FROM {{tables.restore_pruned}}")
        latest = await self.ledger.fetch_value(
            "SELECT greatest(max(seq), (SELECT through FROM {{tables.restore_pruned}}))"
            " FROM {{tables.restore_entries}}"
        )
        if pruned is not None and (seen is None or seen < pruned):
            raise RestoreRefused(
                f"the content database is older than the ledger's pruning ({self.name}):"
                " restore a backup within its maximum age"
            )
        if seen is not None and (latest is None or latest < seen):
            raise RestoreRefused(
                f"the {self.name} is older than the content database: restore the ledger"
                " the content database has seen"
            )
        await self._settle_pending()
        entries = await self.ledger.fetch_all(
            "SELECT seq, kind, key, record, state FROM {{tables.restore_entries}}"
            " WHERE state <> 'abandoned' ORDER BY seq"
        )
        unknown = {row["kind"] for row in entries} - set(self._reducers)
        if unknown:
            raise RestoreRefused(
                f"the {self.name} holds reductions with no reducer: {', '.join(sorted(unknown))}"
            )
        for row in entries:
            reduce, unconfirmed = self._reducers[row["kind"]]
            if row["state"] == "unconfirmed":
                reduce = unconfirmed
            elif row["state"] != "confirmed":
                # A writer recorded it after the settlement: its commit is in
                # flight. The next reapply settles it.
                continue
            async with self.content.transaction() as tx:
                await reduce(tx, _json(row["key"]), _json(row["record"]))
                await self.seen(tx, row["seq"])

    async def confirm_pending(self) -> int:
        """Confirm, by exact marker, pending entries whose content committed;
        how many. For the recovery pass while serving: it applies no reducer,
        and leaves an unmarked entry pending, for reapply."""
        return await self._settle_pending(unmarked=None)

    async def _settle_pending(self, *, unmarked: str | None = "unconfirmed") -> int:
        """Settle pending entries with no writer in flight, by proof only:
        confirmed by an exact marker; without one, ``unmarked`` (reapply:
        unconfirmed, for the kind's unconfirmed reducer; the recovery pass:
        left pending). Nothing here abandons: no marker proves no commit."""
        async with self.content.transaction() as tx:
            await tx.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", self._lock_name
            )
            pending = [
                row["seq"]
                for row in await self.ledger.fetch_all(
                    "SELECT seq FROM {{tables.restore_entries}} WHERE state = 'pending'"
                )
            ]
            if not pending:
                return 0
            marked = sorted(
                row["seq"]
                for row in await tx.fetch_all(
                    "SELECT seq FROM {{tables.restore_applied}} WHERE seq = ANY($1::bigint[])",
                    pending,
                )
            )
            # A failure propagates: reapply raises and the gate stays unready.
            await self._mark(marked, "confirmed")
            if unmarked is not None:
                await self._mark([seq for seq in pending if seq not in set(marked)], unmarked)
            return len(marked)

def _json(value: Any) -> Mapping[str, Any]:
    return json.loads(value) if isinstance(value, str) else dict(value)


def restorable(transitions: Mapping[str, frozenset[str]], from_state: str) -> frozenset[str]:
    """The states a restored row may hold when an act moved it from
    ``from_state``: that state, or one that can precede it and cannot follow
    it in ``transitions``. A restore puts a row back to an earlier state,
    never a later one; live, a row never returns to a predecessor, so a guard
    on this set matches only ``from_state`` until a restore. States that can
    follow it are excluded, so a reduction whose transaction failed never
    lands on a later live attempt."""

    def reachable(state: str) -> frozenset[str]:
        seen: set[str] = set()
        frontier = set(transitions.get(state, ()))
        while frontier:
            seen |= frontier
            frontier = {after for s in frontier for after in transitions.get(s, ())} - seen
        return frozenset(seen)

    states = set(transitions) | {s for after in transitions.values() for s in after}
    after = reachable(from_state)
    return frozenset(
        {from_state} | {s for s in states if from_state in reachable(s) and s not in after}
    )



class RestoringManager(AsyncDatabaseManager):
    """The manager an app's components are handed once the app keeps a restore
    ledger: every transaction opened through it is a restore transaction
    (:meth:`RestoreLedger.transaction`), so no path can open a plain one and
    lose a deferral. It shares the ledger content's pool and schema, and
    everything else behaves as that manager's.

    Autocommit statements (``execute``/``fetch_*`` outside a transaction) stay
    plain and are not covered; no reduction can hide there, because
    :meth:`RestoreLedger.defer` refuses outside an open restore transaction."""

    def __init__(self, restore: RestoreLedger) -> None:
        pool = getattr(restore.content, "_pool", None)
        if pool is None:
            raise ValueError("connect the restore ledger's content database first")
        super().__init__(pool=pool, schema=restore.content.schema)
        self._restore = restore

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[TransactionManager]:
        async with self._restore.transaction() as tx:
            yield TransactionManager(tx.connection, self)

class Reductions:
    """One app's restore ledger, as its components defer reductions to it.

    A component takes one as a required argument and registers its kinds. An
    act that reduces authority opens :meth:`transaction` and its components
    defer in it, or in a savepoint of it: a reduction reaches the ledger only
    if its act's body completes, and a kind's unconfirmed reducer says what an
    entry whose commit was never confirmed does. :data:`NO_RESTORE_LEDGER` is
    the named value for an app that keeps no restore ledger: it records
    nothing."""

    def __init__(self, restore: RestoreLedger, *, max_backup_age: timedelta) -> None:
        if max_backup_age <= timedelta(0):
            raise ValueError("max_backup_age must be positive")
        self.restore, self._age = restore, max_backup_age
        self._registered: dict[str, tuple[str, str]] = {}
        self._managers: dict[tuple[str, str], AsyncDatabaseManager] = {}

    def bind(self, component: str, manager: AsyncDatabaseManager) -> None:
        """Make ``manager`` the one that renders ``component``'s reductions
        recorded from its schema. It must be on this ledger's content
        database."""
        _require_content(self.content, manager)
        self._managers[(component, manager.schema or "public")] = manager

    @asynccontextmanager
    async def transaction(self, db: AsyncDatabaseManager) -> AsyncIterator[TransactionManager]:
        """A top-level content transaction (:meth:`RestoreLedger.transaction`)
        rendered by ``db``, a manager on the content database: an act whose
        components defer reductions runs in one."""
        _require_content(self.content, db)
        async with self.restore.transaction() as tx:
            yield TransactionManager(tx.connection, db)

    def manager(self, component: str, schema: str) -> AsyncDatabaseManager:
        """The manager that renders ``component``'s reductions recorded from
        ``schema``. None bound for it refuses: reapply cannot reduce a schema
        no component of this start serves."""
        try:
            return self._managers[(component, schema)]
        except KeyError:
            raise RestoreRefused(
                f"no {component} store in schema {schema} to reduce its recorded entries"
            ) from None

    @property
    def content(self) -> AsyncDatabaseManager:
        return self.restore.content

    def register(self, kind: str, reduce: Reducer, *, unconfirmed: Reducer) -> None:
        """Register ``kind`` once. A second component instance registering the
        same module-level functions for it is the same registration."""
        names = (_name(reduce), _name(unconfirmed))
        if kind in self._registered:
            if self._registered[kind] != names:
                raise ValueError(f"{kind} is already registered with other reducers")
            return
        self.restore.reducer(kind, reduce, unconfirmed=unconfirmed)
        self._registered[kind] = names

    async def defer(
        self, tx: TransactionManager, kind: str, key: Mapping[str, Any], record: Mapping[str, Any]
    ) -> None:
        """Stage a reduction in ``tx``, a :meth:`transaction` or a savepoint of
        one; the record carries the from-state the act verified under lock."""
        await self.restore.defer(tx, kind, key, record, recoverable_until=self._horizon())

    def _horizon(self) -> datetime:
        return datetime.now(UTC) + self._age


class _RecordsNothing(Reductions):
    def __init__(self) -> None:
        self._registered = {}
        self._managers = {}

    def bind(self, component: str, manager: AsyncDatabaseManager) -> None:
        return None

    @asynccontextmanager
    async def transaction(self, db: AsyncDatabaseManager) -> AsyncIterator[TransactionManager]:
        async with db.transaction() as tx:
            yield tx

    @property
    def content(self) -> AsyncDatabaseManager:
        raise AttributeError("NO_RESTORE_LEDGER has no content database")

    def register(self, kind: str, reduce: Reducer, *, unconfirmed: Reducer) -> None:
        return None

    async def defer(self, tx, kind, key, record) -> None:  # type: ignore[no-untyped-def]
        return None


#: For an app that keeps no restore ledger: its components record nothing.
NO_RESTORE_LEDGER: Reductions = _RecordsNothing()


def _require_content(content: AsyncDatabaseManager, db: AsyncDatabaseManager) -> None:
    """The same database: one DSN, or one pool for managers built on a pool,
    such as a RestoringManager."""
    pool = getattr(content, "_pool", None)
    if pool is not None and getattr(db, "_pool", None) is pool:
        return
    if _dsn(content) != _dsn(db):
        raise ValueError("the restore ledger must reduce this component's content database")


def _dsn(db: AsyncDatabaseManager) -> str | None:
    return db.config.get_dsn() if db.config is not None else None


def _name(function: Any) -> str:
    """A reducer's identity, in memory only: its module-level function. A
    component binds its manager per schema with :meth:`Reductions.bind`, and its
    reducers find the one for each entry's recorded schema."""
    inner = getattr(function, "func", function)
    return f"{inner.__module__}.{inner.__qualname__}"
