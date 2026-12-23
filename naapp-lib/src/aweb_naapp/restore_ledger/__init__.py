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
from datetime import datetime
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
        self.content, self.ledger, self.name = content, ledger, name
        self._lock_name = f"aweb_naapp.restore_ledger:{name}"
        self._reducers: dict[str, tuple[Reducer, Reducer]] = {}
        self._pending: dict[int, list[tuple[str, dict[str, Any], dict[str, Any], datetime | None]]] = {}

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
    async def transaction(self) -> AsyncIterator[TransactionManager]:
        """A top-level content transaction whose deferred reductions reach the
        ledger only if its body completes.

        It always opens its own transaction on the content database: no caller
        can hand it one, so a savepoint, whose release is not a commit, can
        never be confirmed. A flow's outermost opener uses it; code below
        that receives its transaction and defers on it. After the
        body's last step, before the commit, every reduction :meth:`defer`
        collected is recorded to the ledger in one ledger transaction, all or
        none, and marked seen in this transaction. A body that raises records
        nothing, so a refused act leaves no reduction for a restart to apply.
        The content commit is the one remaining window: if it fails after the
        ledger commit, the next start applies the recorded reductions, though
        whatever else the body did is lost with the content transaction."""
        recorded: list[int] = []
        committing = False
        try:
            async with self.content.transaction() as tx:
                pending: list[tuple[str, dict[str, Any], dict[str, Any], datetime | None]] = []
                self._pending[id(tx)] = pending
                try:
                    yield tx
                    if pending:
                        # Held until this transaction ends: reapply settles
                        # pending entries only when no writer is in flight.
                        await tx.execute(
                            "SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))",
                            self._lock_name,
                        )
                        recorded = await self._record_all(pending)
                        await self._applied(tx, recorded)
                finally:
                    del self._pending[id(tx)]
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

    def defer(
        self,
        tx: TransactionManager,
        kind: str,
        key: Mapping[str, Any],
        record: Mapping[str, Any],
        *,
        recoverable_until: datetime | None = None,
    ) -> None:
        """Collect a reduction made in ``tx``, which must be the transaction
        :meth:`transaction` opened, not a savepoint inside it: a savepoint can
        roll back while the transaction goes on."""
        pending = self._pending.get(id(tx))
        if pending is None:
            raise RuntimeError(
                f"a reduction on the {self.name} is deferred only in RestoreLedger.transaction()"
            )
        pending.append((kind, dict(key), dict(record), recoverable_until))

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
        """Mark ``seq`` applied, in the content transaction that applied it."""
        await tx.execute(
            "INSERT INTO {{tables.restore_high_water}} (singleton, seq) VALUES (TRUE, $1)"
            " ON CONFLICT (singleton) DO UPDATE"
            " SET seq = greatest({{tables.restore_high_water}}.seq, EXCLUDED.seq)",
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

    async def _settle_pending(self) -> None:
        """Settle every pending entry, with no writer in flight: confirmed by
        its marker; with none, abandoned on the live database (the act never
        committed) or unconfirmed on an older restore."""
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
                return
            seen = await tx.fetch_value("SELECT seq FROM {{tables.restore_high_water}}")
            marked = {
                row["seq"]
                for row in await tx.fetch_all(
                    "SELECT seq FROM {{tables.restore_applied}} WHERE seq = ANY($1::bigint[])",
                    pending,
                )
            }
            latest_confirmed = await self.ledger.fetch_value(
                "SELECT max(seq) FROM {{tables.restore_entries}} WHERE state = 'confirmed'"
            )
            # Every confirmed entry committed, and was seen, in the live content
            # database; one that has not seen them all is an older restore.
            live = (seen or 0) >= (latest_confirmed or 0)
            unmarked = [seq for seq in pending if seq not in marked]
            # A failure propagates: reapply raises and the gate stays unready.
            await self._mark(sorted(marked), "confirmed")
            await self._mark(unmarked, "abandoned" if live else "unconfirmed")


def _json(value: Any) -> Mapping[str, Any]:
    return json.loads(value) if isinstance(value, str) else dict(value)
