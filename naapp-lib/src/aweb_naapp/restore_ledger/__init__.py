"""A restore ledger: what a restored content database must never serve again.

The ledger is a database of its own beside the content database, so a content
backup can never restore it. Each reduction (an erasure, a revocation) is
committed to the ledger before the content changes. Before the content
database serves, every registered reapply step runs again, in order, and
readiness waits for the pass. The page store's deletion ledger, Logs' purge
ledger and Secrets' custody ledger are its consumers.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from pgdbm import AsyncDatabaseManager

Reapply = Callable[[], Awaitable[None]]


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
