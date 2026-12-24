"""A restore of content tables, as a backup taken earlier would put them back."""

from __future__ import annotations

from typing import Any

from pgdbm import AsyncDatabaseManager

# Restored with every content backup: what the database had seen of its ledger.
LEDGER_MARKS = ("restore_high_water", "restore_applied")


async def backup(db: AsyncDatabaseManager, *tables: str) -> dict[str, list[Any]]:
    return {
        table: await db.fetch_all(f"SELECT * FROM {{{{tables.{table}}}}}")
        for table in (*tables, *LEDGER_MARKS)
    }


async def restore(db: AsyncDatabaseManager, taken: dict[str, list[Any]]) -> None:
    """Put each table back as ``taken`` holds it. A restore writes below the
    tables' triggers and foreign keys, as loading a dump does."""
    async with db.transaction() as tx:
        await tx.execute("SET LOCAL session_replication_role = replica")
        for table, rows in taken.items():
            await tx.execute(f"DELETE FROM {{{{tables.{table}}}}}")
            for row in rows:
                columns = list(row.keys())
                marks = ", ".join(f"${i}" for i in range(1, len(columns) + 1))
                await tx.execute(
                    f"INSERT INTO {{{{tables.{table}}}}} ({', '.join(columns)}) VALUES ({marks})",
                    *row.values(),
                )
