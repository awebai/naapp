"""The restore ledger lives in a database of its own beside the content database."""

from datetime import UTC, datetime, timedelta

import pytest
from pgdbm import AsyncDatabaseManager, DatabaseConfig

from aweb_naapp.restore_ledger import (
    RestoreGate,
    RestoreLedger,
    RestoreRefused,
    require_separate_database,
)

HIGH_WATER = "{{tables.restore_high_water}}"
ENTRIES = "{{tables.restore_entries}}"


async def test_a_deletion_ledger_must_be_a_database_of_its_own(test_db_factory) -> None:
    content = await test_db_factory.create_db(suffix="content")
    ledger = await test_db_factory.create_db(suffix="ledger")
    await require_separate_database(content, ledger, ledger_name="example ledger")

    with pytest.raises(ValueError, match="example ledger must be outside"):
        await require_separate_database(content, content, ledger_name="example ledger")
    # Another schema, or another manager, of the content database is that database.
    same = AsyncDatabaseManager(
        DatabaseConfig(connection_string=content.config.get_dsn(), schema="other_schema")
    )
    await same.connect()
    try:
        with pytest.raises(ValueError, match="example ledger must use a separate database"):
            await require_separate_database(content, same, ledger_name="example ledger")
    finally:
        await same.disconnect()


# A content table a test reduces, and the reducer registered for it: deleting
# a row by id is monotone (a second application, or one over a later delete,
# changes nothing).
ROWS = "CREATE TABLE {{tables.rows}} (id INTEGER PRIMARY KEY, value TEXT NOT NULL)"


async def _delete_row(tx, key, record) -> None:
    await tx.execute("DELETE FROM {{tables.rows}} WHERE id = $1", key["id"])


async def _ledger(test_db_factory, *, content=None, ledger=None):
    content = content or await test_db_factory.create_db(suffix="content")
    ledger = ledger or await test_db_factory.create_db(suffix="ledger")
    restore = RestoreLedger(content, ledger, name="example ledger")
    restore.reducer("row-deleted", _delete_row)
    await restore.migrate()
    return content, ledger, restore


async def _snapshot(content):
    """The content database's state as a backup would hold it."""
    rows = await content.fetch_all("SELECT id, value FROM {{tables.rows}} ORDER BY id")
    seen = await content.fetch_value(f"SELECT seq FROM {HIGH_WATER}")
    return [(r["id"], r["value"]) for r in rows], seen


async def _restore(content, snapshot) -> None:
    """Put the content database back to ``snapshot``, as a restore would."""
    rows, seen = snapshot
    async with content.transaction() as tx:
        await tx.execute("DELETE FROM {{tables.rows}}")
        for row_id, value in rows:
            await tx.execute("INSERT INTO {{tables.rows}} VALUES ($1, $2)", row_id, value)
        await tx.execute(f"DELETE FROM {HIGH_WATER}")
        if seen is not None:
            await tx.execute(f"INSERT INTO {HIGH_WATER} VALUES (TRUE, $1)", seen)


async def _delete(restore, content, row_id, **options) -> int:
    """A reduction made as the module requires: ledger first, then content."""
    seq = await restore.record("row-deleted", {"id": row_id}, {}, **options)
    async with content.transaction() as tx:
        await _delete_row(tx, {"id": row_id}, {})
        await restore.seen(tx, seq)
    return seq


async def test_a_restored_content_database_is_reduced_again_before_it_is_ready(test_db_factory):
    content, _, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'kept'), (2, 'deleted')")
    backup = await _snapshot(content)
    await _delete(restore, content, 2)

    await _restore(content, backup)
    assert [r for r, _ in (await _snapshot(content))[0]] == [1, 2]
    gate = RestoreGate()
    gate.register(restore.reapply)
    await gate.reapply()

    assert gate.ready
    assert (await _snapshot(content))[0] == [(1, "kept")]
    # Reapplying again changes nothing.
    await gate.reapply()
    assert (await _snapshot(content))[0] == [(1, "kept")]


async def test_reductions_are_reapplied_in_the_order_they_were_recorded(test_db_factory):
    content, _, restore = await _ledger(test_db_factory)
    applied = []

    async def note(tx, key, record) -> None:
        applied.append(key["n"])

    restore.reducer("noted", note)
    for n in (1, 2, 3):
        await restore.record("noted", {"n": n}, {})
    await restore.reapply()
    assert applied == [1, 2, 3]


async def test_a_backup_older_than_the_pruned_ledger_is_refused(test_db_factory):
    content, _, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a')")
    backup = await _snapshot(content)
    past = datetime.now(UTC) - timedelta(days=1)
    await _delete(restore, content, 1, recoverable_until=past)
    assert await restore.prune(datetime.now(UTC)) == 1

    await restore.reapply()  # the live database has seen what was pruned
    await _restore(content, backup)
    with pytest.raises(RestoreRefused, match="older than the ledger"):
        await restore.reapply()


async def test_a_ledger_older_than_the_content_database_is_refused(test_db_factory):
    content, ledger, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a'), (2, 'b')")
    await _delete(restore, content, 1)
    await _delete(restore, content, 2)
    # The ledger is put back to before its last record, as an old ledger
    # backup would be; the content database has already seen that record.
    await ledger.execute(f"DELETE FROM {ENTRIES} WHERE seq = (SELECT max(seq) FROM {ENTRIES})")
    with pytest.raises(RestoreRefused, match="ledger is older than the content"):
        await restore.reapply()


async def test_a_record_of_a_kind_without_a_reducer_is_refused(test_db_factory):
    _, _, restore = await _ledger(test_db_factory)
    await restore.record("unknown-kind", {"id": 1}, {})
    with pytest.raises(RestoreRefused, match="no reducer"):
        await restore.reapply()


async def test_a_refused_reapply_leaves_the_content_database_unready(test_db_factory):
    _, _, restore = await _ledger(test_db_factory)
    await restore.record("unknown-kind", {"id": 1}, {})
    gate = RestoreGate()
    gate.register(restore.reapply)
    with pytest.raises(RestoreRefused):
        await gate.reapply()
    assert not gate.ready


async def test_a_reduction_reaches_the_ledger_only_when_its_transaction_completes(
    test_db_factory,
):
    content, ledger, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'live'), (2, 'gone')")

    class Refused(Exception):
        pass

    # A transaction that defers a reduction and then fails at a later step of
    # its own leaves nothing in the ledger: a restart reduces nothing.
    with pytest.raises(Refused):
        async with restore.transaction() as tx:
            restore.defer(tx, "row-deleted", {"id": 1}, {})
            await _delete_row(tx, {"id": 1}, {})
            raise Refused
    assert await ledger.fetch_value(f"SELECT count(*) FROM {ENTRIES}") == 0
    await restore.reapply()
    assert [r for r, _ in (await _snapshot(content))[0]] == [1, 2]

    # One that completes records it before its commit, with its high-water.
    async with restore.transaction() as tx:
        restore.defer(tx, "row-deleted", {"id": 2}, {})
        await _delete_row(tx, {"id": 2}, {})
    assert await ledger.fetch_value(f"SELECT count(*) FROM {ENTRIES}") == 1
    assert await content.fetch_value(f"SELECT seq FROM {HIGH_WATER}") == 1


async def test_a_reduction_is_deferred_only_in_a_ledger_transaction(test_db_factory):
    content, _, restore = await _ledger(test_db_factory)
    async with content.transaction() as tx:
        with pytest.raises(RuntimeError, match="RestoreLedger.transaction"):
            restore.defer(tx, "row-deleted", {"id": 1}, {})
    async with restore.transaction() as tx:
        async with tx.transaction() as savepoint:
            with pytest.raises(RuntimeError, match="RestoreLedger.transaction"):
                restore.defer(savepoint, "row-deleted", {"id": 1}, {})


async def test_a_ledger_transaction_can_wrap_a_transaction_opened_elsewhere(test_db_factory):
    content, ledger, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a')")
    async with restore.transaction(content.transaction()) as tx:
        restore.defer(tx, "row-deleted", {"id": 1}, {})
        await _delete_row(tx, {"id": 1}, {})
    assert await ledger.fetch_value(f"SELECT count(*) FROM {ENTRIES}") == 1


async def test_a_transactions_reductions_are_recorded_all_or_none(test_db_factory):
    content, ledger, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a'), (2, 'b')")
    # The second reduction cannot be stored (its key is not JSON), so neither
    # is recorded and the content transaction does not commit.
    with pytest.raises(TypeError):
        async with restore.transaction() as tx:
            restore.defer(tx, "row-deleted", {"id": 1}, {})
            restore.defer(tx, "row-deleted", {"id": object()}, {})
            await _delete_row(tx, {"id": 1}, {})
    assert await ledger.fetch_value(f"SELECT count(*) FROM {ENTRIES}") == 0
    assert [r for r, _ in (await _snapshot(content))[0]] == [1, 2]
