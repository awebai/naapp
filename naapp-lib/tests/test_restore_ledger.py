"""The restore ledger lives in a database of its own beside the content database."""

import asyncio
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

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
APPLIED = "{{tables.restore_applied}}"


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
    restore.reducer("row-deleted", _delete_row, unconfirmed=_delete_row)
    await restore.migrate()
    return content, ledger, restore


async def _snapshot(content):
    """The content database's state as a backup would hold it."""
    rows = await content.fetch_all("SELECT id, value FROM {{tables.rows}} ORDER BY id")
    seen = await content.fetch_value(f"SELECT seq FROM {HIGH_WATER}")
    applied = [r["seq"] for r in await content.fetch_all(f"SELECT seq FROM {APPLIED}")]
    return [(r["id"], r["value"]) for r in rows], seen, applied


async def _restore(content, snapshot) -> None:
    """Put the content database back to ``snapshot``, as a restore would."""
    rows, seen, applied = snapshot
    async with content.transaction() as tx:
        await tx.execute(f"DELETE FROM {APPLIED}")
        for seq in applied:
            await tx.execute(f"INSERT INTO {APPLIED} VALUES ($1)", seq)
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

    restore.reducer("noted", note, unconfirmed=note)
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
    _, ledger, restore = await _ledger(test_db_factory)
    # Written by another version of the app, with a kind this one lacks.
    await ledger.execute(
        f"INSERT INTO {ENTRIES} (kind, key, record) VALUES ('unknown-kind', '{{}}', '{{}}')"
    )
    with pytest.raises(RestoreRefused, match="no reducer"):
        await restore.reapply()


async def test_a_refused_reapply_leaves_the_content_database_unready(test_db_factory):
    _, ledger, restore = await _ledger(test_db_factory)
    # Written by another version of the app, with a kind this one lacks.
    await ledger.execute(
        f"INSERT INTO {ENTRIES} (kind, key, record) VALUES ('unknown-kind', '{{}}', '{{}}')"
    )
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
            await restore.defer(tx, "row-deleted", {"id": 1}, {})
            await _delete_row(tx, {"id": 1}, {})
            raise Refused
    assert await ledger.fetch_value(f"SELECT count(*) FROM {ENTRIES}") == 0
    await restore.reapply()
    assert [r for r, _ in (await _snapshot(content))[0]] == [1, 2]

    # One that completes records it before its commit, with its high-water.
    async with restore.transaction() as tx:
        await restore.defer(tx, "row-deleted", {"id": 2}, {})
        await _delete_row(tx, {"id": 2}, {})
    assert await ledger.fetch_value(f"SELECT count(*) FROM {ENTRIES}") == 1
    assert await content.fetch_value(f"SELECT seq FROM {HIGH_WATER}") == 1


async def test_a_reduction_is_deferred_only_in_a_ledger_transaction(test_db_factory):
    content, _, restore = await _ledger(test_db_factory)
    async with content.transaction() as tx:
        with pytest.raises(RuntimeError, match="RestoreLedger.transaction"):
            await restore.defer(tx, "row-deleted", {"id": 1}, {})


async def test_a_ledger_transaction_is_always_a_top_level_transaction(test_db_factory):
    """No caller can hand it an opened transaction, so a savepoint, whose
    release is not a commit, cannot be confirmed."""
    content, _, restore = await _ledger(test_db_factory)
    async with content.transaction() as tx:
        with pytest.raises(TypeError):
            restore.transaction(tx.transaction())  # type: ignore[call-arg]


async def test_only_a_pure_reduction_is_recorded_at_once(test_db_factory):
    """record() commits before the content changes, so it takes only kinds whose
    unconfirmed reducer is the reducer itself."""
    _, _, restore = await _ledger(test_db_factory)

    async def keep(tx, key, record) -> None:
        pass

    restore.reducer("replacing", _delete_row, unconfirmed=keep)
    with pytest.raises(ValueError, match="pure reduction"):
        await restore.record("replacing", {"id": 1}, {})
    assert await restore.record("row-deleted", {"id": 1}, {}) > 0
    with pytest.raises(ValueError, match="no reducer"):
        await restore.record("unregistered", {"id": 1}, {})


async def test_a_transactions_reductions_are_recorded_all_or_none(test_db_factory):
    content, ledger, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a'), (2, 'b')")
    # The second reduction cannot be stored (its key is not JSON), so neither
    # is recorded and the content transaction does not commit.
    with pytest.raises(TypeError):
        async with restore.transaction() as tx:
            await restore.defer(tx, "row-deleted", {"id": 1}, {})
            await restore.defer(tx, "row-deleted", {"id": object()}, {})
            await _delete_row(tx, {"id": 1}, {})
    assert await ledger.fetch_value(f"SELECT count(*) FROM {ENTRIES}") == 0
    assert [r for r, _ in (await _snapshot(content))[0]] == [1, 2]


# --- A crash in the commit window -------------------------------------------
#
# The actor process records its reduction to the ledger and starts its content
# commit; a deferred trigger holds that commit open. The test then SIGKILLs the
# actor (no handler of it runs) and terminates its content backend, so the
# content transaction aborts as it does when a process dies mid-commit.

HOLD_COMMIT = """
CREATE TABLE {{tables.release_commit}} (released BOOLEAN PRIMARY KEY);
CREATE FUNCTION {{tables.hold_commit}}() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    LOOP
        EXIT WHEN EXISTS (SELECT 1 FROM {{tables.release_commit}});
        PERFORM pg_sleep(0.05);
    END LOOP;
    RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER hold_commit AFTER DELETE ON {{tables.rows}}
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {{tables.hold_commit}}();
"""


async def _until(condition, seconds: float = 20) -> None:
    async with asyncio.timeout(seconds):
        while not await condition():
            await asyncio.sleep(0.05)


async def _crash_mid_commit(
    content, ledger, row_id: int, *, kind: str = "row-deleted", after_commit: bool = False
) -> None:
    """Kill the actor before its content commit, or with ``after_commit`` just
    after it, before the ledger hears that it committed."""
    await content.execute(HOLD_COMMIT)
    actor = await _actor(content, ledger, row_id, kind)
    try:
        await _until(lambda: _held(content))
        assert await ledger.fetch_value(
            f"SELECT state FROM {ENTRIES} ORDER BY seq DESC LIMIT 1"
        ) == "pending"
        if after_commit:
            # Hold the ledger's confirmation, let the content commit, then kill.
            async with ledger.transaction() as hold:
                await hold.execute(
                    f"SELECT 1 FROM {ENTRIES} WHERE state = 'pending' FOR UPDATE"
                )
                await content.execute("INSERT INTO {{tables.release_commit}} VALUES (TRUE)")

                async def confirming() -> bool:
                    return bool(await ledger.fetch_value(
                        "SELECT count(*) FROM pg_stat_activity"
                        " WHERE datname = current_database() AND wait_event_type = 'Lock'"
                    ))

                await _until(confirming)
                actor.kill()
                await actor.wait()
                # The dead process's waiting confirmation dies with it.
                await ledger.execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                    " WHERE datname = current_database() AND wait_event_type = 'Lock'"
                )
    finally:
        if actor.returncode is None:
            actor.kill()
            await actor.wait()
    await content.execute(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
        " WHERE datname = current_database() AND application_name = 'restore-crash-actor'"
    )

    async def gone() -> bool:
        return not await held_any(content)

    await _until(gone)
    await content.execute("DROP TRIGGER hold_commit ON {{tables.rows}}")
    await content.execute("DROP TABLE {{tables.release_commit}}")
    await content.execute("DROP FUNCTION {{tables.hold_commit}}()")


async def _actor(content, ledger, row_id: int, kind: str):
    return await asyncio.create_subprocess_exec(
        # -P: the tests directory must not shadow the standard library.
        sys.executable, "-P", str(Path(__file__).with_name("restore_crash_actor.py")),
        content.config.get_dsn(), ledger.config.get_dsn(), content.config.schema_name, str(row_id),
        kind,
    )


async def _held(content) -> bool:
    return bool(await content.fetch_value(
        "SELECT count(*) FROM pg_stat_activity"
        " WHERE datname = current_database() AND application_name = 'restore-crash-actor' AND wait_event = 'PgSleep'"
    ))


async def held_any(content) -> bool:
    return bool(await content.fetch_value(
        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND application_name = 'restore-crash-actor'"
    ))


async def test_a_crash_in_the_commit_window_is_settled_unconfirmed(test_db_factory):
    """Nothing proves the crashed act did not commit, so it is never abandoned:
    its kind's unconfirmed reducer decides, at every start, on any database."""
    content, ledger, restore = await _ledger(test_db_factory)
    kept = []

    async def keep(tx, key, record) -> None:
        kept.append(key["id"])

    restore.reducer("row-kept", _delete_row, unconfirmed=keep)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'live')")
    await _crash_mid_commit(content, ledger, 1, kind="row-kept")

    await restore.reapply()
    await restore.reapply()

    assert [r for r, _ in (await _snapshot(content))[0]] == [1]
    assert kept == [1, 1]
    assert await ledger.fetch_value(f"SELECT state FROM {ENTRIES}") == "unconfirmed"


async def test_a_restore_takes_the_unconfirmed_reducer_for_a_crashed_entry(test_db_factory):
    content, ledger, restore = await _ledger(test_db_factory)
    unconfirmed = []

    async def keep(tx, key, record) -> None:
        unconfirmed.append(key["id"])

    restore.reducer("row-kept", _delete_row, unconfirmed=keep)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a'), (2, 'b'), (3, 'c')")
    backup = await _snapshot(content)
    await _delete(restore, content, 2)  # confirmed after the backup
    await _crash_mid_commit(content, ledger, 1, kind="row-kept")

    await _restore(content, backup)
    await restore.reapply()

    assert unconfirmed == [1]
    assert [r for r, _ in (await _snapshot(content))[0]] == [1, 3]


async def test_a_crash_after_the_content_commit_is_confirmed_by_its_marker(test_db_factory):
    content, ledger, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a'), (2, 'b')")
    await _crash_mid_commit(content, ledger, 1, after_commit=True)
    assert await ledger.fetch_value(f"SELECT state FROM {ENTRIES}") == "pending"
    assert [r for r, _ in (await _snapshot(content))[0]] == [2]

    await restore.reapply()

    assert await ledger.fetch_value(f"SELECT state FROM {ENTRIES}") == "confirmed"
    assert [r for r, _ in (await _snapshot(content))[0]] == [2]


async def test_a_commit_that_raises_leaves_its_entries_for_reapply_to_settle(test_db_factory):
    content, ledger, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute(
        "CREATE TABLE {{tables.once}} (id INTEGER UNIQUE DEFERRABLE INITIALLY DEFERRED)"
    )
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a'), (2, 'b')")
    with pytest.raises(Exception, match="unique|duplicate"):
        async with restore.transaction() as tx:
            await restore.defer(tx, "row-deleted", {"id": 1}, {})
            await _delete_row(tx, {"id": 1}, {})
            await tx.execute("INSERT INTO {{tables.once}} VALUES (1), (1)")
    # A raised commit is no proof that nothing committed: the entry stays
    # pending, and reapply settles it unconfirmed (no marker). A pure
    # reduction's unconfirmed reducer is the reducer: the act is completed.
    assert await ledger.fetch_value(f"SELECT state FROM {ENTRIES}") == "pending"
    await restore.reapply()
    assert await ledger.fetch_value(f"SELECT state FROM {ENTRIES}") == "unconfirmed"
    assert [r for r, _ in (await _snapshot(content))[0]] == [2]


async def test_reapply_waits_for_a_writer_in_its_commit(test_db_factory):
    content, ledger, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a'), (2, 'b')")
    await content.execute(HOLD_COMMIT)
    actor = await _actor(content, ledger, 1, "row-deleted")
    try:
        await _until(lambda: _held(content))
        reapplying = asyncio.create_task(restore.reapply())

        async def waiting() -> bool:
            return bool(await content.fetch_value(
                "SELECT count(*) FROM pg_stat_activity"
                " WHERE datname = current_database() AND wait_event = 'advisory'"
            ))

        await _until(waiting)
        await content.execute("INSERT INTO {{tables.release_commit}} VALUES (TRUE)")
        await asyncio.wait_for(reapplying, 20)
    finally:
        actor.kill()
        await actor.wait()
    assert await ledger.fetch_value(f"SELECT state FROM {ENTRIES}") == "confirmed"
    assert [r for r, _ in (await _snapshot(content))[0]] == [2]


async def test_an_unconfirmed_entry_stays_unconfirmed_across_restores(test_db_factory):
    content, ledger, restore = await _ledger(test_db_factory)
    kept = []

    async def keep(tx, key, record) -> None:
        kept.append(key["id"])

    restore.reducer("row-kept", _delete_row, unconfirmed=keep)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a'), (2, 'b'), (3, 'c')")
    backup = await _snapshot(content)
    await _delete(restore, content, 2)
    await _crash_mid_commit(content, ledger, 1, kind="row-kept")

    for _ in range(2):
        await _restore(content, backup)
        await restore.reapply()

    assert kept == [1, 1]
    assert await ledger.fetch_value(
        f"SELECT state FROM {ENTRIES} WHERE kind = 'row-kept'"
    ) == "unconfirmed"


async def test_a_kind_states_its_unconfirmed_behaviour_when_it_registers(test_db_factory):
    _, _, restore = await _ledger(test_db_factory)
    with pytest.raises(TypeError):
        restore.reducer("no-unconfirmed", _delete_row)  # type: ignore[call-arg]


async def test_reapply_applies_no_entry_it_could_not_settle(test_db_factory):
    content, ledger, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'live')")
    await _crash_mid_commit(content, ledger, 1)
    # The ledger refuses the settlement once.
    await ledger.execute("""
        CREATE FUNCTION {{tables.refuse_settle}}() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'settlement refused'; END $$;
        CREATE TRIGGER refuse_settle BEFORE UPDATE ON {{tables.restore_entries}}
            FOR EACH ROW EXECUTE FUNCTION {{tables.refuse_settle}}();
    """)
    gate = RestoreGate()
    gate.register(restore.reapply)
    with pytest.raises(Exception, match="settlement refused"):
        await gate.reapply()
    assert not gate.ready
    assert [r for r, _ in (await _snapshot(content))[0]] == [1]
    assert await ledger.fetch_value(f"SELECT state FROM {ENTRIES}") == "pending"


async def test_an_entry_recorded_after_the_settlement_is_not_applied(test_db_factory):
    """A writer that records once reapply's settlement has released its lock
    (another process, during a rolling deploy) and is then refused leaves its
    old row: reapply applies only what it settled. The writer here is the
    ledger itself, recording a pending entry with the settlement's update,
    for content that never changes."""
    content, ledger, restore = await _ledger(test_db_factory)

    async def keep(tx, key, record) -> None:
        pass

    restore.reducer("row-kept", _delete_row, unconfirmed=keep)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'live'), (2, 'b')")
    await _crash_mid_commit(content, ledger, 2, kind="row-kept")  # gives the settlement an update
    await ledger.execute("""
        CREATE FUNCTION {{tables.late_writer}}() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO {{tables.restore_entries}} (kind, key, record, state)
            VALUES ('row-deleted', '{"id": 1}', '{}', 'pending');
            RETURN NULL;
        END $$;
        CREATE TRIGGER late_writer AFTER UPDATE ON {{tables.restore_entries}}
            FOR EACH STATEMENT EXECUTE FUNCTION {{tables.late_writer}}();
    """)

    await restore.reapply()

    assert [r for r, _ in (await _snapshot(content))[0]] == [1, 2]


async def test_a_lost_confirmation_never_loses_the_reduction_on_a_restore(test_db_factory):
    """A writer commits, its confirmation is refused, the service goes on; a
    restore of a backup taken before the act must still apply the kind's
    unconfirmed reducer, never abandon the entry."""
    content, ledger, restore = await _ledger(test_db_factory)
    kept = []

    async def keep(tx, key, record) -> None:
        kept.append(key["id"])

    restore.reducer("row-kept", _delete_row, unconfirmed=keep)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a')")
    backup = await _snapshot(content)
    await ledger.execute("""
        CREATE FUNCTION {{tables.refuse_confirm}}() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'confirmation refused'; END $$;
        CREATE TRIGGER refuse_confirm BEFORE UPDATE ON {{tables.restore_entries}}
            FOR EACH ROW EXECUTE FUNCTION {{tables.refuse_confirm}}();
    """)
    async with restore.transaction() as tx:
        await restore.defer(tx, "row-kept", {"id": 1}, {})
        await _delete_row(tx, {"id": 1}, {})
    await ledger.execute("DROP TRIGGER refuse_confirm ON {{tables.restore_entries}}")
    assert await ledger.fetch_value(f"SELECT state FROM {ENTRIES}") == "pending"

    await _restore(content, backup)
    await restore.reapply()

    assert kept == [1]
    assert await ledger.fetch_value(f"SELECT state FROM {ENTRIES}") == "unconfirmed"


async def test_the_recovery_pass_confirms_a_committed_entry_while_serving(test_db_factory):
    """A committed write whose confirmation failed is confirmed by its marker
    within one recovery pass, not only at the next start; the pass applies no
    reducer."""
    content, ledger, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a'), (2, 'b')")
    await _crash_mid_commit(content, ledger, 1, after_commit=True)
    await _crash_mid_commit(content, ledger, 2)  # never committed: no marker
    states = f"SELECT state FROM {ENTRIES} ORDER BY seq"
    assert [r["state"] for r in await ledger.fetch_all(states)] == ["pending", "pending"]

    assert await restore.confirm_pending() == 1

    assert [r["state"] for r in await ledger.fetch_all(states)] == ["confirmed", "pending"]
    assert [r for r, _ in (await _snapshot(content))[0]] == [2]


# --- Deferral from a savepoint (aweb-acyp 5b-0) ------------------------------
#
# A deferred reduction is staged in the content database, in the act's own
# transaction or savepoint, so a savepoint that rolls back takes its deferral
# with it. Only the top-level ledger transaction moves what survives to the
# ledger, before its commit.

STAGED = "{{tables.restore_deferred}}"


async def _rows(content) -> list[int]:
    return [r for r, _ in (await _snapshot(content))[0]]


async def test_a_deferral_in_a_released_savepoint_is_recorded(test_db_factory):
    content, ledger, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a')")
    async with restore.transaction() as tx:
        async with tx.transaction() as savepoint:
            await restore.defer(savepoint, "row-deleted", {"id": 1}, {})
            await _delete_row(savepoint, {"id": 1}, {})
    assert await ledger.fetch_value(f"SELECT count(*) FROM {ENTRIES} WHERE state = 'confirmed'") == 1
    assert await content.fetch_value(f"SELECT count(*) FROM {STAGED}") == 0


async def test_a_deferral_in_a_rolled_back_savepoint_is_not_recorded(test_db_factory):
    content, ledger, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a')")

    class Refused(Exception):
        pass

    async with restore.transaction() as tx:
        with pytest.raises(Refused):
            async with tx.transaction() as savepoint:
                await restore.defer(savepoint, "row-deleted", {"id": 1}, {})
                await _delete_row(savepoint, {"id": 1}, {})
                raise Refused
    assert await ledger.fetch_value(f"SELECT count(*) FROM {ENTRIES}") == 0
    await restore.reapply()
    assert await _rows(content) == [1]


async def test_a_rolled_back_act_retried_in_the_same_transaction_records_once(test_db_factory):
    content, ledger, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a')")

    class Refused(Exception):
        pass

    async with restore.transaction() as tx:
        with pytest.raises(Refused):
            async with tx.transaction() as attempt:
                await restore.defer(attempt, "row-deleted", {"id": 1}, {})
                raise Refused
        async with tx.transaction() as attempt:
            await restore.defer(attempt, "row-deleted", {"id": 1}, {})
            await _delete_row(attempt, {"id": 1}, {})
    assert await ledger.fetch_value(f"SELECT count(*) FROM {ENTRIES}") == 1


async def test_a_raw_savepoint_rollback_leaves_nothing(test_db_factory):
    """The approvals store's pattern without pgdbm's context manager."""
    content, ledger, restore = await _ledger(test_db_factory)
    async with restore.transaction() as tx:
        await tx.connection.execute("SAVEPOINT attempt")
        await restore.defer(tx, "row-deleted", {"id": 1}, {})
        await tx.connection.execute("ROLLBACK TO SAVEPOINT attempt")
    assert await ledger.fetch_value(f"SELECT count(*) FROM {ENTRIES}") == 0


async def test_a_deferral_through_another_managers_view_of_the_connection(test_db_factory):
    """A component may re-wrap the connection with its own manager and schema:
    the staged row still lands in the ledger's content schema."""
    from pgdbm.core import TransactionManager

    content, ledger, restore = await _ledger(test_db_factory)
    other = AsyncDatabaseManager(
        DatabaseConfig(connection_string=content.config.get_dsn(), schema="other_schema")
    )
    await other.connect()
    try:
        async with restore.transaction() as tx:
            await restore.defer(
                TransactionManager(tx.connection, other), "row-deleted", {"id": 1}, {}
            )
    finally:
        await other.disconnect()
    assert await ledger.fetch_value(f"SELECT count(*) FROM {ENTRIES}") == 1


async def test_a_deferral_after_the_body_is_refused(test_db_factory):
    content, ledger, restore = await _ledger(test_db_factory)
    held = []
    async with restore.transaction() as tx:
        held.append(tx)
    with pytest.raises(RuntimeError, match="RestoreLedger.transaction"):
        await restore.defer(held[0], "row-deleted", {"id": 1}, {})
    async with content.transaction() as plain:
        with pytest.raises(RuntimeError, match="RestoreLedger.transaction"):
            await restore.defer(plain, "row-deleted", {"id": 1}, {})


async def test_reapply_refuses_a_content_database_holding_a_staged_reduction(test_db_factory):
    """A committed content database never holds one; a database that does is
    not a backup of a committed state."""
    content, _, restore = await _ledger(test_db_factory)
    await content.execute(
        f"INSERT INTO {STAGED} (kind, key, record) VALUES ('row-deleted', '{{}}', '{{}}')"
    )
    with pytest.raises(RestoreRefused, match="staged"):
        await restore.reapply()


async def test_a_ledger_transaction_refuses_to_commit_around_a_leftover_staged_row(test_db_factory):
    """A staged row still visible after the transaction removed its own can
    only be a committed leftover: the transaction refuses before its commit."""
    content, ledger, restore = await _ledger(test_db_factory)
    await content.execute(ROWS)
    await content.execute("INSERT INTO {{tables.rows}} VALUES (1, 'a')")
    await content.execute(
        f"INSERT INTO {STAGED} (kind, key, record) VALUES ('row-deleted', '{{}}', '{{}}')"
    )
    with pytest.raises(RestoreRefused, match="outlived"):
        async with restore.transaction() as tx:
            await restore.defer(tx, "row-deleted", {"id": 1}, {})
            await _delete_row(tx, {"id": 1}, {})
    assert await ledger.fetch_value(f"SELECT count(*) FROM {ENTRIES}") == 0
    assert await _rows(content) == [1]


async def test_the_crash_cleanup_never_touches_another_databases_backends(test_db_factory):
    """A backend of another database that happens to carry the actor's
    application name survives the crash test's cleanup and waits: the shared
    server's other runs are never terminated (secrets dc12d693)."""
    other = await test_db_factory.create_db(suffix="bystander")
    import asyncpg

    bystander = await asyncpg.connect(other.config.get_dsn())
    try:
        await bystander.execute("SET application_name = 'restore-crash-actor'")
        await test_a_crash_in_the_commit_window_is_settled_unconfirmed(test_db_factory)
        assert await bystander.fetchval("SELECT 1") == 1
    finally:
        await bystander.close()
