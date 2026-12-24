"""The restoring manager: every transaction an app opens through it is a
restore transaction (aweb-acyp opener head; secrets b041f9d9, naapp-review
41c84539). It is the manager an app's components are handed once the app keeps
a restore ledger, so no path can open a plain transaction and lose a deferral."""

from __future__ import annotations

from datetime import timedelta

import pytest
from pgdbm.core import TransactionManager

from aweb_naapp.restore_ledger import Reductions, RestoreLedger, RestoringManager

ROWS = "CREATE TABLE {{tables.rows}} (id INT PRIMARY KEY)"


async def _ledger(test_db_factory):
    content = await test_db_factory.create_db(suffix="restoring", schema="app")
    restore = RestoreLedger(
        content, await test_db_factory.create_db(suffix="restoring_ledger"), name="test ledger"
    )
    await restore.migrate()
    await content.execute(ROWS)
    entries = []

    async def note(tx, key, record) -> None:
        entries.append(key["id"])

    restore.reducer("noted", note, unconfirmed=note)
    return content, restore, entries


async def _recorded(restore) -> list[int]:
    rows = await restore.ledger.fetch_all(
        "SELECT key FROM {{tables.restore_entries}} WHERE state <> 'abandoned' ORDER BY seq"
    )
    import json

    return [json.loads(row["key"])["id"] if isinstance(row["key"], str) else row["key"]["id"] for row in rows]


class Failed(Exception):
    pass


async def test_a_plain_looking_transaction_is_a_restore_transaction(test_db_factory):
    content, restore, _ = await _ledger(test_db_factory)
    db = RestoringManager(restore)
    async with db.transaction() as tx:
        await tx.execute("INSERT INTO {{tables.rows}} VALUES (1)")
        await restore.defer(tx, "noted", {"id": 1}, {})
    assert await _recorded(restore) == [1]
    assert (db.schema, await db.fetch_value("SELECT count(*) FROM {{tables.rows}}")) == ("app", 1)


async def test_a_deferral_rolls_back_with_its_act(test_db_factory):
    _, restore, _ = await _ledger(test_db_factory)
    db = RestoringManager(restore)
    with pytest.raises(Failed):
        async with db.transaction() as tx:
            await restore.defer(tx, "noted", {"id": 1}, {})
            raise Failed
    assert await _recorded(restore) == []


async def test_an_explicit_opener_on_the_restoring_manager_opens_one_ledger_transaction(
    test_db_factory,
):
    """naapp-review condition 1: Reductions.transaction(restoring) is one
    restore transaction, not one inside another."""
    _, restore, _ = await _ledger(test_db_factory)
    db = RestoringManager(restore)
    reductions = Reductions(restore, max_backup_age=timedelta(days=1))
    async with reductions.transaction(db) as tx:
        pid = await tx.fetch_value("SELECT pg_backend_pid()")
        await reductions.defer(tx, "noted", {"id": 1}, {})
        async with tx.transaction() as savepoint:
            assert await savepoint.fetch_value("SELECT pg_backend_pid()") == pid
            await reductions.defer(savepoint, "noted", {"id": 2}, {})
    assert await _recorded(restore) == [1, 2]
    with pytest.raises(Failed):
        async with reductions.transaction(db) as tx:
            await reductions.defer(tx, "noted", {"id": 3}, {})
            raise Failed
    assert await _recorded(restore) == [1, 2]


@pytest.mark.parametrize("refuse_at", [1, 2])
async def test_a_commit_guard_refuses_the_act_and_its_deferred_reduction(test_db_factory, refuse_at):
    content, restore, _ = await _ledger(test_db_factory)
    calls = 0

    def guard() -> None:
        nonlocal calls
        calls += 1
        if calls == refuse_at:
            raise Failed

    with pytest.raises(Failed):
        async with restore.transaction(before_commit=guard) as tx:
            await tx.execute("INSERT INTO {{tables.rows}} VALUES (1)")
            await restore.defer(tx, "noted", {"id": 1}, {})

    assert calls == refuse_at
    assert await content.fetch_value("SELECT count(*) FROM {{tables.rows}}") == 0
    assert await _recorded(restore) == []
    states = await restore.ledger.fetch_all("SELECT state FROM {{tables.restore_entries}}")
    assert [row["state"] for row in states] == ([] if refuse_at == 1 else ["abandoned"])


async def test_a_rewrapped_connection_and_a_rolled_back_savepoint_behave_as_before(test_db_factory):
    content, restore, _ = await _ledger(test_db_factory)
    db = RestoringManager(restore)
    async with db.transaction() as tx:
        rewrapped = TransactionManager(tx.connection, content)
        await restore.defer(rewrapped, "noted", {"id": 1}, {})
        try:
            async with tx.transaction() as savepoint:
                await restore.defer(savepoint, "noted", {"id": 2}, {})
                raise Failed
        except Failed:
            pass
    assert await _recorded(restore) == [1]


async def test_an_autocommit_write_cannot_defer(test_db_factory):
    """Autocommit stays plain and out of scope: a reduction attempted outside
    any transaction refuses loudly."""
    _, restore, _ = await _ledger(test_db_factory)
    db = RestoringManager(restore)
    async with db.acquire() as connection:
        with pytest.raises(RuntimeError):
            await restore.defer(TransactionManager(connection, db), "noted", {"id": 1}, {})
    assert await _recorded(restore) == []


async def test_the_ledger_never_holds_the_restoring_manager(test_db_factory):
    _, restore, _ = await _ledger(test_db_factory)
    db = RestoringManager(restore)
    with pytest.raises(ValueError):
        RestoreLedger(db, restore.ledger, name="swapped")


async def test_components_on_the_restoring_manager_bind_to_its_ledger(test_db_factory):
    _, restore, _ = await _ledger(test_db_factory)
    reductions = Reductions(restore, max_backup_age=timedelta(days=1))
    reductions.bind("component", RestoringManager(restore))


async def test_a_read_only_transaction_works_and_still_refuses_a_leftover(test_db_factory):
    """A transaction that deferred nothing, a read-only one included, runs
    only the leftover check, which writes nothing; C3 still refuses."""
    content, restore, _ = await _ledger(test_db_factory)
    db = RestoringManager(restore)
    async with db.transaction() as tx:
        await tx.execute("SET TRANSACTION READ ONLY")
        assert await tx.fetch_value("SELECT count(*) FROM {{tables.rows}}") == 0
    await content.execute(
        "INSERT INTO {{tables.restore_deferred}} (kind, key, record) VALUES ('noted', '{}', '{}')"
    )
    with pytest.raises(Exception, match="outlived"):
        async with db.transaction() as tx:
            await tx.execute("SET TRANSACTION READ ONLY")


async def test_an_installation_fence_must_share_the_ledgers_content_schema(test_db_factory):
    """naapp-review 891b57f1: the retirement's reducer re-runs on_retire on
    reapply's transaction, which renders with the ledger content's manager."""
    from pgdbm import AsyncDatabaseManager

    from aweb_naapp.runtime.installation import InstallationFence

    content, restore, _ = await _ledger(test_db_factory)
    other = AsyncDatabaseManager(pool=content._pool, schema="elsewhere")
    reductions = Reductions(restore, max_backup_age=timedelta(days=1))
    with pytest.raises(ValueError):
        InstallationFence(other, app_id="app", grants=None, reductions=reductions)
    InstallationFence(RestoringManager(restore), app_id="app", grants=None, reductions=reductions)


async def test_an_act_that_defers_and_then_fails_leaves_nothing_tracked(test_db_factory):
    """naapp-review on #177: the ledger forgets a refused act's connection,
    however the body ends."""
    _, restore, _ = await _ledger(test_db_factory)
    db = RestoringManager(restore)
    for _ in range(3):
        with pytest.raises(Failed):
            async with db.transaction() as tx:
                await restore.defer(tx, "noted", {"id": 1}, {})
                raise Failed
    assert restore._deferred == set() and restore._open == set()
