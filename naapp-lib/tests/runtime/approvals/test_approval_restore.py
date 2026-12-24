"""A restored content database never serves an approval reduced after its
backup (aweb-acyp head 5b-1; design note sections 6.1, 8.4 and 11).

Each case takes the backup while the approval is in an earlier state than
the one the act moves it from, makes the act through the store, puts the
backup back and reapplies the ledger, as the next start does.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio

from aweb_naapp.restore_ledger import NO_RESTORE_LEDGER, Reductions, RestoreLedger
from aweb_naapp.runtime.approvals import ApprovalState, Decision, PgApprovalStore
from tests.runtime.approvals.support import APPROVER, World, build_world
from tests.runtime.approvals.test_approvals import REQUEST, approved, decide, mint

TABLES = ("approval_candidates", "approvals", "approval_links", "restore_high_water", "restore_applied")


@pytest_asyncio.fixture
async def world(test_db_factory) -> World:
    db = await test_db_factory.create_db(suffix="approvals", schema="app")
    restore = RestoreLedger(
        db, await test_db_factory.create_db(suffix="approvals_ledger"), name="approvals ledger"
    )
    await restore.migrate()
    built = await build_world(db, reductions=Reductions(restore, max_backup_age=timedelta(days=30)))
    built.restore = restore
    return built


async def _backup(db):
    return {t: await db.fetch_all(f"SELECT * FROM {{{{tables.{t}}}}}") for t in TABLES}


async def _restore(db, taken) -> None:
    async with db.transaction() as tx:
        await tx.execute("SET LOCAL session_replication_role = replica")
        for table in reversed(TABLES):
            await tx.execute(f"DELETE FROM {{{{tables.{table}}}}}")
        for table in TABLES:
            for row in taken[table]:
                columns = list(row.keys())
                marks = ", ".join(f"${i}" for i in range(1, len(columns) + 1))
                await tx.execute(
                    f"INSERT INTO {{{{tables.{table}}}}} ({', '.join(columns)}) VALUES ({marks})",
                    *row.values(),
                )


async def _state(world: World, approval_id: str) -> tuple[str, bool, bool]:
    row = await world.store.db.fetch_one(
        "SELECT a.state, a.revoked_at IS NOT NULL AS revoked,"
        " bool_and(l.revoked_at IS NOT NULL OR l.used_at IS NOT NULL) AS links_dead"
        " FROM {{tables.approvals}} a LEFT JOIN {{tables.approval_links}} l USING (approval_id)"
        " WHERE a.approval_id = $1 GROUP BY a.state, a.revoked_at",
        approval_id,
    )
    return row["state"], row["revoked"], bool(row["links_dead"])


async def test_an_approval_revoked_after_it_was_approved_stays_revoked_from_pending(world):
    """The owner revokes an approved approval; the backup holds it pending,
    with its live link. naapp-review 5b-1 F1: the reduction must hold."""
    _, pending = await mint(world)
    taken = await _backup(world.store.db)
    await decide(world, pending)
    await world.approvals.revoke(pending.approval_id, revoked_by="owner-1")

    await _restore(world.store.db, taken)
    assert (await _state(world, pending.approval_id))[0] == "pending"
    await world.restore.reapply()

    assert await _state(world, pending.approval_id) == ("revoked", True, True)


async def test_an_approval_revoked_while_pending_stays_revoked(world):
    _, pending = await mint(world)
    taken = await _backup(world.store.db)
    await world.approvals.revoke(pending.approval_id, revoked_by="owner-1")

    await _restore(world.store.db, taken)
    await world.restore.reapply()

    assert await _state(world, pending.approval_id) == ("revoked", True, True)


async def test_a_rejected_approval_stays_rejected(world):
    _, pending = await mint(world)
    taken = await _backup(world.store.db)
    await decide(world, pending, Decision.REJECT)

    await _restore(world.store.db, taken)
    assert (await _state(world, pending.approval_id))[0] == "pending"
    await world.restore.reapply()

    assert await _state(world, pending.approval_id) == ("rejected", False, True)
    assert (await world.approvals.get(pending.approval_id)).state is ApprovalState.REJECTED


async def test_a_retired_candidate_stays_retired(world):
    _, pending = await mint(world)
    taken = await _backup(world.store.db)
    async with world.store.db.transaction() as tx:
        await world.store.retire_candidate(APPROVER.subject, datetime.now(UTC), tx)

    await _restore(world.store.db, taken)
    await world.restore.reapply()

    retired = await world.store.db.fetch_value(
        "SELECT retired_at IS NOT NULL FROM {{tables.approval_candidates}}"
        " WHERE approval_id = $1 AND subject = $2",
        pending.approval_id,
        APPROVER.subject,
    )
    assert retired
    assert (await _state(world, pending.approval_id))[2]


async def test_a_revocation_after_a_failed_retry_never_lands_on_a_later_dispatch(world):
    """Revoked from consumed with the dispatch not sent: a later retry may
    move it to dispatching, which follows not_sent, so the guard excludes it."""
    from aweb_naapp.runtime.approvals import DispatchOutcome

    approval = await approved(world, REQUEST)
    await world.approvals.admit(approval.approval_id, REQUEST, "op-1")
    await world.approvals.record_outcome(approval.approval_id, "op-1", DispatchOutcome.NOT_SENT)
    taken = await _backup(world.store.db)
    async with world.store.db.transaction() as tx:
        [revoked] = await world.store.revoke_many([approval.approval_id], datetime.now(UTC), tx)
    assert revoked.revoked_at is not None
    # The backup is restored with its dispatch retried and in flight.
    taken["approvals"] = [
        {**row, "dispatch_outcome": "dispatching"} for row in taken["approvals"]
    ]

    await _restore(world.store.db, taken)
    await world.restore.reapply()

    assert await world.store.db.fetch_value(
        "SELECT revoked_at IS NULL FROM {{tables.approvals}} WHERE approval_id = $1",
        approval.approval_id,
    )


def test_an_approval_closing_applies_from_its_state_or_any_earlier_one():
    from aweb_naapp.runtime.approvals.store import revocable_from

    assert revocable_from("pending") == {"pending"}
    assert revocable_from("approved") == {"pending", "approved"}
    assert revocable_from("consumed") == {"pending", "approved", "consumed"}


async def test_a_store_refuses_a_ledger_of_another_database(test_db_factory):
    db = await test_db_factory.create_db(suffix="approvals", schema="app")
    other = await test_db_factory.create_db(suffix="other_content")
    restore = RestoreLedger(
        other, await test_db_factory.create_db(suffix="approvals_ledger"), name="approvals ledger"
    )
    with pytest.raises(ValueError, match="content database"):
        PgApprovalStore(db, reductions=Reductions(restore, max_backup_age=timedelta(days=30)))
    PgApprovalStore(db, reductions=NO_RESTORE_LEDGER)


async def test_two_stores_share_one_ledger_and_each_has_its_entries_reduced(test_db_factory):
    """Two approvals stores in different schemas of one database, on one
    shared pool (pgdbm's production pattern: no per-manager config), record
    to one ledger; each one's reductions are applied in its own schema.
    naapp-review F1 on #167."""
    from pgdbm import AsyncDatabaseManager, DatabaseConfig

    seed = await test_db_factory.create_db(suffix="approvals", schema="app")
    pool = await AsyncDatabaseManager.create_shared_pool(
        DatabaseConfig(connection_string=seed.config.get_dsn())
    )
    try:
        first_db = AsyncDatabaseManager(pool=pool, schema="app")
        second_db = AsyncDatabaseManager(pool=pool, schema="app_two")
        await second_db.execute('CREATE SCHEMA IF NOT EXISTS "app_two"')
        restore = RestoreLedger(
            first_db, await test_db_factory.create_db(suffix="approvals_ledger"), name="approvals ledger"
        )
        await restore.migrate()
        reductions = Reductions(restore, max_backup_age=timedelta(days=30))
        worlds = [await build_world(db, reductions=reductions) for db in (first_db, second_db)]
        # The same manager again is the same registration, not an error.
        PgApprovalStore(first_db, reductions=reductions)

        pending = [(await mint(world))[1] for world in worlds]
        approval_tables = TABLES[:3]
        taken = [
            {t: await world.store.db.fetch_all(f"SELECT * FROM {{{{tables.{t}}}}}") for t in approval_tables}
            for world in worlds
        ]
        for world, approval in zip(worlds, pending, strict=True):
            await world.approvals.revoke(approval.approval_id, revoked_by="owner-1")
        for world, backup in zip(worlds, taken, strict=True):
            async with world.store.db.transaction() as tx:
                await tx.execute("SET LOCAL session_replication_role = replica")
                for table in reversed(approval_tables):
                    await tx.execute(f"DELETE FROM {{{{tables.{table}}}}}")
                for table in approval_tables:
                    for row in backup[table]:
                        columns = list(row.keys())
                        marks = ", ".join(f"${i}" for i in range(1, len(columns) + 1))
                        await tx.execute(
                            f"INSERT INTO {{{{tables.{table}}}}} ({', '.join(columns)}) VALUES ({marks})",
                            *row.values(),
                        )
        await restore.reapply()

        for world, approval in zip(worlds, pending, strict=True):
            assert await _state(world, approval.approval_id) == ("revoked", True, True)
    finally:
        await pool.close()


class Refused(Exception):
    """A later step of the act's transaction fails after its reduction."""


class _RefusingFence:
    """A caller's authority that holds at prepare and is gone at the final check."""

    async def prepare(self, tx) -> None:
        return None

    async def check(self, tx) -> None:
        raise Refused


async def test_a_rejection_refused_at_its_final_check_rejects_nothing_at_the_next_start(world):
    """secrets c93c6b2d: the decision's audit and fence follow the
    reduction; a refusal there rolls the decision back, and a start
    rejects nothing."""
    _, pending = await mint(world)
    with pytest.raises(Refused):
        await decide(world, pending, Decision.REJECT, fence=_RefusingFence())

    await world.restore.reapply()  # the next start

    assert (await _state(world, pending.approval_id))[:2] == ("pending", False)


async def test_a_revocation_rolled_back_revokes_nothing_at_the_next_start(world):
    _, pending = await mint(world)
    with pytest.raises(Refused):
        async with world.restore.transaction() as tx:
            await world.store.revoke_many([pending.approval_id], datetime.now(UTC), tx)
            raise Refused

    await world.restore.reapply()  # the next start

    assert (await _state(world, pending.approval_id))[:2] == ("pending", False)


async def test_a_candidate_retirement_rolled_back_retires_nothing_at_the_next_start(world):
    _, pending = await mint(world)
    with pytest.raises(Refused):
        async with world.restore.transaction() as tx:
            await world.store.retire_candidate(APPROVER.subject, datetime.now(UTC), tx)
            raise Refused

    await world.restore.reapply()  # the next start

    retired = await world.store.db.fetch_value(
        "SELECT retired_at IS NOT NULL FROM {{tables.approval_candidates}}"
        " WHERE approval_id = $1 AND subject = $2",
        pending.approval_id,
        APPROVER.subject,
    )
    assert not retired
