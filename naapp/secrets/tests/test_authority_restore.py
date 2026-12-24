"""A restored content database never serves authority removed after its backup
(aweb-acyp head 5a; design note sections 6.1, 8.4 and 10).

Each case takes a backup of the tables the act changes, makes the act through
the code that makes it in production, puts the backup back, and runs the
ledger's reapply, as the next start does. Before the fix the removed
authority comes back.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest
from aweb_naapp.restore_ledger import RestoreLedger

from aweb_secrets.custody.restore import CustodyLedger
from tests.human_owner import canonical_actor
from tests.restore_support import backup, restore
from tests.test_change_sets import (
    ALICE,
    CAROL,
    World,
    build_world,
    by_member,
    change_set,
    draft,
    enrol_owner,
    new_secret,
    sealed_value,
)
from tests.test_containment_service import act, service
from tests.test_production_bootstrap import root as root
from tests.test_use_approval_lineage import seed
from tests.test_use_approvals import uses as _uses

uses = _uses


async def _next_start_reapply(ledger_db, configured) -> None:
    """The next start's reapply, as the production root registers it: a
    process's own raw manager on the content database, composition.reductions,
    then the approvals store _compose builds on it."""
    from aweb_naapp.runtime.approvals import PgApprovalStore
    from pgdbm import AsyncDatabaseManager, DatabaseConfig

    from aweb_secrets.composition import reductions

    content = AsyncDatabaseManager(
        DatabaseConfig(connection_string=configured.database_url, schema=configured.db_schema)
    )
    await content.connect()
    try:
        restore_ledger, _, _, approvals = reductions(content, ledger_db, configured)
        PgApprovalStore(content, reductions=approvals)
        await restore_ledger.reapply()
    finally:
        await content.disconnect()


@pytest.fixture
async def world(
    change_set_databases, test_db_factory, tmp_path, passkey_origin
) -> AsyncIterator[World]:
    """The change-set world, recording to a restore ledger of its own."""
    db, registry_db = change_set_databases
    ledger = RestoreLedger(
        db, await test_db_factory.create_db(suffix="authority_ledger"), name="custody ledger"
    )
    custody_ledger = CustodyLedger(ledger, max_backup_age=timedelta(days=30))
    await ledger.migrate()
    async with build_world(
        db, registry_db, tmp_path, origin=passkey_origin, custody_ledger=custody_ledger
    ) as built:
        built.restore = ledger
        yield built


async def test_a_restore_never_serves_a_revoked_grant(uses):
    db = uses.world.db
    grant_id = await seed(uses)
    svc = await service(uses)
    taken = await backup(db, "grants")
    await act(svc, uses, "revoke-grant", grant_id)

    await restore(db, taken)
    revoked = "SELECT revoked_at IS NOT NULL FROM {{tables.grants}} WHERE grant_id = $1"
    assert not await db.fetch_value(revoked, grant_id)
    await uses.world.restore.reapply()

    assert await db.fetch_value(revoked, grant_id)


async def test_a_restore_never_serves_a_revoked_team_grant(uses):
    # aweb-aejx: a grant to the whole team is revoked by the same act and
    # tombstoned by grant_id, so a restore cannot bring it back either.
    from aweb_secrets import records
    from aweb_secrets.grant import GrantRecord
    from tests.test_use_approval_lineage import INSTALLATION_ID, SECRET_ID, TEAM

    db = uses.world.db
    seeded = await seed(uses)
    async with db.transaction() as tx:
        policy_digest = await tx.fetch_value(
            "SELECT policy_digest FROM {{tables.grants}} WHERE grant_id=$1", seeded
        )
        team_id = await tx.fetch_value(
            "SELECT team_id FROM {{tables.grants}} WHERE grant_id=$1", seeded
        )
        await records.create_grant(
            tx,
            INSTALLATION_ID,
            TEAM,
            GrantRecord.from_after(
                {
                    "v": 1,
                    "grant_id": "grt_wholeteam",
                    "secret_id": SECRET_ID,
                    "subject": {"team": team_id},
                    "capability": "use",
                    "operations": [],
                    "open_request": True,
                    "jobs": [],
                    "policy_digest": policy_digest,
                }
            ),
        )
    svc = await service(uses)
    taken = await backup(db, "grants")
    await act(svc, uses, "revoke-grant", "grt_wholeteam")

    await restore(db, taken)
    revoked = "SELECT revoked_at IS NOT NULL FROM {{tables.grants}} WHERE grant_id = $1"
    assert not await db.fetch_value(revoked, "grt_wholeteam")
    await uses.world.restore.reapply()

    assert await db.fetch_value(revoked, "grt_wholeteam")


@pytest.mark.parametrize("closing", ["expired", "cancelled"])
async def test_a_restore_never_reopens_a_closed_change_set(world, closing):
    await enrol_owner(world, ALICE, "alice@acme.com")
    sealed = await sealed_value(world)
    change = change_set(drafter=by_member(CAROL), changes=new_secret(sealed))
    await draft(world, change, sealed=[sealed])
    taken = await backup(world.db, "change_sets")
    if closing == "expired":
        assert await world.change_sets.expire(now=datetime.now(UTC) + timedelta(hours=2)) == 1
    else:
        async with world.custody.transaction() as tx:
            await world.change_sets.cancel(
                tx, change["change_id"], cancelled_by=CAROL.principal_did
            )

    await restore(world.db, taken)
    state = "SELECT state FROM {{tables.change_sets}} WHERE change_id = $1"
    assert await world.db.fetch_value(state, change["change_id"]) == "pending"
    await world.restore.reapply()

    assert await world.db.fetch_value(state, change["change_id"]) == closing


async def _confirm(world, change, tx) -> None:
    from tests.governance import view

    await world.change_sets.confirm(
        tx,
        change["change_id"],
        operation_id=f"apply-{change['change_id']}",
        fence=world.fence,
        admitted=world.admitted,
        governance_view=view(),
    )


async def test_a_restore_never_reopens_an_applied_change_set(world):
    from tests.test_change_sets import decide

    await enrol_owner(world, ALICE, "alice@acme.com")
    sealed = await sealed_value(world)
    change = change_set(drafter=by_member(CAROL), changes=new_secret(sealed))
    approval_id = await draft(world, change, sealed=[sealed])
    await decide(world, approval_id, "alice@acme.com")
    taken = await backup(world.db, "change_sets")
    # As the console confirms: in custody's restore transaction.
    async with world.custody.transaction() as tx:
        await _confirm(world, change, tx)

    await restore(world.db, taken)
    state = "SELECT state FROM {{tables.change_sets}} WHERE change_id = $1"
    assert await world.db.fetch_value(state, change["change_id"]) == "pending"
    await world.restore.reapply()

    assert await world.db.fetch_value(state, change["change_id"]) == "applied"


@pytest.mark.parametrize("restored_to", ["awaiting_approval", "received"])
@pytest.mark.parametrize("kind", ["use", "run"])
async def test_a_restore_never_reopens_a_cancelled_request(root, production_ledger, kind, restored_to):
    """Through the production root: the member's cancel of a request awaiting
    approval stays a cancel after a restore."""
    from tests.test_composition import _manager
    from tests.test_production_bootstrap import approval_request
    from tests.test_production_cancel import cancel

    service, _, configured, *_ = root
    db = service.runtime.db()
    pending = await approval_request(root, kind)
    taken = await backup(db, "dispatches")
    cancelled = await cancel(root, json.loads(pending.raw)["request_id"])
    assert cancelled.status_code == 200, cancelled.text

    # A backup holds the row as it stood then: awaiting approval, or earlier still.
    taken["dispatches"] = [{**row, "state": restored_to} for row in taken["dispatches"]]
    await restore(db, taken)
    assert await db.fetch_value("SELECT state FROM {{tables.dispatches}}") == restored_to
    async with _manager(production_ledger, configured.db_schema) as ledger_db:
        # The next start's reapply, with the production root's registrations.
        await _next_start_reapply(ledger_db, configured)

    assert await db.fetch_value("SELECT state FROM {{tables.dispatches}}") == "cancelled"


async def test_a_confirm_refused_after_it_applied_leaves_the_set_pending(world):
    """A later step of the confirm's transaction fails (the console session
    expired, the fence refused): nothing was applied, and a start applies
    nothing either. naapp-review F1 on #157."""
    from tests.test_change_sets import decide

    class Refused(Exception):
        pass

    await enrol_owner(world, ALICE, "alice@acme.com")
    sealed = await sealed_value(world)
    change = change_set(drafter=by_member(CAROL), changes=new_secret(sealed))
    approval_id = await draft(world, change, sealed=[sealed])
    await decide(world, approval_id, "alice@acme.com")
    with pytest.raises(Refused):
        async with world.custody.transaction() as tx:
            await _confirm(world, change, tx)
            raise Refused

    await world.restore.reapply()  # the next start

    state = "SELECT state FROM {{tables.change_sets}} WHERE change_id = $1"
    assert await world.db.fetch_value(state, change["change_id"]) == "pending"


async def test_a_cancel_that_loses_to_an_admission_leaves_the_run_admitted(uses):
    """The member's withdrawal runs in a savepoint and loses when the run is
    no longer awaiting approval; the admission stands, and a start leaves it
    standing. naapp-review F2 on #157."""
    from contextlib import suppress

    from aweb_naapp.dispatch import InvalidTransition

    from aweb_secrets.run_context import original_run
    from tests.test_run_dispatch_service import setup as run_setup

    context = await run_setup(uses)
    admitted = await context.service.submit(job=context.job.job_id, submission=context.submission)
    assert admitted.status == 202 and admitted.body["state"] == "admitted"
    db = uses.world.db
    dispatch_id = await db.fetch_value("SELECT dispatch_id FROM {{tables.dispatches}}")
    # As the run service opens it: the act's restore transaction.
    async with uses.world.restore.transaction() as tx:
        original = await original_run(tx, dispatch_id)
        with suppress(InvalidTransition):
            async with tx.transaction() as narrowing:
                await context.service._close_waiting(narrowing, original, "approval_expired")
    assert await db.fetch_value("SELECT state FROM {{tables.dispatches}}") == "admitted"

    await uses.world.restore.reapply()  # the next start

    assert await db.fetch_value("SELECT state FROM {{tables.dispatches}}") == "admitted"


@pytest.mark.parametrize("restored_to", ["received", "admitted"])
async def test_a_restore_to_an_earlier_state_never_revives_a_withdrawn_run(
    root, production_ledger, restored_to
):
    """A backup holds each row in an earlier state, never a later one. A run
    withdrawn from admitted comes back received, or still admitted; either
    way the withdrawal is reduced again. naapp-review 5b-1 F1, for #157."""
    from tests.test_composition import _manager
    from tests.test_production_cancel import cancel
    from tests.test_production_dispatch import admitted_run

    service, _, configured, *_ = root
    db = service.runtime.db()
    pending = await admitted_run(root)
    taken = await backup(db, "dispatches")
    withdrawn = await cancel(root, json.loads(pending.raw)["request_id"])
    assert withdrawn.status_code == 200, withdrawn.text

    # The backup was taken earlier still: the row as it stood then.
    taken["dispatches"] = [{**row, "state": restored_to} for row in taken["dispatches"]]
    await restore(db, taken)
    async with _manager(production_ledger, configured.db_schema) as ledger_db:
        await _next_start_reapply(ledger_db, configured)

    assert await db.fetch_value("SELECT state FROM {{tables.dispatches}}") == "cancelled"


def test_a_dispatch_closing_applies_from_its_state_or_any_earlier_one():
    from aweb_secrets.tombstones import restorable

    assert restorable("awaiting_approval") == {"received", "awaiting_approval"}
    assert restorable("admitted") == {"received", "awaiting_approval", "admitted"}
    # not_sent can go back to dispatching: dispatching may follow it, so it is not a guard.
    assert restorable("not_sent") == {"received", "awaiting_approval", "admitted", "not_sent"}


async def test_the_production_roots_approvals_record_to_the_restore_ledger(root, production_ledger):
    """The composed approvals store records to the real ledger, never the
    named no-ledger value: a request's approval revoked by the member's
    cancel stays revoked after a restore taken while it was pending."""
    from tests.test_composition import _manager
    from tests.test_production_bootstrap import approval_request
    from tests.test_production_cancel import cancel

    service, _, configured, *_ = root
    db = service.runtime.db()
    pending = await approval_request(root, "use")
    taken = await backup(db, "approval_candidates", "approvals", "approval_links")
    cancelled = await cancel(root, json.loads(pending.raw)["request_id"])
    assert cancelled.status_code == 200, cancelled.text

    await restore(db, taken)
    assert await db.fetch_value("SELECT state FROM {{tables.approvals}}") == "pending"
    async with _manager(production_ledger, configured.db_schema) as ledger_db:
        await _next_start_reapply(ledger_db, configured)

    assert await db.fetch_value("SELECT state FROM {{tables.approvals}}") == "revoked"


class Refused(Exception):
    """A later step of the act's transaction fails after its reduction."""


async def test_a_grant_revocation_refused_at_a_later_step_revokes_nothing(uses):
    """The governance enqueue refuses after the revocation's write: the act
    rolls back, and a start revokes nothing (secrets c93c6b2d)."""
    db = uses.world.db
    grant_id = await seed(uses)
    svc = await service(uses)

    async def refuse(*args, **kwargs):
        raise Refused

    svc.governance = refuse
    with pytest.raises(Refused):
        await act(svc, uses, "revoke-grant", grant_id)

    await uses.world.restore.reapply()  # the next start

    revoked = "SELECT revoked_at IS NOT NULL FROM {{tables.grants}} WHERE grant_id = $1"
    assert not await db.fetch_value(revoked, grant_id)


async def test_a_cancel_rolled_back_leaves_the_set_pending(world):
    await enrol_owner(world, ALICE, "alice@acme.com")
    sealed = await sealed_value(world)
    change = change_set(drafter=by_member(CAROL), changes=new_secret(sealed))
    await draft(world, change, sealed=[sealed])
    with pytest.raises(Refused):
        async with world.custody.transaction() as tx:
            await world.change_sets.cancel(
                tx, change["change_id"], cancelled_by=CAROL.principal_did
            )
            raise Refused

    await world.restore.reapply()  # the next start

    state = "SELECT state FROM {{tables.change_sets}} WHERE change_id = $1"
    assert await world.db.fetch_value(state, change["change_id"]) == "pending"


async def test_a_run_withdrawal_rolled_back_leaves_the_run_admitted(uses):
    from aweb_secrets.run_context import original_run
    from tests.test_run_dispatch_service import setup as run_setup

    context = await run_setup(uses)
    admitted = await context.service.submit(job=context.job.job_id, submission=context.submission)
    assert admitted.status == 202 and admitted.body["state"] == "admitted"
    db = uses.world.db
    dispatch_id = await db.fetch_value("SELECT dispatch_id FROM {{tables.dispatches}}")
    with pytest.raises(Refused):
        async with uses.world.restore.transaction() as tx:
            original = await original_run(tx, dispatch_id)
            assert await context.service._close_unclaimed(tx, original, "run_withdrawn")
            raise Refused

    await uses.world.restore.reapply()  # the next start

    assert await db.fetch_value("SELECT state FROM {{tables.dispatches}}") == "admitted"


async def test_a_run_refused_at_its_claim_is_never_released_after_a_restore(uses):
    """secrets 22119d07: a run with no approvals refused when its claim fails
    (here its audit target is unavailable) is backed up admitted. Restored
    and reapplied, a later claim, with the failure gone, releases nothing."""
    from aweb_secrets.runner_protocol import RunnerRefused
    from tests.test_run_dispatch_service import setup as run_setup

    context = await run_setup(uses)
    admitted = await context.service.submit(job=context.job.job_id, submission=context.submission)
    assert admitted.status == 202 and admitted.body["state"] == "admitted"
    db = uses.world.db
    taken = await backup(db, "dispatches")
    context.available[0] = False
    with pytest.raises(RunnerRefused):
        await context.service.claim(context.signed("/runner/v1/claim"))
    assert await db.fetch_value("SELECT state FROM {{tables.dispatches}}") == "refused"

    await restore(db, taken)
    assert await db.fetch_value("SELECT state FROM {{tables.dispatches}}") == "admitted"
    await uses.world.restore.reapply()  # the next start
    context.available[0] = True

    claim = await context.service.claim(context.signed("/runner/v1/claim"))
    assert claim.status == 204 and claim.body is None
    assert await db.fetch_value("SELECT state FROM {{tables.dispatches}}") == "refused"


async def test_a_dispatch_closing_refuses_a_pair_the_machine_cannot_make():
    """dispatch_closed takes the machine's transition and refuses one no
    edge of TRANSITIONS makes (naapp-review note on #167)."""
    from uuid import uuid4

    from aweb_naapp.dispatch import State, Transition

    from aweb_secrets.tombstones import Tombstones

    impossible = Transition(
        dispatch_id=uuid4(),
        subject="s",
        action="a",
        from_state=State.RECEIVED,
        to_state=State.CANCELLED,
        occurred_at=datetime.now(UTC),
    )
    with pytest.raises(ValueError):
        await Tombstones.recording_nothing().dispatch_closed(None, impossible)


async def test_every_manager_the_production_root_hands_out_restores(root):
    """aweb-acyp opener head (secrets b041f9d9): once Secrets keeps its restore
    ledger, the runtime's manager, and the shared installation fence's, open
    every transaction through it."""
    from aweb_naapp.restore_ledger import RestoringManager

    service, *_ = root
    db = service.runtime.db()
    assert isinstance(db, RestoringManager)
    assert service.runtime.installation_fence().db is db


# aweb-acyp head 5c: removals named by a never-reused row identity.

APPROVER_PRESENT = "SELECT EXISTS(SELECT 1 FROM {{tables.approvers}} WHERE approver_ref='finance')"


async def test_a_restore_never_serves_a_removed_approver(uses):
    db = uses.world.db
    await seed(uses)
    svc = await service(uses)
    taken = await backup(db, "approvers")
    await act(svc, uses, "revoke-approver", "finance")

    await restore(db, taken)
    assert await db.fetch_value(APPROVER_PRESENT)
    await uses.world.restore.reapply()

    assert not await db.fetch_value(APPROVER_PRESENT)


async def test_an_approver_designated_again_after_its_removal_survives_every_start(uses):
    from tests.test_use_approvals import designate

    db = uses.world.db
    await seed(uses)
    svc = await service(uses)
    await act(svc, uses, "revoke-approver", "finance")
    await designate(uses, "finance", "finance@acme.com")

    await uses.world.restore.reapply()
    await uses.world.restore.reapply()

    assert await db.fetch_value(APPROVER_PRESENT)


async def test_a_restore_never_serves_a_removed_role_member(uses):
    from aweb_naapp.roles import assign, has_role, principal_key

    from tests.test_use_approvals import _member

    member = principal_key(_member(8))
    role = "secrets.role.deployers"
    db = uses.world.db
    await seed(uses)
    async with db.transaction() as tx:
        await assign(tx, member, role)
    svc = await service(uses)
    taken = await backup(db, "role_assignments")
    await svc.by_member(
        grant=uses.grant,
        principal=canonical_actor(uses.world, ALICE),
        request_id="remove-member-1",
        action="remove-role-member",
        target=role,
        member_principal=member.principal_did,
    )

    await restore(db, taken)
    assert await has_role(db, member, role)
    await uses.world.restore.reapply()

    assert not await has_role(db, member, role)


async def test_an_approver_removed_after_a_backup_older_than_its_identity_stays_removed(uses):
    """naapp-review 83d1b853 (1): the record existed before migration 003, the
    backup was taken then, and the removal came after. The restored record,
    migrated again, gets the id the tombstone names. Reapplying before the
    migration refuses; the start migrates first (see
    test_a_start_migrates_content_before_it_reapplies)."""
    import asyncpg

    from aweb_secrets.change_sets import apply_change_set_migrations

    db = uses.world.db
    await seed(uses)
    svc = await service(uses)

    async def before_approver_ids() -> None:
        async with db.transaction() as tx:
            await tx.execute("ALTER TABLE {{tables.approvers}} DROP COLUMN approver_id")
            await tx.execute(
                "DELETE FROM {{tables.schema_migrations}} WHERE filename = $1",
                "003_approver_id.sql",
            )

    await before_approver_ids()
    taken = await backup(db, "approvers")
    await apply_change_set_migrations(db)  # the deploy
    await act(svc, uses, "revoke-approver", "finance")

    await restore(db, taken)
    await before_approver_ids()
    with pytest.raises(asyncpg.UndefinedColumnError):
        await uses.world.restore.reapply()
    await apply_change_set_migrations(db)  # the next start: migrations, then reapply
    await uses.world.restore.reapply()

    assert not await db.fetch_value(APPROVER_PRESENT)


@pytest.fixture
def start_order(monkeypatch) -> list[str]:
    """What a Secrets start runs, in order: the content stores (role
    assignments among them), the change-set migrations, and the ledger's
    reapply."""
    from aweb_naapp.runtime.db import NaappDatabase

    from aweb_secrets import composition

    ran: list[str] = []

    def recorded(name, original):
        async def run(*args, **kwargs):
            result = await original(*args, **kwargs)
            ran.append(name)
            return result

        return run

    monkeypatch.setattr(NaappDatabase, "connect", recorded("stores", NaappDatabase.connect))
    monkeypatch.setattr(
        composition,
        "apply_change_set_migrations",
        recorded("change sets", composition.apply_change_set_migrations),
    )
    monkeypatch.setattr(RestoreLedger, "reapply", recorded("reapply", RestoreLedger.reapply))
    return ran


async def test_a_start_migrates_content_before_it_reapplies(start_order, root):
    """naapp-review 83d1b853 (1): a reducer names a column a migration adds, so
    the production start migrates the content database before it reapplies."""
    from aweb_naapp.roles import apply_roles_migrations

    from aweb_secrets.app import STORES

    assert apply_roles_migrations in STORES
    assert start_order == ["stores", "change sets", "reapply"]
