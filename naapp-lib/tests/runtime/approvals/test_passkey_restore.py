"""A restored content database never serves a passkey designation, passkey or
enrolment link ended after its backup (aweb-acyp head 5b-2; design note
sections 6.3, 10 and 11).

Each case takes a backup of the app's whole schema, makes the act through
Passkeys, puts the backup back and reapplies the ledger, as the next start
does. A retirement paired with its successor's binding (a recovery, a
holder's credential replacement) is deferred: it reaches the ledger only if
its act commits, and an entry whose commit was never confirmed keeps the
predecessor; a retirement on its own is completed. An act rolled back at
any later step records nothing. A crash between the ledger commit and the content commit is
modelled by putting the entry back to pending, as that crash leaves it.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

import pytest
import pytest_asyncio
from aweb_naapp_testing.owner_acts import designation_subject, revocation_subject
from aweb_naapp_testing.webauthn import SoftAuthenticator
from pgdbm import AsyncDatabaseManager

from aweb_naapp.restore_ledger import Reductions, RestoreLedger
from aweb_naapp.roles import apply_roles_migrations, is_holding_scope
from aweb_naapp.runtime.approvals import AuthenticationFailed
from aweb_naapp.runtime.passkeys import EnrolmentRefused
from tests.runtime.approvals.support import SCOPE
from tests.runtime.approvals.test_human_role_holders import (
    CERTIFICATE,
    RENEWED,
    holder,
    holding_subject,
    log_in,
    owner,
)
from tests.runtime.approvals.test_passkeys import (
    ORIGIN,
    PasskeyWorld,
    enrol,
    login,
    passkey_world,
)
from tests.runtime.approvals.test_team_retirement import second_passkey

RECOVER = "app-credential.recover"


@dataclass
class Restorable:
    pw: PasskeyWorld
    restore: RestoreLedger
    reductions: Reductions
    ledger: AsyncDatabaseManager

    @property
    def db(self):
        return self.pw.passkeys.db

    async def backup(self) -> dict[str, list]:
        tables = await self.db.fetch_all(
            "SELECT table_name FROM information_schema.tables"
            " WHERE table_schema = $1 AND table_type = 'BASE TABLE'",
            self.db.schema,
        )
        return {
            row["table_name"]: await self.db.fetch_all(
                f'SELECT * FROM "{self.db.schema}"."{row["table_name"]}"'
            )
            for row in tables
        }

    async def put_back(self, taken: dict[str, list]) -> None:
        async with self.db.transaction() as tx:
            await tx.execute("SET LOCAL session_replication_role = replica")
            for table, rows in taken.items():
                name = f'"{self.db.schema}"."{table}"'
                await tx.execute(f"DELETE FROM {name}")
                for row in rows:
                    columns = ", ".join(f'"{c}"' for c in row.keys())
                    marks = ", ".join(f"${i}" for i in range(1, len(row) + 1))
                    await tx.execute(
                        f"INSERT INTO {name} ({columns}) VALUES ({marks})", *row.values()
                    )

    async def crash_before_confirmation(self, kind: str) -> None:
        """Leave the act's entries as a crash between the ledger commit and
        the content commit leaves them: pending, with no marker."""
        await self.ledger.execute(
            "UPDATE {{tables.restore_entries}} SET state = 'pending' WHERE kind = $1", kind
        )


async def _world(test_db_factory, registry, **options) -> Restorable:
    db_ledger = await test_db_factory.create_db(suffix="passkeys_ledger")
    pw_holder: dict = {}

    async def build(db):
        restore = RestoreLedger(db, db_ledger, name="passkeys ledger")
        await restore.migrate()
        reductions = Reductions(restore, max_backup_age=timedelta(days=30))
        pw_holder.update(restore=restore, reductions=reductions)
        return reductions

    pw = await passkey_world(test_db_factory, registry, reductions_for=build, **options)
    return Restorable(pw, pw_holder["restore"], pw_holder["reductions"], db_ledger)


@pytest_asyncio.fixture
async def world(test_db_factory, registry) -> Restorable:
    return await _world(test_db_factory, registry)


@pytest_asyncio.fixture
async def holders(test_db_factory, registry) -> Restorable:
    world = await _world(test_db_factory, registry, holding_scopes=is_holding_scope)
    await apply_roles_migrations(world.db)
    return world


async def _recover(world: Restorable, contact: str, *, roll_back: bool = False):
    """The owner's recovery act, consumed and applied in one ledger
    transaction; with roll_back, the transaction fails after the act."""
    subject = designation_subject(SCOPE, contact)
    prepared = await world.pw.owner.prepare(RECOVER, subject)
    try:
        async with world.reductions.transaction(world.db) as tx:
            evidence = await world.pw.owner.consume(tx, prepared, subject)
            await world.pw.passkeys.designate(tx, scope=SCOPE, contact=contact, evidence=evidence)
            if roll_back:
                raise RolledBack()
    except RolledBack:
        return


class RolledBack(Exception):
    pass


async def _contain(world: Restorable, subject: str, *, roll_back: bool = False) -> None:
    """The app's containment of the approver, in one ledger transaction;
    with roll_back, the transaction fails after it."""
    try:
        async with world.reductions.transaction(world.db) as tx:
            await world.pw.passkeys.retire_in(
                tx, scope=SCOPE, subject=subject, authorized_by="team-owner"
            )
            if roll_back:
                raise RolledBack()
    except RolledBack:
        return


async def _retire_by_act(world: Restorable, subject: str) -> None:
    revocation = revocation_subject(SCOPE, subject)
    prepared = await world.pw.owner.prepare("app-role.revoke", revocation)
    async with world.reductions.transaction(world.db) as tx:
        act = await world.pw.owner.consume(tx, prepared, revocation)
        await world.pw.passkeys.retire(tx, scope=SCOPE, evidence=act)


async def _replace(world: Restorable, member) -> None:
    subject = holding_subject(member.body)
    signer = owner(world.pw)
    prepared = await signer.prepare("human-credential.replace", subject)
    async with world.reductions.transaction(world.db) as tx:
        act = await signer.consume(tx, prepared, subject)
        await world.pw.passkeys.replace_holder_credential(
            tx, act=act, credential=member.credential, certificate=RENEWED, notice_contact=None
        )


async def _designate_holder(world: Restorable, member) -> None:
    subject = holding_subject(member.body)
    signer = owner(world.pw)
    prepared = await signer.prepare("human-role.designate", subject)
    async with world.reductions.transaction(world.db) as tx:
        act = await signer.consume(tx, prepared, subject)
        await world.pw.passkeys.designate_holder(
            tx, act=act, credential=member.credential, certificate=CERTIFICATE, notice_contact=None
        )


async def _enrolment_refused(world: Restorable, token: str) -> bool:
    try:
        await world.pw.passkeys.enrolment_options(token)
    except EnrolmentRefused:
        return True
    return False


async def test_an_approver_retired_after_enrolling_stays_retired_from_before_it_enrolled(world):
    """The backup holds the approver designated, not yet enrolled, with its
    link live; the owner's revocation act retires it once enrolled."""
    pw = world.pw
    await enrol_designation_only(world, "human@example.com")
    token = pw.contacts.last("human@example.com")
    taken = await world.backup()
    approver = await pw.passkeys.complete_enrolment(
        token, _device().create(await pw.passkeys.enrolment_options(token))
    )
    await _retire_by_act(world, approver.subject)

    await world.put_back(taken)
    assert not await _enrolment_refused(world, token)
    await world.restore.reapply()

    assert await pw.passkeys.designated_approver(SCOPE) is None
    assert not await pw.passkeys.is_current(SCOPE, approver.subject)
    assert await _enrolment_refused(world, token)


async def test_an_approver_contained_by_the_app_stays_retired(world):
    pw = world.pw
    approver, device = await enrol(pw)
    taken = await world.backup()
    await _contain(world, approver.subject)

    await world.put_back(taken)
    await world.restore.reapply()

    assert await pw.passkeys.designated_approver(SCOPE) is None
    with pytest.raises(AuthenticationFailed):
        await login(pw, device)


async def test_a_containment_never_confirmed_is_completed(world):
    pw = world.pw
    approver, device = await enrol(pw)
    taken = await world.backup()
    await _contain(world, approver.subject)
    await world.crash_before_confirmation("passkeys-approver-retired")

    await world.put_back(taken)
    await world.restore.reapply()

    with pytest.raises(AuthenticationFailed):
        await login(pw, device)


async def test_a_retirement_rolled_back_at_a_later_step_retires_nothing_after_a_restore(world):
    """secrets 2400fa4d: record() only after the act's last check; a
    retirement written before a step that can still fail is deferred."""
    pw = world.pw
    approver, device = await enrol(pw)
    taken = await world.backup()
    await _contain(world, approver.subject, roll_back=True)
    assert (await login(pw, device)).subject == approver.subject

    await world.put_back(taken)
    await world.restore.reapply()

    assert (await login(pw, device)).subject == approver.subject


async def test_a_revoked_passkey_stays_revoked_while_its_sibling_survives(world):
    pw = world.pw
    approver, lost = await enrol(pw)
    kept = await second_passkey(pw, approver.subject)
    taken = await world.backup()
    async with world.reductions.transaction(world.db) as tx:
        await pw.passkeys.revoke_passkey_in(
            tx,
            scope=SCOPE,
            subject=approver.subject,
            credential_id=next(iter(lost.credentials)),
            authorized_by="team-owner",
        )

    await world.put_back(taken)
    await world.restore.reapply()

    with pytest.raises(AuthenticationFailed):
        await login(pw, lost)
    assert (await login(pw, kept)).subject == approver.subject


async def test_a_used_enrolment_link_stays_used(world):
    pw = world.pw
    await enrol_designation_only(world, "human@example.com")
    token = pw.contacts.last("human@example.com")
    taken = await world.backup()
    await pw.passkeys.complete_enrolment(
        token, _device().create(await pw.passkeys.enrolment_options(token))
    )

    await world.put_back(taken)
    assert not await _enrolment_refused(world, token)
    await world.restore.reapply()

    assert await _enrolment_refused(world, token)


async def test_a_recovered_approvers_predecessor_stays_retired(world):
    """The backup holds the predecessor current and no successor: the
    confirmed recovery's retirement holds, and the scope has no approver
    until the owner recovers it again."""
    pw = world.pw
    previous, device = await enrol(pw)
    taken = await world.backup()
    await _recover(world, "new-phone@example.com")

    await world.put_back(taken)
    assert await pw.passkeys.is_current(SCOPE, previous.subject)
    await world.restore.reapply()

    assert not await pw.passkeys.is_current(SCOPE, previous.subject)
    with pytest.raises(AuthenticationFailed):
        await login(pw, device)


async def test_a_recovery_never_confirmed_keeps_its_predecessor(world):
    pw = world.pw
    previous, device = await enrol(pw)
    taken = await world.backup()
    await _recover(world, "new-phone@example.com")
    await world.crash_before_confirmation("passkeys-approver-replaced")

    await world.put_back(taken)
    await world.restore.reapply()

    assert (await login(pw, device)).subject == previous.subject


async def test_a_recovery_rolled_back_retires_nothing_after_a_restore(world):
    """naapp-review 5b-2 F1: a recovery's retirement is deferred, so one
    whose transaction rolls back never reaches the ledger."""
    pw = world.pw
    previous, device = await enrol(pw)
    taken = await world.backup()
    await _recover(world, "new-phone@example.com", roll_back=True)
    assert (await login(pw, device)).subject == previous.subject

    await world.put_back(taken)
    await world.restore.reapply()

    assert (await login(pw, device)).subject == previous.subject


async def test_a_holders_replacement_never_confirmed_keeps_the_holder(holders):
    world = holders
    first, second = holder(), holder()
    await _designate_holder(world, first)
    taken = await world.backup()
    await _replace(world, second)
    await world.crash_before_confirmation("passkeys-approver-replaced")

    await world.put_back(taken)
    await world.restore.reapply()

    assert (await log_in(world.pw, first)) is not None


async def test_a_holders_confirmed_replacement_retires_the_holder_after_a_restore(holders):
    world = holders
    first, second = holder(), holder()
    await _designate_holder(world, first)
    taken = await world.backup()
    await _replace(world, second)

    await world.put_back(taken)
    await world.restore.reapply()

    with pytest.raises(AuthenticationFailed):
        await log_in(world.pw, first)


async def enrol_designation_only(world: Restorable, contact: str) -> None:
    """The owner's first designation, delivered: the approver has a link
    and no passkey yet."""
    subject = designation_subject(SCOPE, contact)
    prepared = await world.pw.owner.prepare("app-role.designate", subject)
    async with world.reductions.transaction(world.db) as tx:
        evidence = await world.pw.owner.consume(tx, prepared, subject)
        designation = await world.pw.passkeys.designate(
            tx, scope=SCOPE, contact=contact, evidence=evidence
        )
    world.pw.designated.add(SCOPE)
    await world.pw.passkeys.deliver(designation)


def _device() -> SoftAuthenticator:
    return SoftAuthenticator(ORIGIN)


async def test_a_retirement_in_a_savepoint_rolled_back_under_a_committed_act_records_nothing(world):
    """naapp-review on revised (b): the caller's savepoint around retire_in
    fails after the retirement and is caught; the outer act commits. The
    staged retirement went with the savepoint: no ledger entry, and a start
    retires nothing."""
    pw = world.pw
    approver, device = await enrol(pw)
    async with world.reductions.transaction(world.db) as tx:
        try:
            async with tx.transaction() as attempt:
                await pw.passkeys.retire_in(
                    attempt, scope=SCOPE, subject=approver.subject, authorized_by="team-owner"
                )
                raise RolledBack()
        except RolledBack:
            pass
    entries = await world.ledger.fetch_value(
        "SELECT count(*) FROM {{tables.restore_entries}} WHERE kind = 'passkeys-approver-retired'"
    )
    assert entries == 0

    await world.restore.reapply()  # the next start

    assert (await login(pw, device)).subject == approver.subject
