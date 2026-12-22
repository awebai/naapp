"""A team member removes a reader by team authority alone (audit-substrate.md
§B5), on real PostgreSQL with a real AWID registry, real owner acts and a
software passkey.

The removal is containment (human-role-holders.md): it retires the reader's
credential, so the reader can no longer sign in, and appends logs' own signed
``role.revoked`` event, naming the member's team certificate as its authority,
in one transaction. The holding continues until the owner replaces the
credential or revokes it. Team authority alone never removes the last current
reader of an installation: that takes the owner's act. Concurrent removals,
by members or by the owner, are counted against the same reader set, so
together they cannot leave the installation without a reader.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from aweb_naapp.roles import read_holding_of_scope
from aweb_naapp.runtime.human_roles import HumanRoleHoldings
from aweb_naapp.runtime.team_auth import Principal
from aweb_naapp_testing.owner_acts import INSTALLATION_ID, TEAM_ID
from aweb_naapp_testing.standing import no_standing_decision
from awid.did import did_from_public_key, stable_id_from_public_key
from awid.signing import canonical_json_bytes
from fastapi import HTTPException
from nacl.signing import SigningKey

from aweb_logs.readers import READER_ROLE, RemovalRefused

from .reader_world import (
    OTHER_READER,
    READER,
    World,
    chained,
    held_reader,
    holder,
    reader_scope,
    replaced_reader,
    revoked_reader,
    world_fixture,  # noqa: F401
)
from .test_reader_membership import Clock, clock  # noqa: F401


def member(team_id: str = TEAM_ID) -> Principal:
    key = bytes(SigningKey.generate().verify_key)
    return Principal(
        team_id=team_id,
        did_key=did_from_public_key(key),
        did_aw=stable_id_from_public_key(key),
        address=None,
        alias="member",
        certificate_id="cert-member",
        team_did_key="did:key:z6MkteamKey",
    )


async def current(world: World) -> list[str]:
    async with world.db.transaction() as tx:
        readers = await world.directory.current_readers_in(
            tx, installation_id=INSTALLATION_ID, team_id=TEAM_ID
        )
    return sorted(reader.scope for reader in readers)


async def test_a_member_removes_a_reader_on_logs_own_chain(world: World):
    kept, _ = await held_reader(world)
    removed, reader = await held_reader(world, OTHER_READER)
    remover = member()
    await world.removals.remove(
        principal=remover, grant=world.grant, scope=removed, standing=no_standing_decision
    )
    assert await holder(world, removed) is None
    assert await world.directory.reader(removed) is None
    assert await current(world) == [kept]
    entry = (await chained(world))[-1]
    assert entry["payload"] == {
        "act": "role.revoked",
        "direction": "narrowing",
        "role": READER_ROLE,
        "subject_ref": reader,
        "authority": "team_cert",
    }
    assert entry["actor"]["authority_mode"] == "team_cert"
    assert entry["actor"]["did_key"] == remover.did_key


async def test_a_removed_readers_holding_continues_until_the_owner_acts(world: World):
    await held_reader(world)
    removed, _ = await held_reader(world, OTHER_READER)
    await world.removals.remove(
        principal=member(), grant=world.grant, scope=removed, standing=no_standing_decision
    )
    assert not await world.directory.is_current_reader(removed)
    assert await world.directory.record(removed) is not None
    # Still held: the owner replaces its credential, or revokes it.
    await replaced_reader(world, OTHER_READER)
    await revoked_reader(world, OTHER_READER)


async def test_a_member_cannot_remove_the_last_reader(world: World):
    scope, reader = await held_reader(world)
    before = await chained(world)
    with pytest.raises(RemovalRefused) as refused:
        await world.removals.remove(
            principal=member(), grant=world.grant, scope=scope, standing=no_standing_decision
        )
    assert refused.value.code == "last_reader_protected"
    assert await holder(world, scope) == reader
    assert await chained(world) == before


async def test_a_reader_who_cannot_sign_in_does_not_protect_the_last_one_who_can(
    world: World,
):
    """A reader whose credential is being replaced holds the role but cannot
    sign in until the cooling-off ends, so it does not keep the installation
    readable."""
    replacing, _ = await held_reader(world, OTHER_READER)
    await replaced_reader(world, OTHER_READER)
    scope, reader = await held_reader(world)
    with pytest.raises(RemovalRefused) as refused:
        await world.removals.remove(
            principal=member(), grant=world.grant, scope=scope, standing=no_standing_decision
        )
    assert refused.value.code == "last_reader_protected"
    assert await holder(world, scope) == reader
    # The holding that cannot read yet is removable while one who can remains.
    await world.removals.remove(
        principal=member(), grant=world.grant, scope=replacing, standing=no_standing_decision
    )
    assert await world.directory.reader(replacing) is None
    assert await current(world) == [scope]


async def test_a_reader_the_owner_revoked_no_longer_counts(world: World):
    await held_reader(world)
    remaining, reader = await held_reader(world, OTHER_READER)
    await revoked_reader(world)
    with pytest.raises(RemovalRefused) as refused:
        await world.removals.remove(
            principal=member(), grant=world.grant, scope=remaining, standing=no_standing_decision
        )
    assert refused.value.code == "last_reader_protected"
    assert await holder(world, remaining) == reader


async def test_a_reader_removed_from_the_team_does_not_protect_the_last_member(world: World):
    """A holder who is no longer a member of the team cannot sign in, so it
    does not keep the installation readable."""
    scope, reader = await held_reader(world)
    await held_reader(world, OTHER_READER)
    await world.registry.revoke("cert-other-reader", team_id=TEAM_ID)
    before = await chained(world)
    with pytest.raises(RemovalRefused) as refused:
        await world.removals.remove(
            principal=member(), grant=world.grant, scope=scope, standing=no_standing_decision
        )
    assert refused.value.code == "last_reader_protected"
    assert await holder(world, scope) == reader
    assert await chained(world) == before


async def test_a_removal_that_cannot_check_membership_changes_nothing(world: World):
    scope, reader = await held_reader(world)
    await held_reader(world, OTHER_READER)
    before = await chained(world)
    world.registry.transport.down = True
    with pytest.raises(HTTPException) as refused:
        await world.removals.remove(
            principal=member(), grant=world.grant, scope=scope, standing=no_standing_decision
        )
    assert (refused.value.status_code, refused.value.detail) == (
        503,
        "principal_status_unavailable",
    )
    world.registry.transport.down = False
    assert await holder(world, scope) == reader
    assert await chained(world) == before


async def test_membership_observed_before_a_lock_wait_must_still_be_fresh_after_it(
    world: World,
    clock: Clock,  # noqa: F811
):
    """Membership is observed before the removal takes its locks, and a lock
    wait never extends that observation: evidence that ran out while the
    removal waited refuses it."""
    scope, reader = await held_reader(world)
    await held_reader(world, OTHER_READER)
    before = await chained(world)
    async with world.db.transaction() as lock:
        await lock.fetch_value(
            "SELECT subject FROM {{tables.passkey_approvers}}"
            " WHERE scope = $1 AND superseded_at IS NULL FOR UPDATE",
            scope,
        )
        removal = asyncio.create_task(
            world.removals.remove(
                principal=member(), grant=world.grant, scope=scope, standing=no_standing_decision
            )
        )
        try:
            async with asyncio.timeout(10):
                while not removal.done() and not await world.db.fetch_value(
                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity"
                    " WHERE datname=current_database() AND wait_event_type='Lock')"
                ):
                    await asyncio.sleep(0.01)
            assert not removal.done()
            clock.expire_evidence()
        except BaseException:
            removal.cancel()
            await asyncio.gather(removal, return_exceptions=True)
            raise
    with pytest.raises(HTTPException) as refused:
        await asyncio.wait_for(removal, 10)
    assert (refused.value.status_code, refused.value.detail) == (
        503,
        "principal_status_unavailable",
    )
    assert await holder(world, scope) == reader
    assert await chained(world) == before


async def test_a_certificate_retained_after_the_observation_is_not_proved_by_it(world: World):
    """The holding's retained certificate changes, through the holding
    writer, after the removal observed its membership: the observation proves
    the bytes it verified, not the certificate retained now."""
    scope, reader = await held_reader(world)
    other, _ = await held_reader(world, OTHER_READER)
    before = await chained(world)
    observed, release = asyncio.Event(), asyncio.Event()
    verify = world.removals.member

    async def paused(b3_scope: str):
        proof = await verify(b3_scope)
        observed.set()
        await release.wait()
        return proof

    world.removals.member = paused
    removal = asyncio.create_task(
        world.removals.remove(
            principal=member(), grant=world.grant, scope=scope, standing=no_standing_decision
        )
    )
    try:
        await asyncio.wait_for(observed.wait(), 10)
        await retain_certificate(world, OTHER_READER, same_id_other_key(world, OTHER_READER))
        release.set()
        with pytest.raises(RemovalRefused) as refused:
            await asyncio.wait_for(removal, 10)
    finally:
        release.set()
        removal.cancel()
        await asyncio.gather(removal, return_exceptions=True)
    assert refused.value.code == "last_reader_protected"
    assert await holder(world, scope) == reader
    assert await chained(world) == before


def same_id_other_key(world: World, principal: str) -> bytes:
    """``principal``'s retained certificate with another member key under the
    same certificate ID."""
    certificate = json.loads(world.certificates[principal])
    certificate["member_did_key"] = did_from_public_key(bytes(SigningKey.generate().verify_key))
    return canonical_json_bytes(certificate)


async def retain_certificate(world: World, principal: str, certificate: bytes) -> None:
    """The holding writer retains ``certificate`` for ``principal``'s holding:
    the fence, then the holding, in its own transaction."""
    holdings = HumanRoleHoldings(roles=frozenset({READER_ROLE}), passkeys=world.passkeys)
    async with world.db.transaction() as tx:
        admitted = await world.fence.admit(tx, world.grant)
        holding = await holdings.read_holding(
            tx, installation=admitted, role=READER_ROLE, principal=principal
        )
        assert holding is not None
        assert await holdings.refresh_holding_certificate(
            tx, holding=holding, certificate=certificate
        )


async def test_a_membership_observation_proves_only_its_own_holding(world: World):
    """An observation proves the holding it was observed for, retaining the
    bytes it verified: not another reader's holding, nor its own holding once
    another certificate is retained."""
    scope, _ = await held_reader(world)
    other, _ = await held_reader(world, OTHER_READER)
    observed = await world.removals.member(other)
    assert observed.proves(await read_holding_of_scope(world.db, other))
    assert not observed.proves(await read_holding_of_scope(world.db, scope))
    await retain_certificate(world, OTHER_READER, world.certificates[READER])
    assert not observed.proves(await read_holding_of_scope(world.db, other))


@pytest.mark.parametrize("named", ["revoked holding", "never held", "no reader scope"])
async def test_a_scope_that_is_no_current_reader_is_removed_by_nobody(world: World, named):
    await held_reader(world)
    revoked, _ = await held_reader(world, OTHER_READER)
    await held_reader(world, "did:aw:4Ys9oZp6nR2tV3xA7bC1dE5fG8")
    if named == "revoked holding":
        await revoked_reader(world, OTHER_READER)
        scope = revoked
    elif named == "never held":
        scope = reader_scope("did:aw:5Zt1pAq7oS3uW4yB8cD2eF6gH9")
    else:
        scope = "logs.reader." + "0" * 32
    before = await chained(world)
    with pytest.raises(RemovalRefused) as refused:
        await world.removals.remove(
            principal=member(), grant=world.grant, scope=scope, standing=no_standing_decision
        )
    assert refused.value.code == "reader_unknown"
    assert await chained(world) == before


async def held_open(world: World) -> tuple[asyncio.Event, asyncio.Event]:
    """Hold the next governance transaction open just before logs appends its
    event: returns (entered, release)."""
    entered, release = asyncio.Event(), asyncio.Event()
    first = [True]

    async def gate() -> None:
        if first[0]:
            first[0] = False
            entered.set()
            await release.wait()

    world.before_append = gate
    return entered, release


async def race(world: World, first, second) -> list[Any]:
    entered, release = await held_open(world)
    tasks = [asyncio.create_task(first())]
    try:
        await asyncio.wait_for(entered.wait(), 10)
        tasks.append(asyncio.create_task(second()))
        # The second change runs until it waits on a lock the open first one
        # holds, or until it ends.
        async with asyncio.timeout(10):
            while not tasks[1].done() and not await world.db.fetch_value(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity"
                " WHERE datname=current_database() AND wait_event_type='Lock')"
            ):
                await asyncio.sleep(0.01)
        release.set()
        return list(await asyncio.gather(*tasks, return_exceptions=True))
    finally:
        # Neither change outlives the race, however it ended.
        release.set()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def test_a_member_of_another_team_removes_nobody(world: World):
    await held_reader(world)
    scope, reader = await held_reader(world, OTHER_READER)
    with pytest.raises(RemovalRefused) as refused:
        await world.removals.remove(
            principal=member("another-team"),
            grant=world.grant,
            scope=scope,
            standing=no_standing_decision,
        )
    assert (refused.value.code, refused.value.status) == ("reader_unknown", 404)
    assert await holder(world, scope) == reader


async def test_concurrent_member_removals_leave_a_reader(world: World):
    first, _ = await held_reader(world)
    second, _ = await held_reader(world, OTHER_READER)
    results = await race(
        world,
        lambda: world.removals.remove(
            principal=member(), grant=world.grant, scope=first, standing=no_standing_decision
        ),
        lambda: world.removals.remove(
            principal=member(), grant=world.grant, scope=second, standing=no_standing_decision
        ),
    )
    assert results[0] is None
    assert isinstance(results[1], RemovalRefused)
    assert results[1].code == "last_reader_protected"
    assert await current(world) == [second]


async def test_a_member_removal_racing_the_owners_revocation_leaves_a_reader(world: World):
    await held_reader(world)
    remaining, _ = await held_reader(world, OTHER_READER)
    results = await race(
        world,
        lambda: revoked_reader(world),
        lambda: world.removals.remove(
            principal=member(), grant=world.grant, scope=remaining, standing=no_standing_decision
        ),
    )
    assert results[0] is None
    assert isinstance(results[1], RemovalRefused)
    assert await current(world) == [remaining]
    entries = await chained(world)
    revoked = [e for e in entries if e["payload"].get("authority") != "team_cert"][-1]
    assert "owner_act_sha256" in revoked["payload"]
    assert [e["payload"].get("authority") for e in entries].count("team_cert") == 0
