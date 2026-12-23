"""The one automatic repeat of an uncertain operation call (design/secrets.md §11.4).

Real admission, S3, custody, signed outbox and a real TLS upstream. The
upstream's first call blocks past the dispatch bound, so the original is
outcome_unknown; the repeat worker then sends the same effect once.
"""

import asyncio
import copy
import json
import os
from dataclasses import replace
from datetime import timedelta

import pytest
from aweb_naapp.roles import principal_key
from aweb_naapp.runtime.team_auth import _current_member_refusal
from fastapi import Request
from fastapi.responses import JSONResponse

from aweb_secrets import records
from aweb_secrets.broker_repeat import sealed_value
from aweb_secrets.custody import Custody, LocalKeyFileProvider, SealContext
from aweb_secrets.grant import GrantRecord
from aweb_secrets.operation import OperationTemplate
from aweb_secrets.policy import Policy
from tests.harness import running_upstream
from tests.test_admission import (
    ALICE,
    GENERATION,
    POLICY_BODY,
    SECRET,
    TEAM,
    _grant_source_grant,
)
from tests.test_broker_audit import INSTALLATION, envelopes
from tests.test_broker_audit import db as db
from tests.test_broker_audit import fence as fence
from tests.test_broker_service import setup, submission
from tests.test_operation_record import REFUND

RETRY = {"delay_s": 1, "upstream_honours_idempotency_key": True}
LABEL = "repeat-marker-7f3a"
GRANT = "grt_repeat01"


def charge(upstream, *, retry=RETRY, **changes):
    after = copy.deepcopy(REFUND)
    after.update(
        operation_id="charge",
        secret_id=SECRET["secret_id"],
        url={
            "host": "upstream.secrets.test",
            "port": upstream.port,
            "path": "/bearer/charge/{label}",
        },
        params={
            "label": {
                "schema": {"type": "string", "minLength": 1, "maxLength": 64},
                "charset": "base64url",
                "placement": "path",
            },
            "amount": {
                "schema": {"type": "integer", "minimum": 1, "maximum": 50},
                "charset": None,
                "placement": "body",
            },
        },
        body={"template": {"amount": {"$param": "amount"}}},
        headers={"fixed": {}, "allowed": []},
        response={
            "projection": ["/idempotency_key"],
            "max_bytes": 65536,
            "content_types": ["application/json"],
        },
        **changes,
    )
    if retry is not None:
        after["outcome_unknown_retry"] = retry
    return OperationTemplate.from_after(after)


async def install(db, operation):
    pin = {"operation_id": operation.operation_id, "digest": operation.digest}
    policy = Policy.from_body({**POLICY_BODY, "operations": [pin], "open_request": False})
    async with db.transaction() as tx:
        await records.create_operation(tx, INSTALLATION, TEAM, operation)
        await records.create_policy(tx, INSTALLATION, policy, team_id=TEAM)
        await records.create_grant(
            tx,
            INSTALLATION,
            TEAM,
            GrantRecord.from_after(
                {
                    "v": 1,
                    "grant_id": GRANT,
                    "secret_id": SECRET["secret_id"],
                    "subject": {"principal": principal_key(ALICE).principal_did},
                    "capability": "use",
                    "operations": [pin],
                    "open_request": False,
                    "jobs": [],
                    "policy_digest": policy.digest,
                }
            ),
        )


def named(upstream, *, request_id="charge-use", label=LABEL, amount=10):
    original = submission(upstream)
    return replace(
        original,
        inbound=replace(
            original.inbound,
            body=json.dumps(
                {
                    "request_id": request_id,
                    "operation": "charge",
                    "params": {"label": label, "amount": amount},
                }
            ).encode(),
        ),
    )


class Upstream:
    """The charge route: blocks the first `blocked` calls, answers the rest."""

    def __init__(self, upstream, *, blocked=1):
        self.upstream = upstream
        self.keys: list[str] = []
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

        @upstream.app.post("/bearer/charge/{label}")
        async def charge_route(label: str, request: Request):
            if request.headers.get("authorization") != "Bearer " + upstream.creds.bearer:
                return JSONResponse({}, status_code=403)
            key = request.headers.get("idempotency-key", "")
            self.keys.append(key)
            if len(self.keys) <= blocked:
                self.entered.set()
                await self.release.wait()
            return JSONResponse({"idempotency_key": key})


class Members:
    """The registry's answer for the recorded member, and who was asked."""

    def __init__(self):
        self.asked: list[tuple[str, str, str]] = []
        self.refusal: int | None = None

    async def __call__(self, team_id, *, certificate_id, team_did_key):
        self.asked.append((team_id, certificate_id, team_did_key))
        if self.refusal is not None:
            raise _current_member_refusal(self.refusal)


async def uncertain(db, fence, tmp_path, upstream, *, retry=RETRY, ceiling=None, **options):
    members = Members()
    service = await setup(
        db,
        fence,
        tmp_path,
        upstream,
        max_dispatch=timedelta(seconds=3),
        membership=members,
        **({} if ceiling is None else {"repeat_ceiling": ceiling}),
        **options,
    )
    await install(db, charge(upstream, retry=retry))
    reply = await service.submit(secret=SECRET["ref"], submission=named(upstream))
    assert reply.status == 200 and reply.body["state"] == "outcome_unknown", (
        reply.status,
        reply.body.get("state"),
        reply.body.get("code"),
    )
    return service, members, reply


async def repeated(service, *, within=10.0) -> int:
    """Run the worker until it repeats, within a limit: the delay is real time."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + within
    while True:
        count = await service.repeat()
        if count:
            return count
        assert loop.time() < deadline, "the worker never repeated the original"
        await asyncio.sleep(0.05)


async def states(db):
    return {
        str(row["dispatch_id"]): (row["state"], row["continues"])
        for row in await db.fetch_all(
            "SELECT dispatch_id,state,continues FROM {{tables.dispatches}}"
        )
    }


async def sealed(db) -> int:
    return await db.fetch_value("SELECT count(*) FROM {{tables.broker_repeat_requests}}")


async def test_an_uncertain_opted_in_call_is_repeated_once_with_its_original_key(
    db, fence, tmp_path
):
    async with running_upstream(tmp_path) as upstream:
        route = Upstream(upstream)
        try:
            service, members, reply = await uncertain(db, fence, tmp_path, upstream)
            [original] = (await states(db)).keys()
            assert await sealed(db) == 1

            assert await repeated(service) == 1

            assert route.keys == [f"secrets-{original}", f"secrets-{original}"]
            after = await states(db)
            assert after.pop(original) == ("reconciled_completed", None)
            [(continuation, (state, continues))] = after.items()
            assert (state, str(continues)) == ("completed", original)
            assert members.asked == [(TEAM, ALICE.certificate_id, ALICE.team_did_key)]
            assert await sealed(db) == 0
            events = [
                (e["payload"]["action"], e["payload"]["dispatch_id"])
                for e in await envelopes(db)
                if e["hook"] == "post-secret-use-hook"
                and e["payload"]["use_ref"] == reply.body["request_ref"]
            ]
            assert events == [
                ("admitted", original),
                ("dispatching", original),
                ("outcome_unknown", original),
                ("admitted", continuation),
                ("dispatching", continuation),
                ("completed", continuation),
                ("reconciled", original),
            ]
            outbox = json.dumps(await envelopes(db))
            assert LABEL not in outbox
            assert await service.repeat() == 0
            assert len(route.keys) == 2
            again = await service.submit(secret=SECRET["ref"], submission=named(upstream))
            assert again.status == 200 and again.body["state"] == "reconciled_completed"
            assert again.body["request_ref"] == reply.body["request_ref"]
            # A stored receipt is value-free: the repeat's status, no body.
            assert again.body["result"]["status"] == 200
            assert again.body["result"]["body"] is None
            assert len(route.keys) == 2
        finally:
            route.release.set()


async def test_a_retained_sealed_request_needs_the_key_that_sealed_it(db, fence, tmp_path):
    """The sealed request is custody ciphertext (design §5.2): a restart with
    another key is not ready while one is retained, even with no secret left."""
    async with running_upstream(tmp_path) as upstream:
        route = Upstream(upstream)
        try:
            await uncertain(db, fence, tmp_path, upstream)
            assert await sealed(db) == 1
            custody = Custody(LocalKeyFileProvider(tmp_path / "custody-key"), db)
            async with db.transaction() as tx:
                for version in await tx.fetch_all(
                    "SELECT version FROM {{tables.sealed_versions}} WHERE secret_id = $1",
                    SECRET["secret_id"],
                ):
                    await custody.destroy(tx, SealContext(
                        INSTALLATION, TEAM, SECRET["secret_id"], version["version"]
                    ))
            assert await db.fetch_value("SELECT count(*) FROM {{tables.sealed_versions}}") == 0
            assert await sealed(db) == 1
            assert (await custody.health()).ok
            replacement = tmp_path / "replacement-key"
            replacement.write_text(os.urandom(32).hex() + "\n")
            replacement.chmod(0o600)
            assert not (await Custody(LocalKeyFileProvider(replacement), db).health()).ok
        finally:
            route.release.set()


async def test_a_rotation_rewraps_a_retained_sealed_request(db, fence, tmp_path):
    """The sealed request moves to the new custody key with the other carriers
    (aweb-acyp); the new key opens the same request bytes."""
    async with running_upstream(tmp_path) as upstream:
        route = Upstream(upstream)
        try:
            await uncertain(db, fence, tmp_path, upstream)
            old = LocalKeyFileProvider(tmp_path / "custody-key")
            new_file = tmp_path / "new-custody-key"
            new_file.write_text(os.urandom(32).hex() + "\n")
            new_file.chmod(0o600)
            new = LocalKeyFileProvider(new_file)
            [row] = await db.fetch_all("SELECT * FROM {{tables.broker_repeat_requests}}")
            request = await Custody(old, db).repeat_requests.open(
                INSTALLATION, TEAM, row["dispatch_id"], sealed_value(row)
            )

            assert await Custody(new, db, previous=old).rotate() == 2

            [moved] = await db.fetch_all("SELECT * FROM {{tables.broker_repeat_requests}}")
            assert moved["key_id"] == new.key_id
            reopened = await Custody(new, db).repeat_requests.open(
                INSTALLATION, TEAM, moved["dispatch_id"], sealed_value(moved)
            )
            assert reopened.reveal() == request.reveal()
        finally:
            route.release.set()


async def test_an_operation_without_terms_keeps_nothing_and_is_not_repeated(db, fence, tmp_path):
    async with running_upstream(tmp_path) as upstream:
        route = Upstream(upstream)
        try:
            service, members, _ = await uncertain(db, fence, tmp_path, upstream, retry=None)
            assert await sealed(db) == 0
            assert await service.repeat() == 0
            assert len(route.keys) == 1 and members.asked == []
        finally:
            route.release.set()


async def test_an_open_request_keeps_nothing(db, fence, tmp_path):
    async with running_upstream(tmp_path) as upstream:
        service = await setup(db, fence, tmp_path, upstream, membership=Members())
        reply = await service.submit(secret=SECRET["ref"], submission=submission(upstream))
        assert reply.body["state"] == "completed"
        assert await sealed(db) == 0


async def test_a_completed_original_erases_its_sealed_request(db, fence, tmp_path):
    async with running_upstream(tmp_path) as upstream:
        route = Upstream(upstream, blocked=0)
        service = await setup(db, fence, tmp_path, upstream, membership=Members())
        await install(db, charge(upstream))
        reply = await service.submit(secret=SECRET["ref"], submission=named(upstream))
        assert reply.body["state"] == "completed" and len(route.keys) == 1
        assert await sealed(db) == 0


async def test_a_request_over_the_sealed_bound_is_refused_at_admission(db, fence, tmp_path):
    from aweb_secrets.broker_repeat import MAX_REPEAT_REQUEST_BYTES

    async with running_upstream(tmp_path) as upstream:
        route = Upstream(upstream, blocked=0)
        service = await setup(db, fence, tmp_path, upstream, membership=Members())
        noted = charge(upstream)
        after = copy.deepcopy(noted.after)
        after["params"]["note"] = {
            "schema": {"type": "string", "minLength": 1, "maxLength": 4 * MAX_REPEAT_REQUEST_BYTES},
            "charset": None,
            "placement": "body",
        }
        after["body"] = {"template": {"amount": {"$param": "amount"}, "note": {"$param": "note"}}}
        await install(db, OperationTemplate.from_after(after))
        original = named(upstream)
        body = json.loads(original.inbound.body)
        body["params"]["note"] = "n" * MAX_REPEAT_REQUEST_BYTES
        oversized = replace(
            original, inbound=replace(original.inbound, body=json.dumps(body).encode())
        )
        reply = await service.submit(secret=SECRET["ref"], submission=oversized)
        assert reply.status == 400 and reply.body["code"] == "params_invalid"
        assert route.keys == [] and await sealed(db) == 0


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ("edited_template", "operation_not_allowed"),
        ("revoked_grant", "grant_revoked"),
        ("generation", "generation_superseded"),
        ("removed_member", "member_removed"),
    ],
)
async def test_a_repeat_that_became_impossible_is_not_sent_and_erases(
    db, fence, tmp_path, caplog, change, code
):
    async with running_upstream(tmp_path) as upstream:
        route = Upstream(upstream)
        try:
            service, members, _ = await uncertain(db, fence, tmp_path, upstream)
            [original] = (await states(db)).keys()
            if change == "edited_template":
                async with db.transaction() as tx:
                    await records.create_operation(
                        tx, INSTALLATION, TEAM, charge(upstream, timeout_s=19)
                    )
            elif change == "revoked_grant":
                async with db.transaction() as tx:
                    await records.revoke_grant(tx, INSTALLATION, GRANT)
            elif change == "generation":
                async with db.transaction() as tx:
                    await fence.admit(tx, _grant_source_grant(INSTALLATION, GENERATION + 1))
            else:
                members.refusal = 403

            loop = asyncio.get_running_loop()
            deadline = loop.time() + 10
            while await sealed(db):
                assert await service.repeat() == 0
                assert loop.time() < deadline, "the impossible repeat was never given up"
                await asyncio.sleep(0.05)

            assert len(route.keys) == 1
            assert await states(db) == {original: ("outcome_unknown", None)}
            assert [
                r.getMessage() for r in caplog.records if "Refused repeat" in r.getMessage()
            ] == [f"Refused repeat for team {TEAM}: {code}"]
        finally:
            route.release.set()


async def test_an_unavailable_registry_keeps_the_repeat_for_later(db, fence, tmp_path):
    async with running_upstream(tmp_path) as upstream:
        route = Upstream(upstream)
        try:
            service, members, _ = await uncertain(db, fence, tmp_path, upstream)
            members.refusal = 503
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 10
            while not members.asked:
                assert await service.repeat() == 0
                assert loop.time() < deadline, "the worker never checked the member"
                await asyncio.sleep(0.05)
            assert await sealed(db) == 1 and len(route.keys) == 1
            members.refusal = None
            assert await repeated(service) == 1
            assert len(route.keys) == 2
        finally:
            route.release.set()


async def test_two_workers_send_one_repeat(db, fence, tmp_path):
    async with running_upstream(tmp_path) as upstream:
        route = Upstream(upstream)
        try:
            service, _, _ = await uncertain(db, fence, tmp_path, upstream)
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 10
            while True:
                counts = await asyncio.gather(service.repeat(), service.repeat())
                if any(counts):
                    break
                assert loop.time() < deadline, "the worker never repeated the original"
                await asyncio.sleep(0.05)
            assert sorted(counts) == [0, 1]
            assert len(route.keys) == 2
            assert sum(1 for _, c in (await states(db)).values() if c is not None) == 1
        finally:
            route.release.set()


async def test_an_uncertain_repeat_leaves_the_original_for_the_owner(db, fence, tmp_path):
    async with running_upstream(tmp_path) as upstream:
        route = Upstream(upstream, blocked=2)
        try:
            service, _, _ = await uncertain(db, fence, tmp_path, upstream)
            [original] = (await states(db)).keys()
            assert await repeated(service) == 1
            after = await states(db)
            assert after.pop(original) == ("outcome_unknown", None)
            assert [state for state, _ in after.values()] == ["outcome_unknown"]
            assert await sealed(db) == 0
            assert await service.repeat() == 0
            assert len(route.keys) == 2
        finally:
            route.release.set()


async def test_an_owner_settlement_before_the_repeat_erases_and_wins(db, fence, tmp_path):
    from aweb_naapp.dispatch import State

    async with running_upstream(tmp_path) as upstream:
        route = Upstream(upstream)
        try:
            service, _, _ = await uncertain(db, fence, tmp_path, upstream)
            [original] = (await states(db)).keys()
            async with db.transaction() as tx:
                await service._machine(None).reconcile(
                    tx, __import__("uuid").UUID(original), State.RECONCILED_FAILED, {}
                )
            assert await sealed(db) == 0
            assert await service.repeat() == 0
            assert len(route.keys) == 1
        finally:
            route.release.set()


async def test_past_the_ceiling_nothing_is_repeated_and_the_request_is_erased(db, fence, tmp_path):
    async with running_upstream(tmp_path) as upstream:
        route = Upstream(upstream)
        try:
            service, members, _ = await uncertain(
                db, fence, tmp_path, upstream, ceiling=timedelta(seconds=1)
            )
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 10
            while await sealed(db):
                assert await service.repeat() == 0
                assert loop.time() < deadline, "the ceiling never erased the request"
                await asyncio.sleep(0.05)
            assert len(route.keys) == 1 and members.asked == []
        finally:
            route.release.set()


@pytest.mark.parametrize(
    "ceiling,valid", [(None, True), (110, False), (111, True), (900, True), (901, False)]
)
async def test_the_ceiling_is_a_bounded_setting_past_the_longest_delay(
    test_db_factory, tmp_path, monkeypatch, ceiling, valid
):
    from aweb_naapp_testing.smtp import SmtpServer

    from aweb_secrets.config import ServiceSettings
    from tests.test_composition import settings

    monkeypatch.delenv("SECRETS_BROKER_REPEAT_CEILING_SECONDS", raising=False)
    database = await test_db_factory.create_db(suffix="repeat_ceiling")
    ledger = await test_db_factory.create_db(suffix="repeat_ceiling_ledger")
    with SmtpServer(tmp_path / "smtp") as smtp:
        data = settings(database, tmp_path, smtp, ledger).model_dump(
            exclude={"broker_repeat_ceiling_seconds"}
        )
    # Defaults: 30 s dispatch + 5 s margin + 60 s delay + 15 s recovery = 110 s.
    if ceiling is not None:
        monkeypatch.setenv("SECRETS_BROKER_REPEAT_CEILING_SECONDS", str(ceiling))
    if not valid:
        with pytest.raises(ValueError):
            ServiceSettings(_env_file=None, **data)
        return
    configured = ServiceSettings(_env_file=None, **data)
    assert configured.broker_repeat_ceiling_seconds == (300 if ceiling is None else ceiling)
