"""Response reservations gate real broker effects and survive every exit path."""

import asyncio
import json
import time

import pytest
from aweb_naapp.egress import InternalDestinations
from aweb_naapp.hooks.commitment import RequestBytes
from aweb_naapp.restore_ledger import NO_RESTORE_LEDGER
from aweb_naapp_testing.standing import no_standing_decision
from fastapi import Request, Response
from upstream.app import _ResetResponse

from tests.harness import running_upstream
from tests.test_admission import POLICY_BODY, SECRET
from tests.test_broker_service import db as db
from tests.test_broker_service import fence as fence
from tests.test_broker_service import setup, submission

LIMIT = POLICY_BODY["result"]["max_bytes"]


async def test_capacity_refuses_immediately_before_send_and_preserves_resubmission(
    db, fence, tmp_path
):
    async with running_upstream(tmp_path) as upstream:
        entered = {name: asyncio.Event() for name in ("one", "two")}
        released = {name: asyncio.Event() for name in entered}
        applied = []

        @upstream.app.post("/bearer/capacity/{name}")
        async def effect(name: str, request: Request):
            if request.headers.get("authorization") != "Bearer " + upstream.creds.bearer:
                return Response(status_code=403)
            applied.append(name)
            if name in entered:
                entered[name].set()
                await released[name].wait()
            return Response(b'{"ok":true}', media_type="application/json")

        service = await setup(
            db,
            fence,
            tmp_path,
            upstream,
            response_budget_bytes=2 * LIMIT,
            policy_body={**POLICY_BODY, "rate": []},
        )

        def call(name):
            return service.submit(
                secret=SECRET["ref"],
                submission=submission(
                    upstream, request_id=name, url=upstream.url(f"/bearer/capacity/{name}")
                ),
            )

        first = asyncio.create_task(call("one"))
        second = asyncio.create_task(call("two"))
        try:
            async with asyncio.timeout(5):
                await entered["one"].wait()
                await entered["two"].wait()
            # Neither response is released: a waiting reservation cannot pass.
            async with asyncio.timeout(0.5):
                third = await call("three")
            assert third.status == 503 and third.body.get("code") == "capacity_unavailable", (
                third.status,
                third.body.get("state"),
                third.body.get("code"),
            )
            assert third.headers["Retry-After"] == "1"
            assert set(applied) == {"one", "two"}
            assert (
                await db.fetch_value(
                    "SELECT count(*) FROM {{tables.dispatches}} WHERE state='dispatching'"
                )
                == 2
            )
            released["one"].set()
            assert (await first).body["state"] == "completed"
            # Same grant, while 'two' remains blocked: no capacity or DB lock leak.
            async with asyncio.timeout(1):
                fourth = await call("four")
            assert fourth.body["state"] == "completed"
            retry = await call("three")
            assert retry.body["state"] == "completed"
            assert applied.count("three") == 1
        finally:
            for event in released.values():
                event.set()
            await asyncio.gather(first, second, return_exceptions=True)


@pytest.mark.parametrize("exit_path", ["success", "stream_failure", "cancelled"])
async def test_response_capacity_is_released_after_success_failure_and_cancellation(
    db, fence, tmp_path, exit_path
):
    async with running_upstream(tmp_path) as upstream:
        entered, release = asyncio.Event(), asyncio.Event()

        @upstream.app.post("/bearer/reservation")
        async def effect():
            entered.set()
            await release.wait()
            if exit_path == "stream_failure":
                return _ResetResponse()
            return Response(b'{"ok":true}', media_type="application/json")

        service = await setup(db, fence, tmp_path, upstream, response_budget_bytes=LIMIT)
        sender = asyncio.create_task(
            service.submit(
                secret=SECRET["ref"],
                submission=submission(upstream, url=upstream.url("/bearer/reservation")),
            )
        )
        try:
            await asyncio.wait_for(entered.wait(), 5)
            if exit_path == "cancelled":
                sender.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await sender
            else:
                release.set()
                original = await sender
                assert original.body["state"] == (
                    "outcome_unknown" if exit_path == "stream_failure" else "completed"
                ), (original.status, original.body.get("state"), original.body.get("code"))
            following = await service.submit(
                secret=SECRET["ref"],
                submission=submission(upstream, request_id="after-release"),
            )
            assert following.body["state"] == "completed"
            assert upstream.paths.count("/bearer/echo") == 1
        finally:
            release.set()
            if not sender.done():
                sender.cancel()
            await asyncio.gather(sender, return_exceptions=True)


@pytest.mark.parametrize("maximum", [None, 64 * 1024 * 1024, 32 * 1024 * 1024, 0, -1])
async def test_response_budget_environment_is_validated_by_the_actual_root(
    test_db_factory, registry, tmp_path, monkeypatch, maximum
):
    from aweb_naapp_testing.smtp import SmtpServer

    from aweb_secrets.composition import create_service
    from aweb_secrets.config import ServiceSettings
    from tests.test_composition import settings

    monkeypatch.delenv("SECRETS_BROKER_RESPONSE_BUDGET_BYTES", raising=False)
    database = await test_db_factory.create_db(suffix="response_budget_config")
    ledger = await test_db_factory.create_db(suffix="response_budget_config_ledger")
    with SmtpServer(tmp_path / "smtp") as smtp:
        data = settings(database, tmp_path, smtp, ledger).model_dump(
            exclude={"broker_response_budget_bytes"}
        )
        if maximum is not None:
            monkeypatch.setenv("SECRETS_BROKER_RESPONSE_BUDGET_BYTES", str(maximum))
        if maximum is not None and maximum < 64 * 1024 * 1024:
            with pytest.raises(ValueError):
                ServiceSettings(_env_file=None, **data)
            return
        configured = ServiceSettings(_env_file=None, **data)
        assert configured.broker_response_budget_bytes == (
            256 * 1024 * 1024 if maximum is None else maximum
        )
        service = create_service(configured, awid_transport=registry.transport)
        async with service.api_app.router.lifespan_context(service.api_app):
            assert service.runtime.db() is not None
        assert service.runtime.connected_db() is None


OTHER_TEAM = "frontend:acme.com"
OTHER_INSTALLATION = "2c5f39cb-3a0e-4e5b-b4f6-0a1b2c3d4e5f"
MIB = 1024 * 1024


async def test_one_team_cannot_take_the_whole_response_budget(db, tmp_path):
    """While one team holds every response reservation it can get, another
    team is still served."""
    from datetime import UTC, datetime, timedelta
    from types import SimpleNamespace
    from uuid import uuid4

    from aweb_naapp.hooks.producer import Registration, RegistrationView
    from aweb_naapp.roles import principal_key
    from aweb_naapp.runtime.authorization import Authorization, Grant
    from aweb_naapp.runtime.clock import seconds_to_ns
    from aweb_naapp.runtime.installation import InstallationFence

    from aweb_secrets import records
    from aweb_secrets.custody import Custody, LocalKeyFileProvider, encode_value
    from aweb_secrets.destination import DestinationRecord
    from aweb_secrets.member_types import MemberSubmission
    from tests.test_admission import ALICE, GENERATION, NOW, TEAM, _install, _member
    from tests.test_broker_service import REQUEST

    carol = _member(4, team_id=OTHER_TEAM)
    other_secret = {**SECRET, "secret_id": "sec_29cd53"}
    installations = {TEAM: "1b4e28ba-2fa1-4d3b-a3f5-ef19b5a7633b", OTHER_TEAM: OTHER_INSTALLATION}

    def grant(team):
        return Grant(
            team_id=team,
            scopes=frozenset({"secrets:use"}),
            fresh_until=time.monotonic_ns() + seconds_to_ns(30),
            installation_id=installations[team],
            generation=GENERATION,
        )

    class TwoTeams:
        async def grant_for(self, team_id, certificate_id=None):
            return grant(team_id) if team_id in installations else None

        async def status_for(self, team_id):
            found = await self.grant_for(team_id)
            if found is None:
                return None
            return SimpleNamespace(
                team_id=found.team_id,
                app_id="secrets",
                state="active",
                installation_id=found.installation_id,
                generation=found.generation,
                granted_scopes=found.scopes,
                fresh_until=found.fresh_until,
            )

    async def registration(team_id):
        return RegistrationView(
            team_id,
            "post-secret-use-hook",
            datetime.now(UTC),
            timedelta(seconds=60),
            (Registration(str(uuid4()), "https://logs.example.com", "POST", "/hooks/ingest", NOW),),
        )

    # Every response reserves 16 MiB (the destination default) of an 80 MiB budget.
    policy = {**POLICY_BODY, "rate": [], "result": {"max_bytes": 16 * MIB}}
    async with running_upstream(tmp_path) as upstream:
        entered, release = asyncio.Event(), asyncio.Event()
        held = []

        @upstream.app.post("/bearer/held/{name}")
        async def effect(name: str, request: Request):
            if request.headers.get("authorization") != "Bearer " + upstream.creds.bearer:
                return Response(status_code=403)
            if name.startswith("alice"):
                held.append(name)
                entered.set()
                await release.wait()
            return Response(b'{"ok":true}', media_type="application/json")

        fence = InstallationFence(db, app_id="secrets", grants=TwoTeams(), reductions=NO_RESTORE_LEDGER)
        service = await setup(
            db,
            fence,
            tmp_path,
            upstream,
            response_budget_bytes=80 * MIB,
            policy_body=policy,
            registration_view=registration,
        )
        await _install(
            db,
            installation_id=OTHER_INSTALLATION,
            team=OTHER_TEAM,
            active_version=None,
            policy_body=policy,
            subject={"principal": principal_key(carol).principal_did},
            grant_id="grt_carol001",
            secret=other_secret,
        )
        custody = Custody(LocalKeyFileProvider(tmp_path / "custody-key"), db)
        destination = DestinationRecord.from_after(
            {
                "v": 1,
                "destination_id": "dst_broker02",
                "secret_id": other_secret["secret_id"],
                "scheme": "https",
                "host": "upstream.secrets.test",
                "port": upstream.port,
                "path": "/bearer/**",
                "methods": ["GET", "POST"],
                "query_rules": {},
                "header_allow": [],
                "network": "internal",
                "cidr": f"{upstream.host}/32",
            },
            internal_destinations=InternalDestinations.ALLOWED,
        )
        async with db.transaction() as tx:
            version = await custody.sealer.ingest(
                tx,
                installation_id=OTHER_INSTALLATION,
                team_id=OTHER_TEAM,
                secret_id=other_secret["secret_id"],
                value=encode_value("bearer", {"value": upstream.creds.bearer}),
            )
            await records.set_active_version(
                tx, OTHER_INSTALLATION, OTHER_TEAM, other_secret["secret_id"], version
            )
            await records.create_destination(tx, OTHER_INSTALLATION, OTHER_TEAM, destination)

        def call(principal, team, name):
            body = {
                "request_id": name,
                "method": "POST",
                "url": upstream.url(f"/bearer/held/{name}"),
                "data": {"message": "hello"},
            }
            return service.submit(
                secret=SECRET["ref"],
                submission=MemberSubmission(
                    Authorization(principal, REQUEST, grant(team)),
                    RequestBytes(
                        "POST",
                        b"/v1/secrets/staging-api/requests",
                        (b"application/json",),
                        json.dumps(body).encode(),
                    ),
                    standing_guard=no_standing_decision,
                ),
            )

        senders = []
        try:
            # Alice's team takes every reservation it can get.
            refused = None
            for index in range(8):
                entered.clear()
                sender = asyncio.create_task(call(ALICE, TEAM, f"alice-{index}"))
                waiting = asyncio.create_task(entered.wait())
                async with asyncio.timeout(5):
                    done, _ = await asyncio.wait(
                        {sender, waiting}, return_when=asyncio.FIRST_COMPLETED
                    )
                waiting.cancel()
                if sender in done:
                    refused = sender.result()
                    break
                senders.append(sender)
            assert refused is not None and refused.body.get("code") == "capacity_unavailable"

            async with asyncio.timeout(5):
                served = await call(carol, OTHER_TEAM, "carol-1")
            assert served.body.get("state") == "completed", (
                served.status,
                served.body.get("state"),
                served.body.get("code"),
            )
        finally:
            release.set()
            await asyncio.gather(*senders, return_exceptions=True)


@pytest.mark.parametrize(
    "team_maximum,valid",
    [(None, True), (128 * MIB, True), (32 * MIB, False), (512 * MIB, False)],
)
async def test_the_team_share_is_validated_against_the_process_budget(
    test_db_factory, tmp_path, monkeypatch, team_maximum, valid
):
    from aweb_naapp_testing.smtp import SmtpServer

    from aweb_secrets.config import ServiceSettings
    from tests.test_composition import settings

    monkeypatch.delenv("SECRETS_BROKER_RESPONSE_BUDGET_BYTES", raising=False)
    monkeypatch.delenv("SECRETS_BROKER_TEAM_RESPONSE_BUDGET_BYTES", raising=False)
    database = await test_db_factory.create_db(suffix="team_response_budget")
    ledger = await test_db_factory.create_db(suffix="team_response_budget_ledger")
    with SmtpServer(tmp_path / "smtp") as smtp:
        data = settings(database, tmp_path, smtp, ledger).model_dump(
            exclude={"broker_response_budget_bytes", "broker_team_response_budget_bytes"}
        )
    if team_maximum is not None:
        monkeypatch.setenv("SECRETS_BROKER_TEAM_RESPONSE_BUDGET_BYTES", str(team_maximum))
    if not valid:
        with pytest.raises(ValueError):
            ServiceSettings(_env_file=None, **data)
        return
    configured = ServiceSettings(_env_file=None, **data)
    assert configured.broker_team_response_budget_bytes == (
        64 * MIB if team_maximum is None else team_maximum
    )
