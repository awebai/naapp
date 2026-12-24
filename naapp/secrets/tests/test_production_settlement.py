"""The owner settles an uncertain outcome through the production root.

A runner assignment that outlives its bound and a broker request whose
upstream never answers both end ``outcome_unknown`` and block their pair.
The owner, signed in with a passkey, records what happened; the block lifts.
The upstream here is a local TLS server: no credential leaves this process.
"""

import asyncio
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest
from aweb_naapp.egress import DnsResolver, InternalDestinations
from aweb_naapp_testing.network import DnsServer, local_address, make_certificates
from aweb_naapp_testing.owner_acts import AUDIENCE
from fastapi import FastAPI, Response
from upstream.serve import serving

from aweb_secrets import records
from aweb_secrets.destination import DestinationRecord
from aweb_secrets.grant import GrantRecord
from aweb_secrets.policy import Policy
from tests.test_production_bootstrap import approval_request
from tests.test_production_bootstrap import root as root
from tests.test_production_dispatch import admitted_run
from tests.test_production_runner_dispatch import runner_headers
from tests.test_use_approvals import POLICY_BODY, SECRET

UPSTREAM = "upstream.secrets.test"
CHARGE = "/v1/charge"
WAIT = 20

pytestmark = pytest.mark.parametrize(
    "root",
    [{"settings": {"sweep_interval_seconds": 1, "broker_max_dispatch_seconds": 1}}],
    indirect=True,
)


@pytest.fixture
async def silent_upstream(tmp_path):
    """Accepts a request and answers only once the test releases it."""
    directory = tmp_path / "upstream"
    directory.mkdir()
    host = local_address()
    certificates = make_certificates(directory, [UPSTREAM], [])
    app = FastAPI()
    received: list[str] = []
    release = asyncio.Event()

    @app.post(CHARGE)
    async def charge():
        received.append(CHARGE)
        await release.wait()
        return Response(status_code=204)

    dns = DnsServer(records={(UPSTREAM, "A"): [host]})
    await dns.start()
    try:
        async with serving(app, certificates, host) as port:
            try:
                yield SimpleNamespace(
                    host=host,
                    port=port,
                    ca_file=certificates.ca_file,
                    resolver=DnsResolver(nameservers=["127.0.0.1"], port=dns.port),
                    received=received,
                    release=release,
                )
            finally:
                release.set()
    finally:
        dns.close()


@pytest.fixture
def root_broker_network(silent_upstream):
    return AUDIENCE, silent_upstream.ca_file, silent_upstream.resolver


async def member_post(root, path, body):
    _, client, configured, member, *_ = root
    origin = configured.public_origin
    raw = json.dumps(body).encode()
    return await client.post(
        origin + path,
        content=raw,
        headers=member.headers(aud=origin, method="POST", path=path, body=raw)
        | {"Content-Type": "application/json"},
    )


async def member_status(root, request_ref):
    _, client, configured, member, *_ = root
    origin = configured.public_origin
    path = "/v1/status/" + request_ref
    return await client.get(
        origin + path, headers=member.headers(aud=origin, method="GET", path=path)
    )


async def grant_without_approval(root, **grant):
    """Fixture configuration only: the same member, no approval step."""
    service, _, _, member, installed, *_ = root
    policy = Policy.from_body({**POLICY_BODY, "approval": "none", "approvers": []})
    async with service.runtime.db().transaction() as tx:
        await records.revoke_grant(tx, installed["installation_id"], "grt_root_dispatch")
        await records.create_policy(tx, installed["installation_id"], policy, team_id=member.team_id)
        await records.create_grant(
            tx,
            installed["installation_id"],
            member.team_id,
            GrantRecord.from_after(
                {
                    "v": 1,
                    "grant_id": "grt_settlement",
                    "secret_id": SECRET["secret_id"],
                    "subject": {"principal": member.extra_cert_fields["member_did_aw"]},
                    "operations": [],
                    "open_request": False,
                    "jobs": [],
                    "policy_digest": policy.digest,
                    **grant,
                }
            ),
        )


async def owner_settles(root, device, request_ref, outcome):
    """The owner's whole journey: Activity, review, passkey approval, settlement."""
    _, client, configured, *_ = root
    human = configured.console_origin
    scope = client.owner_fixture.scope
    options = await client.post(human + "/login/options", json={"scope": scope})
    assert options.status_code == 200
    logged = await client.post(
        human + "/login", json={"scope": scope, "assertion": device.get(options.json())}
    )
    assert logged.status_code == 200
    csrf = {"X-CSRF-Token": logged.json()["csrf_token"]}
    record = "/reconciliations/" + request_ref
    activity = await client.get(human + "/activity")
    assert activity.status_code == 200 and record in activity.text
    assert (await client.get(human + record)).status_code == 200
    minted = await client.post(
        human + record + "/controls", json={"outcome": outcome}, headers=csrf
    )
    assert minted.status_code == 201, minted.status_code
    token = minted.json()["personal_token"]
    approval_id = minted.json()["status"]["control"]["approval_id"]
    entry = await client.post(human + "/approvals/dispatch", json={"token": token})
    assert entry.status_code == 200
    assert entry.json()["kind"] == "reconciliation_control"
    ceremony = human + entry.json()["path"]
    for step, body in (("view", {}), ("decision", {"decision": "approve"})):
        challenge = await client.post(
            ceremony + "/" + step + "-options", json={"token": token, **body}, headers=csrf
        )
        assert challenge.status_code == 200, (step, challenge.status_code)
        done = await client.post(
            ceremony + ("/view" if step == "view" else "/decide"),
            json={"token": token, **body, "assertion": device.get(challenge.json())},
            headers=csrf,
        )
        assert done.status_code == 200, (step, done.status_code)
    control = human + "/reconciliation-controls/" + approval_id
    assert (await client.get(control)).status_code == 200
    settled = await client.post(control + "/settle", json={}, headers=csrf)
    assert settled.status_code == 200, settled.status_code
    return settled.json()


async def dispatch_state(root, request_ref):
    return await root[0].runtime.db().fetch_value(
        "SELECT d.state FROM dispatches d WHERE d.dispatch_id IN ("
        "SELECT dispatch_id FROM run_contexts WHERE intent_id=$1"
        " UNION ALL SELECT dispatch_id FROM use_contexts WHERE intent_id=$1)",
        request_ref,
    )


async def test_the_owner_settles_a_runner_outcome_and_the_runner_serves_again(root):
    service, client, configured, *_ = root
    pending = await admitted_run(root)
    ref = pending.reply["request_ref"]
    claim = "/runner/v1/claim"
    claimed = await client.post(
        AUDIENCE + claim, content=b"{}", headers=runner_headers(pending, AUDIENCE, claim)
    )
    assert claimed.status_code == 200
    # The runner never reports: its assignment outlives the bound.
    await service.runtime.db().execute(
        "UPDATE dispatches SET sweep_after=clock_timestamp()-interval '1 second'"
    )
    async with asyncio.timeout(WAIT):
        while await dispatch_state(root, ref) != "outcome_unknown":
            await asyncio.sleep(0.05)
    await grant_without_approval(
        root,
        capability="run",
        jobs=[
            {
                "job_id": pending.job_id,
                "digest": await service.runtime.db().fetch_value(
                    "SELECT digest FROM current_jobs WHERE job_id=$1", pending.job_id
                ),
            }
        ],
    )
    path = "/v1/jobs/" + pending.job_id + "/runs"

    def another():
        return {
            "request_id": uuid4().hex,
            "runner": pending.runner_id,
            "params": {"database": "orders"},
        }

    blocked = await member_post(root, path, another())
    assert blocked.status_code == 409 and blocked.json()["code"] == "reconciliation_pending"

    receipt = await owner_settles(root, pending.device, ref, "completed")

    assert receipt["state"] == "reconciled_completed"
    assert await dispatch_state(root, ref) == "reconciled_completed"
    status = await member_status(root, ref)
    assert status.status_code == 200 and status.json()["state"] == "reconciled_completed"
    served = await member_post(root, path, another())
    assert served.status_code == 202 and served.json()["state"] == "admitted"
    if pending.credential in json.dumps(receipt) + status.text:
        raise AssertionError("the settlement released the credential")


async def configure_settlement_destination(root, silent_upstream):
    service, _, _, member, installed, *_ = root
    async with service.runtime.db().transaction() as tx:
        await records.create_destination(
            tx,
            installed["installation_id"],
            member.team_id,
            DestinationRecord.from_after(
                {
                    "v": 1,
                    "destination_id": "dst_settlement",
                    "secret_id": SECRET["secret_id"],
                    "scheme": "https",
                    "host": UPSTREAM,
                    "port": silent_upstream.port,
                    "path": "/v1/**",
                    "methods": ["POST"],
                    "query_rules": {},
                    "header_allow": ["content-type"],
                    "network": "internal",
                    "cidr": f"{silent_upstream.host}/32",
                },
                internal_destinations=InternalDestinations.ALLOWED,
            ),
        )


async def test_the_owner_settles_a_broker_outcome_and_the_secret_is_usable_again(
    root, silent_upstream
):
    pending = await approval_request(root, "use")
    await grant_without_approval(root, capability="use", open_request=True)
    await configure_settlement_destination(root, silent_upstream)

    def another():
        return {
            "request_id": uuid4().hex,
            "method": "POST",
            "url": f"https://{UPSTREAM}:{silent_upstream.port}{CHARGE}",
            "data": "hello",
        }

    unanswered = await member_post(root, pending.path, another())
    assert unanswered.status_code == 200 and unanswered.json()["state"] == "outcome_unknown"
    assert silent_upstream.received == [CHARGE]
    ref = unanswered.json()["request_ref"]
    blocked = await member_post(root, pending.path, another())
    assert blocked.status_code == 409 and blocked.json()["code"] == "reconciliation_pending"
    assert silent_upstream.received == [CHARGE]

    receipt = await owner_settles(root, pending.device, ref, "failed")

    assert receipt["state"] == "reconciled_failed"
    assert await dispatch_state(root, ref) == "reconciled_failed"
    status = await member_status(root, ref)
    assert status.status_code == 200 and status.json()["state"] == "reconciled_failed"
    silent_upstream.release.set()
    served = await member_post(root, pending.path, another())
    assert served.status_code == 200 and served.json()["state"] == "completed"
    assert silent_upstream.received == [CHARGE, CHARGE]
    if pending.credential in json.dumps(receipt) + status.text + served.text:
        raise AssertionError("the settlement released the credential")
