"""The production root repeats an opted-in uncertain call once (design/secrets.md §11.4).

The root's own recovery loop runs the repeat, with the real AWID registry
behind its membership check. The upstream is a local TLS server whose first
call never answers in time; no credential leaves this process.
"""

import asyncio
import copy
import time
from types import SimpleNamespace
from uuid import uuid4

import pytest
from aweb_naapp.egress import DnsResolver, InternalDestinations
from aweb_naapp_testing.network import DnsServer, local_address, make_certificates
from aweb_naapp_testing.owner_acts import AUDIENCE
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from upstream.serve import serving

from aweb_secrets import records
from aweb_secrets.destination import DestinationRecord
from aweb_secrets.grant import GrantRecord
from aweb_secrets.operation import OperationTemplate
from aweb_secrets.policy import Policy
from tests.test_operation_record import REFUND
from tests.test_production_bootstrap import approval_request
from tests.test_production_bootstrap import root as root
from tests.test_production_settlement import dispatch_state, member_post, member_status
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
async def keyed_upstream(tmp_path):
    """Records each call's idempotency key; the first call answers only on release."""
    directory = tmp_path / "upstream"
    directory.mkdir()
    host = local_address()
    certificates = make_certificates(directory, [UPSTREAM], [])
    app = FastAPI()
    keys: list[str] = []
    release = asyncio.Event()

    @app.post(CHARGE)
    async def charge(request: Request):
        key = request.headers.get("idempotency-key", "")
        keys.append(key)
        if len(keys) == 1:
            await release.wait()
        return JSONResponse({"idempotency_key": key})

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
                    keys=keys,
                    release=release,
                )
            finally:
                release.set()
    finally:
        dns.close()


@pytest.fixture
def root_broker_network(keyed_upstream):
    return AUDIENCE, keyed_upstream.ca_file, keyed_upstream.resolver


async def opted_in(root, upstream, *, delay_s):
    """An operation whose frozen terms opt in, granted without approval."""
    service, _, _, member, installed, *_ = root
    pending = await approval_request(root, "use")
    after = copy.deepcopy(REFUND)
    after.update(
        operation_id="charge",
        secret_id=SECRET["secret_id"],
        url={"host": UPSTREAM, "port": upstream.port, "path": CHARGE},
        params={
            "label": {
                "schema": {"type": "string", "minLength": 1, "maxLength": 64},
                "charset": None,
                "placement": "body",
            }
        },
        body={"template": {"label": {"$param": "label"}}},
        headers={"fixed": {}, "allowed": []},
        response={
            "projection": ["/idempotency_key"],
            "max_bytes": 65536,
            "content_types": ["application/json"],
        },
        outcome_unknown_retry={"delay_s": delay_s, "upstream_honours_idempotency_key": True},
    )
    operation = OperationTemplate.from_after(after)
    pin = {"operation_id": operation.operation_id, "digest": operation.digest}
    async with service.runtime.db().transaction() as tx:
        await records.create_operation(tx, installed["installation_id"], member.team_id, operation)
        await records.create_destination(
            tx,
            installed["installation_id"],
            member.team_id,
            DestinationRecord.from_after(
                {
                    "v": 1,
                    "destination_id": "dst_repeat",
                    "secret_id": SECRET["secret_id"],
                    "scheme": "https",
                    "host": UPSTREAM,
                    "port": upstream.port,
                    "path": "/v1/**",
                    "methods": ["POST"],
                    "query_rules": {},
                    "header_allow": ["content-type"],
                    "network": "internal",
                    "cidr": f"{upstream.host}/32",
                },
                internal_destinations=InternalDestinations.ALLOWED,
            ),
        )
    policy = Policy.from_body(
        {
            **POLICY_BODY,
            "approval": "none",
            "approvers": [],
            "operations": [pin],
            "open_request": False,
        }
    )
    async with service.runtime.db().transaction() as tx:
        await records.revoke_grant(tx, installed["installation_id"], "grt_root_dispatch")
        await records.create_policy(
            tx, installed["installation_id"], policy, team_id=member.team_id
        )
        await records.create_grant(
            tx,
            installed["installation_id"],
            member.team_id,
            GrantRecord.from_after(
                {
                    "v": 1,
                    "grant_id": "grt_repeat",
                    "secret_id": SECRET["secret_id"],
                    "subject": {"principal": member.extra_cert_fields["member_did_aw"]},
                    "capability": "use",
                    "operations": [pin],
                    "open_request": False,
                    "jobs": [],
                    "policy_digest": policy.digest,
                }
            ),
        )
    return pending


async def uncertain(root, upstream, *, delay_s):
    pending = await opted_in(root, upstream, delay_s=delay_s)
    body = {"request_id": uuid4().hex, "operation": "charge", "params": {"label": "repeat"}}
    reply = await member_post(root, pending.path, body)
    assert reply.status_code == 200 and reply.json()["state"] == "outcome_unknown", (
        reply.status_code,
        reply.json().get("state"),
        reply.json().get("code"),
    )
    return pending, reply.json()["request_ref"]


async def until(condition, message):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + WAIT
    while not await condition():
        assert loop.time() < deadline, message
        await asyncio.sleep(0.1)


async def test_the_root_repeats_an_opted_in_uncertain_call_once(root, keyed_upstream):
    service, *_ = root
    db = service.runtime.db()
    _, ref = await uncertain(root, keyed_upstream, delay_s=1)
    original = await db.fetch_value("SELECT dispatch_id FROM use_contexts WHERE intent_id=$1", ref)
    keyed_upstream.release.set()

    async def settled():
        return await dispatch_state(root, ref) == "reconciled_completed"

    await until(settled, "the root never repeated the original")
    assert keyed_upstream.keys == [f"secrets-{original}"] * 2
    status = await member_status(root, ref)
    assert status.status_code == 200 and status.json()["state"] == "reconciled_completed"
    assert await db.fetch_value("SELECT count(*) FROM broker_repeat_requests") == 0


async def test_a_revoked_certificate_stops_the_repeat(root, keyed_upstream, registry, monkeypatch):
    service, _, _, member, *_ = root
    db = service.runtime.db()
    _, ref = await uncertain(root, keyed_upstream, delay_s=3)
    await registry.revoke(member.certificate_id, team_id=member.team_id)
    # Past the freshness window of the membership facts seen at admission.
    real_monotonic_ns = time.monotonic_ns
    monkeypatch.setattr(time, "monotonic_ns", lambda: real_monotonic_ns() + 61_000_000_000)

    async def erased():
        return await db.fetch_value("SELECT count(*) FROM broker_repeat_requests") == 0

    await until(erased, "the repeat of a revoked member was never given up")
    assert len(keyed_upstream.keys) == 1
    assert await dispatch_state(root, ref) == "outcome_unknown"
    assert await db.fetch_value("SELECT count(*) FROM broker_continuations") == 0
