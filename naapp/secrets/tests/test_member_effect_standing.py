"""Signed member effects on the production root recheck admitted standing."""

import json
from datetime import timedelta
from uuid import uuid4

import pytest
from aweb_naapp.egress import Egress
from awid.standing_clock import TimeInterval

from aweb_secrets.admission import AdmissionRefused
from aweb_secrets.broker_service import _PublicationFence
from aweb_secrets.run_service import RunDispatch
from tests.test_member_standing import code, owner_admitted
from tests.test_member_standing import standing_cutover as standing_cutover
from tests.test_production_bootstrap import prepare_approval_request
from tests.test_production_bootstrap import root as root
from tests.test_production_settlement import (
    CHARGE,
    UPSTREAM,
    configure_settlement_destination,
    grant_without_approval,
)
from tests.test_production_settlement import root_broker_network as root_broker_network
from tests.test_production_settlement import silent_upstream as silent_upstream


async def signed_post(root, path, raw, issued):
    _, client, settings, member, *_ = root
    headers = member.headers(
        aud=settings.public_origin,
        method="POST",
        path=path,
        body=raw,
        payload_changes={"standing": [issued]},
    )
    return await client.post(
        settings.public_origin + path,
        content=raw,
        headers={**headers, "Content-Type": "application/json"},
    )


def lapse(root, monkeypatch, *, after_ingress=False):
    """Advance time only after the genuine signed statement has been admitted."""
    standing = root[0].runtime.member_standing()
    original_admit = standing.admit
    admitted = None

    def expire():
        assert admitted is not None
        past_expiry = admitted.statement.expires_at + timedelta(seconds=1)
        monkeypatch.setattr(
            standing, "clock", lambda: TimeInterval(past_expiry, past_expiry, "test clock")
        )

    def admit(*args, **kwargs):
        nonlocal admitted
        admitted = original_admit(*args, **kwargs)
        if after_ingress:
            expire()
        return admitted

    monkeypatch.setattr(standing, "admit", admit)
    return expire


def assert_expired(response):
    assert response.status_code == 401, response.status_code
    assert code(response) == "standing_invalid"
    assert "expired" in response.json()["detail"]["message"]


@pytest.mark.parametrize("kind", ["use", "run"])
async def test_lapsed_standing_rolls_back_the_request_and_its_claim(root, registry, monkeypatch, kind):
    request = await prepare_approval_request(root, kind)
    issued = await owner_admitted(root, registry)
    db = root[0].runtime.db()
    assert await db.fetch_value("SELECT count(*) FROM idempotency_keys") == 0
    lapse(root, monkeypatch, after_ingress=True)

    response = await signed_post(root, request.path, request.raw, issued)

    assert_expired(response)
    assert await db.fetch_value("SELECT count(*) FROM idempotency_keys") == 0
    assert await db.fetch_value("SELECT count(*) FROM intents") == 0
    assert await db.fetch_value("SELECT count(*) FROM run_contexts") == 0
    assert await db.fetch_value("SELECT count(*) FROM dispatches") == 0


@pytest.mark.parametrize("kind", ["use", "run"])
async def test_lapsed_standing_rolls_back_cancellation(root, registry, monkeypatch, kind):
    request = await prepare_approval_request(root, kind)
    issued = await owner_admitted(root, registry)
    pending = await signed_post(root, request.path, request.raw, issued)
    assert pending.status_code == 202 and pending.json()["state"] == "awaiting_approval"
    request_id = json.loads(request.raw)["request_id"]
    if kind == "run":
        expire = lapse(root, monkeypatch)
        original_cancel = RunDispatch.cancel

        async def cancel_after_lapse(self, **kwargs):
            # The broker's lookup has already missed. Exercise the run's guard.
            expire()
            return await original_cancel(self, **kwargs)

        monkeypatch.setattr(RunDispatch, "cancel", cancel_after_lapse)
    else:
        lapse(root, monkeypatch, after_ingress=True)

    response = await signed_post(root, f"/v1/requests/{request_id}/cancel", b"{}", issued)

    assert_expired(response)
    db = root[0].runtime.db()
    assert await db.fetch_value("SELECT state FROM dispatches") == "awaiting_approval"


async def test_lapsed_standing_rolls_back_containment(root, registry, monkeypatch):
    await prepare_approval_request(root, "use")
    issued = await owner_admitted(root, registry)
    db = root[0].runtime.db()
    lapse(root, monkeypatch, after_ingress=True)
    raw = json.dumps(
        {"request_id": uuid4().hex, "action": "revoke-grant", "target": "grt_root_dispatch"}
    ).encode()

    response = await signed_post(root, "/v1/containment", raw, issued)

    assert_expired(response)
    assert await db.fetch_value("SELECT count(*) FROM containment_receipts") == 0
    assert await db.fetch_value(
        "SELECT revoked_at IS NULL FROM grants WHERE grant_id='grt_root_dispatch'"
    )


@pytest.mark.parametrize(
    ("boundary", "state", "attempts"),
    [("publication", "received", 0), ("refusal", "received", 0), ("send", "not_sent", 1)]
)
async def test_lapsed_standing_prevents_broker_send(
    root, registry, silent_upstream, monkeypatch, boundary, state, attempts
):
    request = await prepare_approval_request(root, "use")
    issued = await owner_admitted(root, registry)
    await grant_without_approval(root, capability="use", open_request=True)
    await configure_settlement_destination(root, silent_upstream)
    silent_upstream.release.set()
    expire = lapse(root, monkeypatch)
    if boundary in {"publication", "refusal"}:
        prepare = _PublicationFence.prepare

        async def prepare_after_lapse(self, tx):
            await prepare(self, tx)
            expire()
            if boundary == "refusal":
                raise AdmissionRefused("grant_revoked")

        monkeypatch.setattr(_PublicationFence, "prepare", prepare_after_lapse)
    else:
        send = Egress.send

        async def send_after_lapse(self, method, url, destination, **kwargs):
            if destination.host == UPSTREAM:
                expire()
            return await send(self, method, url, destination, **kwargs)

        monkeypatch.setattr(Egress, "send", send_after_lapse)
    body = json.loads(request.raw)
    body["url"] = f"https://{UPSTREAM}:{silent_upstream.port}{CHARGE}"

    response = await signed_post(root, request.path, json.dumps(body).encode(), issued)

    assert_expired(response)
    db = root[0].runtime.db()
    assert silent_upstream.received == []
    dispatched = await db.fetch_one("SELECT state, attempts FROM dispatches")
    assert (dispatched["state"], dispatched["attempts"]) == (state, attempts)
