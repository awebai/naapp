"""The page's defaults on the production root (aweb-aejy, head C): with no
extra approval, a team agent's use is not held for an approval; the broker
dispatches it, and the egress guard decides where it may go.

The page drafts public destinations only, and a public destination's
addresses pass the egress floor (no loopback, private or reserved range)
before any connect. A package test's server always has such an address, so
here the test's DNS answers the declared host with this machine's address and
the guard refuses it at the floor, unchanged. A completed use of a
page-drafted credential, reaching a public destination and returning its
response, is proven only on the composed stack (aweb-aehy.1).
"""

import secrets

import pytest
from aweb_naapp.egress import AddressPolicy, DnsResolver, EgressRefused
from aweb_naapp_testing.network import DnsServer, local_address, make_certificates
from aweb_naapp_testing.owner_acts import AUDIENCE

from tests.test_one_page_credential import HOST, _drafts, _page
from tests.test_production_bootstrap import enrolled_owner, envelopes
from tests.test_production_bootstrap import root as root
from tests.test_team_grants import _agent, _post


@pytest.fixture
async def root_broker_network(tmp_path):
    """The broker's resolver answers the declared host with a local address."""
    server = DnsServer(records={(HOST, "A"): [local_address()]})
    await server.start()
    try:
        (tmp_path / "egress").mkdir()
        certificates = make_certificates(tmp_path / "egress", [HOST], [])
        yield AUDIENCE, certificates.ca_file, DnsResolver(
            nameservers=["127.0.0.1"], port=server.port
        )
    finally:
        server.close()


async def test_a_team_agent_uses_a_default_credential_without_waiting_for_approval(
    root, monkeypatch
):
    service, client, configured, member, installed, *_ = root
    owner = await enrolled_owner(root)
    headers = {"X-CSRF-Token": owner.csrf_token}
    body = _page(approval="none")
    drafted = await client.post(_drafts(root), json=body, headers=headers)
    assert drafted.status_code == 201, drafted.text
    path = (
        configured.console_origin
        + f"/installations/{installed['installation_id']}/change-sets/"
        + drafted.json()["change_id"]
    )
    options = await client.post(path + "/approval-options", json={}, headers=headers)
    await client.post(
        path + "/approve", json={"assertion": owner.device.get(options.json())}, headers=headers
    )
    assert (await client.post(path + "/confirm", json={}, headers=headers)).status_code == 200
    # Observe the guard's own decision; it is not replaced.
    check = AddressPolicy.check
    refused: list[str] = []

    def observed(self, addresses, *, internal=None):
        try:
            check(self, addresses, internal=internal)
        except EgressRefused as exc:
            refused.append(exc.code)
            raise

    monkeypatch.setattr(AddressPolicy, "check", observed)
    db = service.runtime.db()
    before = len(await envelopes(db, member.team_id))

    agent = await _agent(root, "ephemeral-default")
    reply = await _post(
        root,
        agent,
        "/v1/secrets/billing-api/requests",
        {"request_id": secrets.token_hex(16), "method": "GET", "url": f"https://{HOST}/v2/charges"},
    )

    assert reply.json()["state"] != "awaiting_approval"
    assert reply.status_code == 503 and reply.json()["state"] == "not_sent", reply.text
    # The address floor's refusal: the broker dispatched, the guard decided.
    assert refused and set(refused) == {"destination_address_denied"}
    assert body["value"]["value"] not in reply.text
    # The use's own audit trail, joined by its request ref: admitted,
    # dispatched, then not sent, as a failure. Every unsent request is recorded
    # alike, so the refusal code is pinned by the guard above, not here.
    ref = reply.json()["request_ref"]
    events = [
        (event["hook"], event["payload"]["action"], event["result_status"])
        for event in (await envelopes(db, member.team_id))[before:]
        if event["payload"].get("use_ref") == ref
    ]
    assert events == [
        ("post-secret-use-hook", "admitted", "success"),
        ("post-secret-use-hook", "dispatching", "success"),
        ("post-secret-use-hook", "not_sent", "failed"),
    ]
