"""Retired console entry points never refresh an anonymous caller's authority."""

import pytest

from tests.test_production_bootstrap import root as root


@pytest.mark.parametrize("known_team", [True, False], ids=["known-team", "unknown-team"])
@pytest.mark.parametrize("origin", ["public_origin", "console_origin"])
async def test_retired_owner_route_never_refreshes_an_anonymous_callers_team(
    root, registry, known_team, origin
):
    service, client, settings, member, installed, _, site, _ = root
    db = service.runtime.db()
    assert not client.cookies
    assert await db.fetch_value("SELECT count(*) FROM installation_fences") == 0
    registry_reads = len(registry.transport.calls)
    team_server_reads = len(site.tls.seen)
    response = await client.post(
        getattr(settings, origin)
        + f"/installations/{installed['installation_id']}/owner-acts",
        json={
            "team_id": member.team_id if known_team else "unknown:example.com",
            "principal": member.did_key,
            "contact": "untrusted@example.com",
            "signing": "e30=",
            "signature": "invalid",
        },
    )
    assert len(registry.transport.calls) == registry_reads, (
        "anonymous retired route fetched registry authority"
    )
    assert len(site.tls.seen) == team_server_reads, (
        "anonymous retired route fetched team-server authority"
    )
    assert response.status_code == 404
    assert await db.fetch_value("SELECT count(*) FROM installation_fences") == 0
