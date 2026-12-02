"""AWID team facts: the service-token history path and the anonymous status path.

Real AWID routes on real PostgreSQL answer every lookup. A fault, when a test sets
one, alters a response only after the real handler produced it.
"""

from __future__ import annotations

import json
import time
from dataclasses import replace

import httpx
import pytest
from aweb_naapp_testing import Member
from awid_service.testing import REGISTRY_URL, SERVICE_TOKEN
from fastapi import HTTPException

from aweb_naapp.runtime.clock import seconds_to_ns
from aweb_naapp.runtime.team_auth import AWIDTeamCache
from tests.runtime.conftest import relying_app

ORIGIN = "https://app.example.com"
TEAM_ID = "backend:example.com"


def token_cache(registry, token=SERVICE_TOKEN) -> AWIDTeamCache:
    return AWIDTeamCache(registry_url=REGISTRY_URL, ttl_seconds=60, service_token=token, transport=registry.transport)


def status_cache(registry) -> AWIDTeamCache:
    return AWIDTeamCache(registry_url=REGISTRY_URL, ttl_seconds=60, transport=registry.transport)


async def registered_target(registry, *, visibility: str) -> Member:
    """A team whose ``target`` certificate is its only one."""
    member = Member(team_id=TEAM_ID, certificate_id="target", alias="target")
    await registry.add_team(TEAM_ID, member.team_did_key, visibility=visibility)
    await registry.add_certificate(member.certificate(), team_key=member.team_key)
    # From this boundary, counters describe verification, not SDK world creation.
    registry.transport.calls.clear()
    return member


@pytest.fixture(params=["public", "private"])
async def team(registry, request) -> Member:
    """The target's certificate is the team's only one."""
    return await registered_target(registry, visibility=request.param)


def get_items(member):
    return member.headers(aud=ORIGIN, method="GET", path="/v1/items")


def refused(response) -> tuple[int, str]:
    """A refusal's status and stable code."""
    return response.status_code, response.json()["detail"]["code"]


def code(caught) -> tuple[int, str]:
    """A raised refusal's status and stable code."""
    return caught.value.status_code, caught.value.detail["code"]


# --- Anonymous certificate-status path ---------------------------------------------


async def test_status_path_verifies_without_a_token_and_reuses_for_at_most_a_minute(registry, team):
    cache = status_cache(registry)
    async with relying_app(registry, public_origin=ORIGIN, cache=cache) as (client, _):
        assert (await client.get("/v1/items", headers=get_items(team))).status_code == 200
        # The certificate's status, then, at the team's first sight, its key act.
        assert [r.url.path for r in registry.transport.calls] == [
            "/v1/namespaces/example.com/teams/backend/certificates/target/status",
            "/v1/namespaces/example.com/teams/backend/key-act",
        ]

        assert all("X-AWID-Service-Token" not in r.headers for r in registry.transport.calls)
        cached = cache._certificate_cache[(TEAM_ID, "target")]
        assert 0 < cached.expires_at - time.monotonic_ns() <= seconds_to_ns(60)
        await registry.revoke("target")
        assert (await client.get("/v1/items", headers=get_items(team))).status_code == 200
        cache._certificate_cache[(TEAM_ID, "target")] = replace(cached, expires_at=-1)
        assert refused(await client.get("/v1/items", headers=get_items(team))) == (
            401,
            "certificate_revoked",
        )


async def test_status_path_refuses_an_unpublished_certificate(registry, team):
    unpublished = Member(team_id=TEAM_ID, team_key=team.team_key, certificate_id="unpublished", alias="ghost")
    cache = status_cache(registry)
    async with relying_app(registry, public_origin=ORIGIN, cache=cache) as (client, _):
        assert refused(await client.get("/v1/items", headers=get_items(unpublished))) == (
            401,
            "certificate_unregistered",
        )
        assert (await client.get("/v1/items", headers=get_items(team))).status_code == 200
    assert (TEAM_ID, "unpublished") not in cache._certificate_cache


async def test_status_cache_is_per_certificate(registry, team):
    cache = status_cache(registry)
    await cache.get(TEAM_ID, "target")
    with pytest.raises(HTTPException) as caught:
        await cache.get(TEAM_ID, "unpublished")
    assert code(caught) == (401, "certificate_unregistered")
    # The first sight of the team also reads its key act, once.
    assert [r.url.path.rsplit("/", 2)[-2] for r in registry.transport.calls] == [
        "target", "backend", "unpublished"]


async def test_without_a_certificate_id_the_team_key_is_a_plain_read(registry, team):
    """A team-key read without a caller certificate (an owner act's verifier)
    is a plain read of the team's key act, which answers for a public and a
    private team alike."""
    assert (await status_cache(registry).get(TEAM_ID)).team_did_key == team.team_did_key


@pytest.mark.parametrize("kind", [403, 404, 429, 503, "timeout", "json"])
async def test_status_refresh_failure_has_no_stale_fallback(registry, team, kind):
    cache = status_cache(registry)
    await cache.get(TEAM_ID, "target")
    expired = replace(cache._certificate_cache[(TEAM_ID, "target")], expires_at=-1)
    cache._certificate_cache[(TEAM_ID, "target")] = expired

    def fault(request, response):
        if kind == "timeout":
            raise httpx.ReadTimeout("injected status timeout", request=request)
        if kind == "json":
            response._content = b"{"
        else:
            response.status_code = kind

    registry.transport.fault = fault
    with pytest.raises(HTTPException) as caught:
        await cache.get(TEAM_ID, "target")
    assert code(caught) == (
        (401, "certificate_unregistered")
        if kind == 404
        else (503, "certificate_status_unavailable")
    )
    assert cache._certificate_cache[(TEAM_ID, "target")] is expired
    registry.transport.fault = None
    assert (await cache.get(TEAM_ID, "target")).team_did_key == team.team_did_key


@pytest.mark.parametrize("change", [
    "nonobject", "missing_key", "invalid_key", "wrong_team", "missing_status", "bad_status",
    "missing_revoked_at", "active_with_revocation", "revoked_without_time", "bad_time", "naive_time", "extra",
])
async def test_malformed_status_is_unavailable_and_not_cached(registry, team, change):
    def fault(request, response):
        payload = response.json()
        if change == "nonobject":
            payload = []
        elif change.startswith("missing_"):
            payload.pop({"missing_key": "team_did_key"}.get(change, change[len("missing_"):]))
        elif change == "invalid_key":
            payload["team_did_key"] = "garbage"
        elif change == "wrong_team":
            payload["team_id"] = "other:example.com"
        elif change == "bad_status":
            payload["status"] = "unknown"
        elif change == "active_with_revocation":
            payload["revoked_at"] = "2026-01-01T00:00:00Z"
        elif change in ("revoked_without_time", "bad_time", "naive_time"):
            payload["status"] = "revoked"
            payload["revoked_at"] = {"revoked_without_time": None, "bad_time": "yesterday",
                                     "naive_time": "2026-01-01T00:00:00"}[change]
        else:
            payload["alias"] = "private-member"
        response._content = json.dumps(payload).encode()

    registry.transport.fault = fault
    cache = status_cache(registry)
    with pytest.raises(HTTPException) as caught:
        await cache.get(TEAM_ID, "target")
    assert code(caught) == (503, "certificate_status_unavailable")
    assert not cache._certificate_cache


async def test_a_member_is_checked_by_its_own_certificate_status_even_with_a_service_token(
    registry, team
):
    """The new protocol answers one certificate's status; nothing here reads a
    team's certificate history, whatever read credential the app holds."""
    cache = token_cache(registry)
    async with relying_app(registry, public_origin=ORIGIN, cache=cache) as (client, _):
        assert (await client.get("/v1/items", headers=get_items(team))).status_code == 200

    paths = [r.url.path for r in registry.transport.calls]
    assert "/v1/namespaces/example.com/teams/backend/certificates/target/status" in paths
    assert not any(path.endswith("/certificates") for path in paths)
