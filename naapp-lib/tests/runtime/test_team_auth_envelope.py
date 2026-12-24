"""Team-auth v2 acceptance boundaries, each beside the valid neighbouring request.

Every request is signed for real and checked against real AWID state.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
from aweb_naapp_testing import Member, did_key, envelope_headers, utc_timestamp
from awid.registry import RegistryClient
from awid.signing import canonical_json_bytes, sign_message
from nacl.signing import SigningKey

from tests.runtime.conftest import register_member_address, relying_app

ORIGIN = "https://app.example.com"
TEAM_ID = "backend:example.com"


def refused(response) -> tuple[int, str]:
    """A refusal's status and stable code."""
    return response.status_code, response.json()["detail"]["code"]


@pytest.fixture
async def member(registry) -> Member:
    member = Member(team_id=TEAM_ID)
    member.extra_cert_fields = {
        "member_did_aw": await registry.register_did(member.member_key),
        "member_address": "example.com/alice",
    }
    await registry.add_team(TEAM_ID, member.team_did_key, visibility="private")
    await register_member_address(registry, member, address="example.com/alice")
    await registry.add_certificate(member.certificate(), team_key=member.team_key)
    return member


async def test_signed_request_yields_the_certified_principal(registry, member):
    async with relying_app(registry, public_origin=ORIGIN) as (client, _):
        body = b'{"title":"x"}'
        response = await client.post(
            "/v1/items?draft=1",
            content=body,
            headers=member.headers(aud=ORIGIN, method="POST", path="/v1/items?draft=1", body=body),
        )
    assert response.status_code == 200, response.text
    assert response.json() == {
        "team_id": TEAM_ID,
        "did_key": member.did_key,
        "did_aw": member.extra_cert_fields["member_did_aw"],
        "did_aw_registry_verified": True,
        "address": "example.com/alice",
        "alias": "alice",
        "certificate_id": "cert-1",
        "team_did_key": member.team_did_key,
        "cached_body": '{"title":"x"}',
    }


@pytest.mark.parametrize(
    "offset,accepted", [(299, True), (-299, True), (301, False), (-301, False)]
)
async def test_timestamp_window_is_five_minutes(registry, member, offset, accepted):
    signed_at = datetime(2026, 10, 19, 12, 0, 0, tzinfo=UTC)
    async with relying_app(
        registry, public_origin=ORIGIN, now=lambda: signed_at + timedelta(seconds=offset)
    ) as (client, _):
        response = await client.get(
            "/v1/items",
            headers=member.headers(
                aud=ORIGIN, method="GET", path="/v1/items", timestamp=utc_timestamp(signed_at)
            ),
        )
    if accepted:
        assert response.status_code == 200, response.text
    else:
        assert refused(response) == (401, "timestamp_skew")


@pytest.mark.parametrize(
    "configured,offset,accepted",
    [
        (600, 299, True),
        (600, 301, False),
        (600, -301, False),
        (60, 59, True),
        (60, 61, False),
    ],
)
async def test_configured_window_never_exceeds_five_minutes(
    registry, member, configured, offset, accepted
):
    signed_at = datetime(2026, 10, 19, 12, 0, 0, tzinfo=UTC)
    async with relying_app(
        registry,
        public_origin=ORIGIN,
        timestamp_skew_seconds=configured,
        now=lambda: signed_at + timedelta(seconds=offset),
    ) as (client, _):
        response = await client.get(
            "/v1/items",
            headers=member.headers(
                aud=ORIGIN, method="GET", path="/v1/items", timestamp=utc_timestamp(signed_at)
            ),
        )
    if accepted:
        assert response.status_code == 200, response.text
    else:
        assert refused(response) == (401, "timestamp_skew")


@pytest.mark.parametrize("timestamp", ["2026-10-19T12:00:00", "not-a-time"])
async def test_timestamp_without_zone_or_unparseable_is_refused(registry, member, timestamp):
    async with relying_app(registry, public_origin=ORIGIN) as (client, _):
        response = await client.get(
            "/v1/items",
            headers=member.headers(aud=ORIGIN, method="GET", path="/v1/items", timestamp=timestamp),
        )
    assert refused(response) == (401, "timestamp_invalid")


@pytest.mark.parametrize(
    "authorization",
    [
        "Bearer abc",
        "DIDKey only-two",
        "DIDKey did:web:example.com sig",
        "DIDKey did:key:z6Mk sig extra",
    ],
)
async def test_authorization_header_must_be_didkey(registry, member, authorization):
    headers = member.headers(aud=ORIGIN, method="GET", path="/v1/items")
    headers["Authorization"] = authorization
    async with relying_app(registry, public_origin=ORIGIN) as (client, _):
        response = await client.get("/v1/items", headers=headers)
    assert refused(response) == (401, "authorization_invalid")


@pytest.mark.parametrize(
    "missing,code",
    [
        ("Authorization", "authorization_missing"),
        ("X-AWEB-Timestamp", "timestamp_missing"),
        ("X-AWEB-Signed-Payload", "signed_payload_missing"),
        ("X-AWID-Team-Certificate", "certificate_missing"),
    ],
)
async def test_every_envelope_header_is_required(registry, member, missing, code):
    headers = member.headers(aud=ORIGIN, method="GET", path="/v1/items")
    headers.pop(missing)
    async with relying_app(registry, public_origin=ORIGIN) as (client, _):
        response = await client.get("/v1/items", headers=headers)
    assert refused(response) == (401, code)


@pytest.mark.parametrize(
    "change",
    [
        {"method": "POST"},
        {"path": "/v1/other"},
        {"path": "/v1/items?draft=1"},
        {"team_id": "other:example.com"},
        {"body_sha256": "0" * 64},
        {"v": 1},
        {"v": None},
        {"timestamp": "2026-01-01T00:00:00Z"},
        {"aud": "https://other.example.com"},
    ],
)
async def test_signed_claims_bind_the_actual_request(registry, member, change):
    async with relying_app(registry, public_origin=ORIGIN) as (client, _):
        response = await client.get(
            "/v1/items",
            headers=member.headers(
                aud=ORIGIN, method="GET", path="/v1/items", payload_changes=change
            ),
        )
    assert refused(response) == (401, "signed_payload_invalid")


async def test_audience_compares_canonical_origins(registry, member):
    async with relying_app(registry, public_origin=ORIGIN + "/") as (client, _):
        response = await client.get(
            "/v1/items",
            headers=member.headers(aud="HTTPS://APP.EXAMPLE.COM", method="GET", path="/v1/items"),
        )
    assert response.status_code == 200, response.text


@pytest.mark.parametrize("encoding", ["padded", "standard_alphabet", "non_canonical_json"])
async def test_signed_payload_must_be_unpadded_base64url_canonical_json(registry, member, encoding):
    timestamp = utc_timestamp(datetime.now(UTC))
    shows_encoding = {
        "padded": lambda raw: base64.urlsafe_b64encode(raw).endswith(b"="),
        "standard_alphabet": lambda raw: bool(set(b"+/") & set(base64.b64encode(raw))),
        "non_canonical_json": lambda raw: True,
    }[encoding]
    for size in range(64):
        # The informational operation field only sizes the payload so the encoding under test shows.
        payload = {
            "v": 2,
            "aud": ORIGIN,
            "method": "GET",
            "path": "/v1/items?q=%3F%3E",
            "team_id": TEAM_ID,
            "timestamp": timestamp,
            "operation": "o" * size,
            "body_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        }
        raw = (
            json.dumps(payload).encode()
            if encoding == "non_canonical_json"
            else canonical_json_bytes(payload)
        )
        if shows_encoding(raw):
            break
    headers = envelope_headers(
        did_key=member.did_key,
        signature=sign_message(bytes(member.member_key), raw),
        timestamp=timestamp,
        signed_payload=raw,
        cert=member.certificate(),
    )
    if encoding == "padded":
        headers["X-AWEB-Signed-Payload"] = base64.urlsafe_b64encode(raw).decode()
        assert headers["X-AWEB-Signed-Payload"].endswith("=")
    elif encoding == "standard_alphabet":
        headers["X-AWEB-Signed-Payload"] = base64.b64encode(raw).rstrip(b"=").decode()
        assert set("+/") & set(headers["X-AWEB-Signed-Payload"])
    async with relying_app(registry, public_origin=ORIGIN) as (client, _):
        response = await client.get("/v1/items?q=%3F%3E", headers=headers)
    assert refused(response) == (401, "signed_payload_invalid")


async def test_signature_must_be_the_members(registry, member):
    headers = member.headers(aud=ORIGIN, method="GET", path="/v1/items")
    other = Member(team_id=TEAM_ID).headers(
        aud=ORIGIN, method="GET", path="/v1/items", timestamp=headers["X-AWEB-Timestamp"]
    )
    headers["Authorization"] = f"DIDKey {member.did_key} {other['Authorization'].split()[2]}"
    async with relying_app(registry, public_origin=ORIGIN) as (client, _):
        response = await client.get("/v1/items", headers=headers)
    assert refused(response) == (401, "signature_invalid")


async def test_certificate_must_name_the_signer(registry, member):
    impostor = Member(
        team_id=TEAM_ID, team_key=member.team_key, certificate_id="cert-2", alias="bob"
    )
    await registry.add_certificate(impostor.certificate(), team_key=impostor.team_key)
    headers = impostor.headers(
        aud=ORIGIN, method="GET", path="/v1/items", cert=member.certificate()
    )
    async with relying_app(registry, public_origin=ORIGIN) as (client, _):
        assert refused(await client.get("/v1/items", headers=headers)) == (
            401,
            "certificate_member_key_mismatch",
        )
        neighbour = impostor.headers(aud=ORIGIN, method="GET", path="/v1/items")
        assert (await client.get("/v1/items", headers=neighbour)).status_code == 200


@pytest.mark.parametrize("field", ["team_id", "certificate_id", "member_did_key", "alias"])
async def test_certificate_requires_its_identifying_fields(registry, member, field):
    cert = member.certificate()
    cert.pop(field)
    async with relying_app(registry, public_origin=ORIGIN) as (client, _):
        response = await client.get(
            "/v1/items",
            headers=member.headers(aud=ORIGIN, method="GET", path="/v1/items", cert=cert),
        )
    assert refused(response) == (401, "certificate_invalid_field")


@pytest.mark.parametrize(
    "header", ["not base64!", base64.b64encode(b"[]").decode(), base64.b64encode(b"{").decode()]
)
async def test_malformed_certificate_is_refused(registry, member, header):
    headers = member.headers(aud=ORIGIN, method="GET", path="/v1/items")
    headers["X-AWID-Team-Certificate"] = header
    async with relying_app(registry, public_origin=ORIGIN) as (client, _):
        assert refused(await client.get("/v1/items", headers=headers)) == (
            401,
            "certificate_malformed",
        )


async def test_certificate_signature_must_be_the_current_team_key(registry, member):
    altered = member.certificate()
    altered["alias"] = "mallory"
    forged = Member(
        team_id=TEAM_ID, member_key=member.member_key
    )  # signed by a key that is not the team's
    async with relying_app(registry, public_origin=ORIGIN) as (client, _):
        for cert in (altered, forged.certificate()):
            headers = member.headers(aud=ORIGIN, method="GET", path="/v1/items", cert=cert)
            assert refused(await client.get("/v1/items", headers=headers)) == (
                401,
                "certificate_bad_signature",
            )


async def test_team_key_rotation_invalidates_old_certificates(registry, member):
    # unreachable-state: operator-corrupted registry key has no controller act; old certificates must refuse.
    await registry.rotate_team_key(TEAM_ID, did_key(SigningKey.generate()))
    async with relying_app(registry, public_origin=ORIGIN) as (client, _):
        response = await client.get(
            "/v1/items", headers=member.headers(aud=ORIGIN, method="GET", path="/v1/items")
        )
    assert refused(response) == (401, "certificate_bad_signature")


async def test_revoked_certificate_is_refused_once_the_cache_expires(registry, member):
    async with relying_app(registry, public_origin=ORIGIN) as (client, cache):
        headers = member.headers(aud=ORIGIN, method="GET", path="/v1/items")
        assert (await client.get("/v1/items", headers=headers)).status_code == 200
        await registry.revoke("cert-1")
        cache._certificate_cache.clear()
        assert refused(await client.get("/v1/items", headers=headers)) == (
            401,
            "certificate_revoked",
        )


async def test_mounted_app_verifies_the_external_path(registry, member):
    async with relying_app(registry, public_origin=ORIGIN, root_path="/mounted") as (client, _):
        external = member.headers(aud=ORIGIN, method="GET", path="/mounted/v1/items")
        assert (await client.get("/mounted/v1/items", headers=external)).status_code == 200
        internal = member.headers(aud=ORIGIN, method="GET", path="/v1/items")
        assert refused(await client.get("/mounted/v1/items", headers=internal)) == (
            401,
            "signed_payload_invalid",
        )


async def test_raw_percent_encoding_is_what_is_signed(registry, member):
    async with relying_app(registry, public_origin=ORIGIN) as (client, _):
        raw = member.headers(aud=ORIGIN, method="GET", path="/v1/items/a%2Fb")
        assert (await client.get("/v1/items/a%2Fb", headers=raw)).status_code == 200
        decoded = member.headers(aud=ORIGIN, method="GET", path="/v1/items/a/b")
        assert refused(await client.get("/v1/items/a%2Fb", headers=decoded)) == (
            401,
            "signed_payload_invalid",
        )


@pytest.mark.parametrize(
    "raw_path,query_string",
    [
        ("/v1/caf\u00e9".encode(), b""),
        (b"/v1/items", "q=caf\u00e9".encode()),
    ],
)
async def test_non_ascii_request_target_is_a_client_error(registry, member, raw_path, query_string):
    from awid_service.testing import REGISTRY_URL
    from fastapi import HTTPException
    from starlette.requests import Request

    from aweb_naapp.runtime.team_auth import AWIDTeamCache, authenticate_request

    headers = member.headers(aud=ORIGIN, method="GET", path="/v1/items")
    scope = {
        "type": "http",
        "method": "GET",
        "path": raw_path.decode(),
        "raw_path": raw_path,
        "query_string": query_string,
        "root_path": "",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
    }

    async def receive():
        return {"type": "http.request", "body": b""}

    cache = AWIDTeamCache(registry_url=REGISTRY_URL, ttl_seconds=60, transport=registry.transport)
    identity = RegistryClient(REGISTRY_URL, transport=registry.transport)
    with pytest.raises(HTTPException) as caught:
        await authenticate_request(
            Request(scope, receive),
            public_origin=ORIGIN,
            team_cache=cache,
            identity_registry=identity,
        )
    assert (caught.value.status_code, caught.value.detail["code"]) == (
        400,
        "request_target_not_ascii",
    )


@pytest.mark.parametrize(
    ("content_length", "expected_reads"), [(None, 5), ("4097", 0), ("1024", 5)]
)
async def test_a_body_over_the_bound_is_refused_before_its_signature_is_checked(
    registry, member, content_length, expected_reads
):
    from awid_service.testing import REGISTRY_URL
    from fastapi import HTTPException
    from starlette.requests import Request

    from aweb_naapp.runtime.team_auth import AWIDTeamCache, authenticate_request

    # Correctly shaped headers, signed over a different body.
    headers = member.headers(aud=ORIGIN, method="POST", path="/v1/items", body=b"{}")
    if content_length is not None:
        headers["Content-Length"] = content_length
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/v1/items",
        "raw_path": b"/v1/items",
        "query_string": b"",
        "root_path": "",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
    }
    sent = 0

    async def receive():
        nonlocal sent
        sent += 1
        return {"type": "http.request", "body": b" " * 1024, "more_body": sent < 64}

    cache = AWIDTeamCache(registry_url=REGISTRY_URL, ttl_seconds=60, transport=registry.transport)
    identity = RegistryClient(REGISTRY_URL, transport=registry.transport)
    with pytest.raises(HTTPException) as caught:
        await authenticate_request(
            Request(scope, receive),
            public_origin=ORIGIN,
            team_cache=cache,
            identity_registry=identity,
            max_body_bytes=4096,
        )
    assert (caught.value.status_code, caught.value.detail["code"]) == (413, "request_too_large")
    assert sent == expected_reads


async def test_a_signed_body_above_16_mib_can_use_the_app_bound(registry, member):
    from awid_service.testing import REGISTRY_URL
    from starlette.requests import Request

    from aweb_naapp.runtime.settings import NaappSettings
    from aweb_naapp.runtime.team_auth import AWIDTeamCache, authenticate_request

    body = b"x" * ((16 << 20) + 1)
    settings = NaappSettings(
        database_url="postgresql://localhost/unused",
        public_origin=ORIGIN,
        app_id="example",
        awid_registry_url="https://registry.example.test",
        team_auth_max_request_bytes=len(body),
    )
    path = "/v1/items"
    headers = member.headers(aud=ORIGIN, method="POST", path=path, body=body)
    headers["Content-Length"] = str(len(body))
    scope = {
        "type": "http",
        "method": "POST",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
    }

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    request = Request(scope, receive)
    cache = AWIDTeamCache(registry_url=REGISTRY_URL, ttl_seconds=60, transport=registry.transport)
    identity = RegistryClient(REGISTRY_URL, transport=registry.transport)
    principal = await authenticate_request(
        request,
        public_origin=settings.public_origin,
        team_cache=cache,
        identity_registry=identity,
        max_body_bytes=settings.team_auth_max_request_bytes,
    )
    assert principal.did_key == member.did_key
    assert await request.body() == body


def test_a_caller_must_name_the_identity_registry() -> None:
    # Without one, every enrolled member's call would read as a registry
    # outage; a direct caller that forgets it fails here, at its call site.
    from aweb_naapp.runtime.team_auth import authenticate_request

    with pytest.raises(TypeError, match="identity_registry"):
        authenticate_request(None, public_origin=ORIGIN, team_cache=None)
