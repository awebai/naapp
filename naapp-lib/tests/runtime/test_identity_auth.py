"""Identity-only requests signed against the real AWID fixture."""

import base64
import hashlib
from contextlib import aclosing
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Annotated

import httpx
import pytest
from aweb_naapp_testing import Member, did_key, utc_timestamp
from awid.registry import RegistryClient
from awid.signing import canonical_json_bytes, sign_message
from awid_service.testing import REGISTRY_URL
from fastapi import Depends, FastAPI, Request
from nacl.signing import SigningKey

from aweb_naapp.manifest import canonical_bytes, load_manifest
from aweb_naapp.runtime.app import NaappRuntime, mount_manifest_routes
from aweb_naapp.runtime.team_auth import IdentityPrincipal, Principal, authenticate_identity_request
from tests.runtime.test_served_manifest import ExampleSettings

ORIGIN = "https://app.example.com"
PATH = "/identity?view=invite"
BODY = b'{"intent":"invite"}'


def identity_headers(key, stable_id, *, include_claim=True):
    timestamp = utc_timestamp(datetime.now(UTC))
    payload = {
        "v": 2,
        "aud": ORIGIN,
        "method": "POST",
        "path": PATH,
        "timestamp": timestamp,
        "body_sha256": hashlib.sha256(BODY).hexdigest(),
    }
    if include_claim:
        payload["did_aw"] = stable_id
    canonical = canonical_json_bytes(payload)
    return {
        "Authorization": f"DIDKey {did_key(key)} {sign_message(bytes(key), canonical)}",
        "X-AWEB-Timestamp": timestamp,
        "X-AWEB-DID-AW": stable_id,
        "X-AWEB-Signed-Payload": base64.urlsafe_b64encode(canonical).rstrip(b"=").decode(),
    }


@pytest.fixture
async def app_client(registry):
    async with aclosing(RegistryClient(REGISTRY_URL, transport=registry.transport)) as awid:
        app = FastAPI()

        @app.post("/identity")
        async def identify(request: Request):
            principal = await authenticate_identity_request(
                request, public_origin=ORIGIN, identity_registry=awid,
            )
            return asdict(principal)

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as client:
            yield client


@pytest.mark.parametrize("stable", [True, False])
async def test_identity_only_request_returns_just_the_verified_identity(registry, app_client, stable):
    key = SigningKey.generate()
    identity = await registry.register_did(key) if stable else ""
    response = await app_client.post(PATH, content=BODY, headers=identity_headers(key, identity))
    assert response.status_code == 200, response.text
    assert response.json() == {"did_key": did_key(key), "did_aw": identity or None}


@pytest.mark.parametrize("header", [
    "X-AWID-Team-Certificate",
    "X-AWEB-Grant-ID",
    "X-AWID-ID-Chain",
    "X-AWEB-Principal-Attestation",
    "X-AWEB-Parent-Authorization",
    "X-AWEB-Parent-Signed-Payload",
    "X-AWEB-App-Key-ID",
    "X-AWEB-Team-ID",
])
async def test_identity_only_refuses_a_mixed_credential(registry, app_client, header):
    member = Member(team_id="backend:example.com")
    identity = await registry.register_did(member.member_key)
    headers = identity_headers(member.member_key, identity)
    headers[header] = (
        member.headers(aud=ORIGIN, method="POST", path=PATH, body=BODY)[header]
        if header == "X-AWID-Team-Certificate" else "fixture-credential"
    )
    response = await app_client.post(PATH, content=BODY, headers=headers)
    assert response.status_code == 401, response.text
    assert response.json()["detail"]["code"] == "identity_credential_mixed"


async def test_identity_only_requires_the_current_registry_key(registry, app_client):
    current = SigningKey.generate()
    replacement = SigningKey.generate()
    identity = await registry.register_did(current)
    assert (await app_client.post(PATH, content=BODY, headers=identity_headers(current, identity))).status_code == 200
    async with aclosing(RegistryClient(REGISTRY_URL, transport=registry.transport)) as awid:
        await awid.rotate_key(identity, did_key(replacement), bytes(current), bytes(replacement))
    refused = await app_client.post(PATH, content=BODY, headers=identity_headers(current, identity))
    assert (refused.status_code, refused.json()["detail"]["code"]) == (401, "did_aw_key_mismatch")
    accepted = await app_client.post(PATH, content=BODY, headers=identity_headers(replacement, identity))
    assert accepted.status_code == 200 and accepted.json()["did_aw"] == identity


@pytest.mark.parametrize("change", ["missing-envelope", "missing-claim", "header", "body", "query"])
async def test_identity_only_binds_the_v2_claim_and_request(registry, app_client, change):
    key = SigningKey.generate()
    identity = await registry.register_did(key)
    headers = identity_headers(key, identity, include_claim=change != "missing-claim")
    if change == "missing-envelope":
        headers.pop("X-AWEB-Signed-Payload")
    if change == "header":
        headers["X-AWEB-DID-AW"] = ""
    response = await app_client.post(
        "/identity?view=other" if change == "query" else PATH,
        content=b'{}' if change == "body" else BODY,
        headers=headers,
    )
    assert response.status_code == 401, response.text


async def test_runtime_serves_v4_and_keeps_identity_and_team_routes_separate(
    tmp_path, registry, test_db_factory
):
    member = Member(team_id="backend:example.com")
    await registry.add_team(member.team_id, member.team_did_key)
    await registry.add_certificate(member.certificate(), team_key=member.team_key)
    signer = SigningKey.generate()
    identity = await registry.register_did(signer)
    db = await test_db_factory.create_db(suffix="identity_runtime", schema="app")
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_bytes(canonical_bytes({
        "manifest_version": 4,
        "app": {"id": "fixture", "version": "1.0.0", "origin": ORIGIN},
        "tools": [
            {"name": "invite", "method": "POST", "path": "/identity", "auth": "identity", "mutation": True},
            {"name": "team", "method": "POST", "path": "/team", "scopes": ["team.read"]},
        ],
    }))
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    runtime = NaappRuntime(
        ExampleSettings(
            _env_file=None, app_id="fixture", public_origin=ORIGIN, database_url=db.config.get_dsn(),
            db_schema=db.config.schema_name, awid_registry_url=REGISTRY_URL,
        ),
        module_name="example",
        migrations_path=migrations,
        manifest_path=manifest_path,
        awid_transport=registry.transport,
    )
    app = FastAPI()
    mount_manifest_routes(app, runtime=runtime)

    @app.post("/identity")
    async def identify(principal: Annotated[IdentityPrincipal, Depends(runtime.identity_principal)]):
        return {"did_aw": principal.did_aw}

    @app.post("/team")
    async def team(principal: Annotated[Principal, Depends(runtime.principal)]):
        return {"team_id": principal.team_id}

    async with (
        runtime.lifespan(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as client,
    ):
        catalog = (await client.get("/.well-known/aweb-app-versions.json")).json()
        assert [variant["manifest_version"] for variant in catalog["variants"]] == [2, 3, 4]
        for variant in catalog["variants"]:
            response = await client.get(variant["url"])
            assert response.status_code == 200
            assert variant["digest"] == "sha256:" + hashlib.sha256(response.content).hexdigest()
            tools = load_manifest(response.content).tools_by_name()
            assert ("invite" in tools) == (variant["manifest_version"] == 4)
            assert "team" in tools

        signed = identity_headers(signer, identity)
        accepted = await client.post(PATH, content=BODY, headers=signed)
        assert accepted.status_code == 200 and accepted.json() == {"did_aw": identity}
        assert (await client.post("/team", content=BODY, headers=signed)).json()["detail"]["code"] == "certificate_missing"

        team_signature = member.headers(aud=ORIGIN, method="POST", path="/team", body=BODY)
        accepted_team = await client.post("/team", content=BODY, headers=team_signature)
        assert accepted_team.status_code == 200, accepted_team.text
        assert accepted_team.json() == {"team_id": member.team_id}
        assert (await client.post(PATH, content=BODY, headers=team_signature)).json()["detail"]["code"] == "identity_credential_mixed"

    mismatched = FastAPI()
    mismatched.add_api_route("/team", identify, methods=["POST"])
    with pytest.raises(RuntimeError, match="wrong authentication mode"):
        runtime.check_authorized_routes(mismatched)
