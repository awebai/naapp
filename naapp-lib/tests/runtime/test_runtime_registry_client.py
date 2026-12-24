"""Runtime-owned SDK lifecycle and read authority on real AWID/PostgreSQL."""

from __future__ import annotations

from dataclasses import replace

import pytest
from awid.identity_observation import IdentityKind, IdentityObservationRefused
from awid.registry import RegistryClient
from awid_service.testing import REGISTRY_URL, SERVICE_TOKEN
from fastapi import FastAPI

from aweb_naapp.manifest import canonical_bytes
from aweb_naapp.runtime.app import NaappRuntime
from aweb_naapp.runtime.team_auth import Principal
from tests.runtime.conftest import relying_app
from tests.runtime.test_awid_member_credentials import TEAM_ID, aw_files, private_team
from tests.runtime.test_served_manifest import ExampleSettings, _v2_template

pytest_plugins = ("tests.runtime.test_human_member",)


async def make_runtime(
    tmp_path, test_db_factory, registry, *, credentials=None, token=SERVICE_TOKEN, verifier=None
):
    database = await test_db_factory.create_db(suffix="runtime_registry", schema="app")
    manifest = tmp_path / "manifest.json"
    manifest.write_bytes(canonical_bytes(_v2_template()))
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    settings = ExampleSettings(
        _env_file=None,
        database_url=database.config.get_dsn(),
        db_schema=database.config.schema_name,
        awid_registry_url=REGISTRY_URL,
        awid_service_token=token,
        awid_member_credentials=credentials or {},
    )
    return NaappRuntime(
        settings,
        module_name="example",
        migrations_path=migrations,
        manifest_path=manifest,
        awid_transport=registry.transport,
        awid_domain_verifier=verifier,
    )


@pytest.mark.parametrize("profile", ["service_token", "member_files"])
async def test_one_ready_sdk_client_reads_private_team_fresh_and_closes(
    tmp_path, test_db_factory, registry, profile
):
    caller, member = await private_team(registry)
    credentials = (
        {TEAM_ID: aw_files(tmp_path / "service-member", member)}
        if profile == "member_files"
        else {}
    )
    runtime = await make_runtime(
        tmp_path,
        test_db_factory,
        registry,
        credentials=credentials,
        token=None if profile == "member_files" else SERVICE_TOKEN,
    )
    with pytest.raises(RuntimeError, match="not initialized"):
        runtime.registry_client()
    app = FastAPI()
    async with runtime.lifespan(app):
        client = runtime.registry_client()
        assert type(client) is RegistryClient
        assert runtime.registry_client() is client
        assert client._domain_verifier is None
        team = await client.get_team("example.com", "backend")
        assert team is not None and team.name == "backend"
        assert caller.certificate_id not in await client.get_team_revocations(
            "example.com", "backend"
        )
        await registry.revoke(caller.certificate_id)
        assert caller.certificate_id in await client.get_team_revocations("example.com", "backend")
    assert client._http_client.is_closed
    assert runtime.connected_db() is None
    with pytest.raises(RuntimeError, match="not initialized"):
        runtime.registry_client()


async def test_later_app_startup_failure_closes_ready_client_and_database(
    tmp_path, test_db_factory, registry
):
    await private_team(registry)
    runtime = await make_runtime(tmp_path, test_db_factory, registry)
    client = None
    with pytest.raises(RuntimeError, match="later app startup failed"):
        async with runtime.lifespan(FastAPI()):
            client = runtime.registry_client()
            assert await client.get_team("example.com", "backend") is not None
            raise RuntimeError("later app startup failed")
    assert client is not None and client._http_client.is_closed
    assert runtime.connected_db() is None
    with pytest.raises(RuntimeError, match="not initialized"):
        runtime.registry_client()


async def test_library_verifier_and_owned_plain_sdk_preserve_real_h2_admission(
    tmp_path, test_db_factory, registry, human
):
    from tests.runtime.test_human_member import TEAM

    member, identity, caller_client, _, _ = human
    verifier = caller_client._domain_verifier
    runtime = await make_runtime(tmp_path, test_db_factory, registry, verifier=verifier)
    # Team authentication reads the app's team-key pins, so it runs in the lifespan.
    async with runtime.lifespan(FastAPI()):
        # The caller-owned client is used when the caller injects it.
        before = await runtime.check_human_member(
            TEAM, principal=identity, certificate=member.certificate(), identity_client=caller_client
        )
        owned = runtime.registry_client()
        assert owned is not caller_client and owned._domain_verifier is verifier
        current = await runtime.check_human_member(
            TEAM, principal=identity, certificate=member.certificate()
        )
        assert current.principal == before.principal == identity
        assert current.did_key == before.did_key == member.did_key
    assert owned._http_client.is_closed and not caller_client._http_client.is_closed


async def test_runtime_observes_the_signed_callers_registered_kind(
    tmp_path, test_db_factory, registry, human
):
    member, identity, caller_client, _, _ = human
    runtime = await make_runtime(
        tmp_path, test_db_factory, registry, verifier=caller_client._domain_verifier
    )
    origin = "https://app.example.com"

    async def report_kind(request, principal):
        observed = await runtime.identity_kind(principal)
        return {"kind": observed.kind, "did_aw": observed.did_aw, "did_key": observed.did_key}

    async with (
        runtime.lifespan(FastAPI()),
        relying_app(
            registry,
            public_origin=origin,
            identity_registry=runtime.registry_client(),
            on_principal=report_kind,
        ) as (client, _),
    ):
        response = await client.get(
            "/who", headers=member.headers(aud=origin, method="GET", path="/who")
        )

    assert response.status_code == 200, response.text
    assert response.json() == {"kind": "human", "did_aw": identity, "did_key": member.did_key}


async def test_runtime_identity_kind_preserves_cached_evidence_and_refuses_crossed_binding(
    tmp_path, test_db_factory, registry, aged_human
):
    member, identity, cached, _ = aged_human
    runtime = await make_runtime(tmp_path, test_db_factory, registry)
    principal = Principal(
        team_id=member.team_id,
        did_key=member.did_key,
        did_aw=identity,
        address=None,
        alias=member.alias,
        certificate_id=member.certificate_id,
        team_did_key=member.team_did_key,
    )
    observed = await runtime.identity_kind(principal, identity_client=cached)
    assert observed.kind is IdentityKind.HUMAN
    assert observed.evidence_age_seconds == 59

    local = await runtime.identity_kind(replace(principal, did_aw=None), identity_client=cached)
    assert local.kind is IdentityKind.UNKNOWN and local.result["human_id"] is None

    with pytest.raises(IdentityObservationRefused) as refused:
        await runtime.identity_kind(
            replace(principal, did_key=member.team_did_key), identity_client=cached
        )
    assert refused.value.code == "identity_binding_mismatch"
