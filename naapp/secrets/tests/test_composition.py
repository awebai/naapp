"""The production constructor starts both origins on a fresh real database."""

import asyncio
import json
import secrets
from contextlib import AsyncExitStack, asynccontextmanager
from ipaddress import ip_address, ip_network

import httpx
import pytest
from aweb_naapp.egress import DnsResolver, EgressRefused, InternalDestinations
from aweb_naapp.key_file import KeyFileError
from aweb_naapp_testing.smtp import SmtpServer
from awid.did import did_from_public_key
from awid.standing_clock import KERNEL_CLOCK_CEILING, QualifiedClock, kernel_clock_evidence
from nacl.signing import SigningKey

from aweb_secrets.composition import create_service
from aweb_secrets.config import ServiceSettings
from aweb_secrets.custody import Custody, LocalKeyFileProvider, encode_value
from aweb_secrets.deployment import DeploymentSettings, create_app, create_deployment
from tests.custody.test_key_file import key_init
from tests.test_app import API, CONSOLE, _settings


async def test_failed_kms_health_keeps_the_selected_custody_mode(
    test_db_factory, registry, tmp_path, monkeypatch
):
    """Real SDK failure at an owned endpoint; this is not an AWS KMS proof."""
    import boto3

    attempts = 0

    async def unavailable(reader, writer):
        nonlocal attempts
        try:
            headers = await reader.readuntil(b"\r\n\r\n")
            length = next(
                int(line.split(b":", 1)[1])
                for line in headers.split(b"\r\n")
                if line.lower().startswith(b"content-length:")
            )
            await reader.readexactly(length)
            attempts += 1
            writer.write(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(unavailable, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    monkeypatch.setenv("AWS_ENDPOINT_URL_KMS", f"http://127.0.0.1:{port}")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", secrets.token_hex(16))
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", secrets.token_hex(32))
    monkeypatch.setenv("AWS_SESSION_TOKEN", secrets.token_hex(32))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-aws-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-aws-credentials"))
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    # Use the test's synthetic environment, never a previously cached session.
    monkeypatch.setattr(boto3, "DEFAULT_SESSION", None)
    try:
        database = await test_db_factory.create_db(suffix="secrets_kms_mode")
        ledger = await test_db_factory.create_db(suffix="secrets_kms_mode_ledger")
        with SmtpServer(tmp_path / "smtp", password=secrets.token_urlsafe(32)) as smtp:
            configured = settings(database, tmp_path, smtp, ledger).model_copy(
                update={
                    "custody_key_file": None,
                    "kms_key_id": "alias/lab-d2",
                    "kms_region": "us-east-1",
                }
            )
            service = create_service(configured, awid_transport=registry.transport)
            async with service.api_app.router.lifespan_context(service.api_app):
                async with httpx.AsyncClient(transport=httpx.ASGITransport(service)) as client:
                    for origin in (API, CONSOLE):
                        for path in ("/health", "/ready", "/live"):
                            response = await client.get(origin + path)
                            assert response.status_code == (200 if path == "/live" else 503)
                            assert response.json()["labels"]["custody_mode"] == "kms"
                            if path != "/live":
                                assert response.json()["checks"]["kms"] == "error"
                    assert attempts > 0
    finally:
        server.close()
        await server.wait_closed()


def settings(database, directory, smtp, ledger):
    paths = {}
    for name in (
        "custody_key_file",
        "secret_request_key_file",
        "secret_params_key_file",
        "response_key_file",
        "runner_service_key_file",
    ):
        path = directory / name
        path.write_text(secrets.token_hex(32), encoding="ascii")
        path.chmod(0o600)
        paths[name] = path
    password = directory / "smtp-password"
    password.write_text(smtp.password, encoding="utf-8")
    password.chmod(0o600)
    return ServiceSettings(
        _env_file=None,
        **_settings(database.config.get_dsn(), directory / "app-keys").model_dump(),
        **paths,
        email_smtp_host="localhost",
        email_smtp_port=smtp.port,
        email_username=smtp.username,
        email_password_file=password,
        email_from="noreply@secrets.test",
        email_ca_file=smtp.ca_file,
        custody_ledger_database_url=ledger.config.get_dsn(),
        max_backup_age_seconds=30 * 86400,
    )


async def test_production_startup_prepares_every_store_before_serving_and_cleans_up(
    test_db_factory, registry, tmp_path, monkeypatch
):
    monkeypatch.setenv("APP_ENV", "production")
    database = await test_db_factory.create_db(suffix="secrets_production_root")
    ledger = await test_db_factory.create_db(suffix="secrets_production_root_ledger")
    with SmtpServer(tmp_path / "smtp", password=secrets.token_urlsafe(32)) as smtp:
        service = create_service(
            settings(database, tmp_path, smtp, ledger), awid_transport=registry.transport
        )
        for _ in range(2):
            async with service.api_app.router.lifespan_context(service.api_app):
                db = service.runtime.db()
                for table in (
                    "approvals",
                    "passkey_approvers",
                    "console_sessions",
                    "credential_authorizations",
                    "credential_contact_candidates",
                    "credential_narrowing_authority",
                    "change_sets",
                    "job_definitions",
                    "runners",
                    "use_contexts",
                    "run_contexts",
                ):
                    assert await db.fetch_value("SELECT to_regclass($1) IS NOT NULL", table), table
                assert await db.fetch_value("SELECT count(*) FROM installation_fences") == 0
                async with httpx.AsyncClient(transport=httpx.ASGITransport(service)) as client:
                    assert (await client.get(CONSOLE + "/enrolment")).status_code == 200
                    assert (await client.get(CONSOLE + "/contact-proof")).status_code == 200
                    assert (await client.get(API + "/enrolment")).status_code == 404
                    assert (await client.get(API + "/v1/secrets")).status_code == 401
                    home = await client.get(CONSOLE + "/")
                    assert home.status_code == 303 and home.headers["location"] == "/login"
                    for origin in (API, CONSOLE):
                        for path in ("/health", "/ready", "/live"):
                            response = await client.get(origin + path)
                            assert response.status_code == 200
                            assert response.json()["labels"]["custody_mode"] == "local_key_file"
                            if path != "/live":
                                assert response.json()["checks"]["kms"] == "ok"
            assert service.runtime.connected_db() is None
            async with httpx.AsyncClient(transport=httpx.ASGITransport(service)) as client:
                assert (await client.get(CONSOLE + "/enrolment")).status_code == 404


async def test_shipped_secrets_factory_uses_the_kernel_standing_clock(
    test_db_factory, tmp_path, monkeypatch
):
    database = await test_db_factory.create_db(suffix="secrets_standing_factory")
    ledger = await test_db_factory.create_db(suffix="secrets_standing_factory_ledger")
    with SmtpServer(tmp_path / "smtp") as smtp:
        configured = settings(database, tmp_path, smtp, ledger)
        required = (
            "database_url", "db_schema", "custody_ledger_database_url", "max_backup_age_seconds",
            "public_origin", "console_origin", "app_id", "awid_registry_url", "app_key_files",
            "custody_key_file", "secret_request_key_file", "secret_params_key_file",
            "response_key_file", "runner_service_key_file", "email_smtp_host", "email_smtp_port",
            "email_username", "email_password_file", "email_from", "email_ca_file",
        )
        for name, value in configured.model_dump(mode="json", include=set(required)).items():
            monkeypatch.setenv(f"SECRETS_{name.upper()}", json.dumps(value) if isinstance(value, dict) else str(value))
        pin = did_from_public_key(bytes(SigningKey.generate().verify_key))
        monkeypatch.setenv("AWEB_MEMBER_STANDING", "true")
        monkeypatch.setenv("AWEB_STANDING_KEY_PINS", json.dumps({configured.awid_registry_url: pin}))

        standing = create_app().runtime.member_standing()
        assert standing is not None
        assert isinstance(standing.clock, QualifiedClock)
        assert standing.clock._evidence is kernel_clock_evidence
        assert standing.clock._ceiling == KERNEL_CLOCK_CEILING


async def test_production_startup_requires_the_explicit_custody_key(
    test_db_factory, registry, tmp_path, monkeypatch
):
    monkeypatch.setenv("APP_ENV", "production")
    database = await test_db_factory.create_db(suffix="secrets_production_missing_key")
    ledger = await test_db_factory.create_db(suffix="secrets_production_missing_key_ledger")
    with SmtpServer(tmp_path / "smtp", password=secrets.token_urlsafe(32)) as smtp:
        configured = DeploymentSettings.model_validate(
            settings(database, tmp_path, smtp, ledger).model_dump()
        )
        key_file = configured.custody_key_file
        assert key_file is not None
        key_file.unlink()
        with pytest.raises(KeyFileError):
            create_deployment(configured, awid_transport=registry.transport)
        assert not key_file.exists()

        result = key_init(key_file)
        assert result.returncode == 0
        service = create_deployment(configured, awid_transport=registry.transport)
        async with service.api_app.router.lifespan_context(service.api_app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(service)) as client:
                response = await client.get(API + "/ready")
                assert response.status_code == 200
                assert response.json()["labels"]["custody_mode"] == "local_key_file"


async def test_restarted_service_requires_the_key_for_its_retained_ciphertext(
    test_db_factory, registry, tmp_path
):
    database = await test_db_factory.create_db(suffix="secrets_replaced_custody_key")
    ledger = await test_db_factory.create_db(suffix="secrets_replaced_custody_key_ledger")
    with SmtpServer(tmp_path / "smtp", password=secrets.token_urlsafe(32)) as smtp:
        configured = settings(database, tmp_path, smtp, ledger)
        key_file = configured.custody_key_file
        assert key_file is not None
        original_key = key_file.read_bytes()
        value = encode_value("bearer", {"value": secrets.token_urlsafe(32)})
        retained = None
        for phase in ("original", "replacement", "restored"):
            if phase == "replacement":
                key_file.write_text(secrets.token_hex(32), encoding="ascii")
            elif phase == "restored":
                key_file.write_bytes(original_key)
            service = create_service(configured, awid_transport=registry.transport)
            async with service.api_app.router.lifespan_context(service.api_app):
                db = service.runtime.db()
                custody = Custody(LocalKeyFileProvider(key_file), db)
                if phase == "original":
                    async with db.transaction() as tx:
                        context = await custody.stage_backend_credential(
                            tx, installation_id="installation-1", team_id="team-1", value=value
                        )
                    retained = await db.fetch_all("SELECT * FROM sealed_versions")
                    assert retained
                async with httpx.AsyncClient(transport=httpx.ASGITransport(service)) as client:
                    for origin in (API, CONSOLE):
                        assert (await client.get(origin + "/live")).status_code == 200
                        for path in ("/ready", "/health"):
                            response = await client.get(origin + path)
                            assert response.status_code == (503 if phase == "replacement" else 200)
                            assert response.json()["checks"]["kms"] == (
                                "error" if phase == "replacement" else "ok"
                            )
                            assert "local:" not in response.text
                if await db.fetch_all("SELECT * FROM sealed_versions") != retained:
                    raise AssertionError("restart/readiness changed retained ciphertext")
                if phase == "restored":
                    opened = await custody.backend_credential_preview.open(context)
                    if opened.plaintext.reveal() != value:
                        raise AssertionError("restoring original custody key did not recover value")
            assert service.runtime.connected_db() is None


async def test_request_response_and_runner_keys_require_independent_material(
    test_db_factory, registry, tmp_path
):
    database = await test_db_factory.create_db(suffix="secrets_production_reused_key")
    ledger = await test_db_factory.create_db(suffix="secrets_production_reused_key_ledger")
    with SmtpServer(tmp_path / "smtp", password=secrets.token_urlsafe(32)) as smtp:
        configured = settings(database, tmp_path, smtp, ledger)
        # Different file paths must not conceal reuse of the same key material.
        configured.response_key_file.write_bytes(configured.secret_request_key_file.read_bytes())
        with pytest.raises(ValueError, match="independent"):
            create_service(configured, awid_transport=registry.transport)


async def test_default_hook_guard_adds_deployment_denials_without_broker_network_options(
    test_db_factory, registry, tmp_path
):
    database = await test_db_factory.create_db(suffix="secrets_default_hook_guard")
    ledger = await test_db_factory.create_db(suffix="secrets_default_hook_guard_ledger")
    with SmtpServer(tmp_path / "smtp") as smtp:
        configured = settings(database, tmp_path, smtp, ledger).model_copy(
            update={
                "egress_denied_networks": (ip_network("8.8.8.8/32"),),
                "internal_destinations": InternalDestinations.ALLOWED,
                "egress_ca_file": smtp.ca_file,
            }
        )
        service = create_service(configured, awid_transport=registry.transport)
        transport = service.runtime._hooks.transport
        assert transport is not None
        guard = transport._egress
        assert guard.addresses.internal_destinations is InternalDestinations.DISABLED
        assert isinstance(guard.resolver, DnsResolver)
        assert guard.ca_file is None
        # One guard for hook deliveries and team-server reads, one agent.
        assert guard.user_agent == "aweb-naapp"
        guard.addresses.check([ip_address("8.8.4.4")])
        for address in ("8.8.8.8", "127.0.0.1", "169.254.169.254", "::ffff:169.254.169.254"):
            with pytest.raises(EgressRefused) as refused:
                guard.addresses.check([ip_address(address)])
            assert refused.value.code == "destination_address_denied"


async def test_the_production_root_rotates_custody_to_the_new_key(
    test_db_factory, registry, tmp_path, monkeypatch
):
    """aweb-acyp's rotation cell through the production root: with the previous
    key configured the service rewraps every value and stays ready; then a
    restart with only the old key is not ready and the new key serves."""
    from aweb_secrets.custody import Custody, LocalKeyFileProvider
    from tests.custody.conftest import initial_record, value_bytes

    monkeypatch.setenv("APP_ENV", "production")
    database = await test_db_factory.create_db(suffix="secrets_rotation_root")
    ledger = await test_db_factory.create_db(suffix="secrets_rotation_root_ledger")
    with SmtpServer(tmp_path / "smtp", password=secrets.token_urlsafe(32)) as smtp:
        old = settings(database, tmp_path, smtp, ledger)
        service = create_service(old, awid_transport=registry.transport)
        async with service.api_app.router.lifespan_context(service.api_app):
            db = service.runtime.db()
            async with db.transaction() as tx:
                await Custody(LocalKeyFileProvider(old.custody_key_file), db).sealer.ingest(
                    tx,
                    installation_id="installation-1",
                    team_id="team-1",
                    secret_id="sec_rotate01",
                    value=value_bytes(b"rotated"),
                    initial=initial_record("sec_rotate01"),
                )

        new_key = tmp_path / "new-custody-key"
        new_key.write_text(secrets.token_hex(32), encoding="ascii")
        new_key.chmod(0o600)
        new = LocalKeyFileProvider(new_key)
        rotating = old.model_copy(
            update={
                "custody_key_file": new_key,
                "previous_custody_key_file": old.custody_key_file,
                "sweep_interval_seconds": 1,
            }
        )

        async def ready(configured) -> int:
            service = create_service(configured, awid_transport=registry.transport)
            async with service.api_app.router.lifespan_context(service.api_app):
                db = service.runtime.db()
                async with asyncio.timeout(15):
                    while configured is rotating and await db.fetch_value(
                        "SELECT count(*) FROM {{tables.sealed_versions}} WHERE key_id <> $1",
                        new.key_id,
                    ):
                        await asyncio.sleep(0.05)
                async with httpx.AsyncClient(transport=httpx.ASGITransport(service)) as client:
                    return (await client.get(API + "/ready")).status_code

        assert await ready(rotating) == 200
        assert await ready(old) == 503
        assert await ready(old.model_copy(update={"custody_key_file": new_key})) == 200


async def test_the_production_root_reduces_a_restored_database_before_it_serves(
    test_db_factory, registry, tmp_path, monkeypatch
):
    """aweb-acyp: a restore of the content database taken before a destroy
    is reduced again at startup, before anything is served; a ledger older
    than the content database stops the start."""
    from datetime import timedelta

    from aweb_naapp.restore_ledger import RestoreLedger, RestoreRefused

    from aweb_secrets.custody import Custody, CustodyUnavailable, LocalKeyFileProvider
    from aweb_secrets.custody.restore import CustodyLedger
    from tests.custody.conftest import initial_record, value_bytes
    from tests.custody.test_restore import _backup, _restore

    monkeypatch.setenv("APP_ENV", "production")
    database = await test_db_factory.create_db(suffix="secrets_restore_root")
    ledger = await test_db_factory.create_db(suffix="secrets_restore_root_ledger")
    async with AsyncExitStack() as stack:
        with SmtpServer(tmp_path / "smtp", password=secrets.token_urlsafe(32)) as smtp:
            configured = settings(database, tmp_path, smtp, ledger)

            async def start() -> int:
                service = create_service(configured, awid_transport=registry.transport)
                async with service.api_app.router.lifespan_context(service.api_app):
                    async with httpx.AsyncClient(transport=httpx.ASGITransport(service)) as client:
                        return (await client.get(API + "/ready")).status_code

            assert await start() == 200
            # The production root's own schema, as the service sees both databases.
            content = await stack.enter_async_context(_manager(database, configured.db_schema))
            ledger_db = await stack.enter_async_context(_manager(ledger, configured.db_schema))
            custody = Custody(
                LocalKeyFileProvider(configured.custody_key_file),
                content,
                ledger=CustodyLedger(
                    RestoreLedger(content, ledger_db, name="custody ledger"),
                    max_backup_age=timedelta(days=30),
                ),
            )
            context = None
            async with content.transaction() as tx:
                version = await custody.sealer.ingest(
                    tx,
                    installation_id="installation-1",
                    team_id="team-1",
                    secret_id="sec_restore01",
                    value=value_bytes(b"destroyed later"),
                    initial=initial_record("sec_restore01"),
                )
            from aweb_secrets.custody import SealContext

            context = SealContext("installation-1", "team-1", "sec_restore01", version)
            backup = await _backup(content)
            async with custody.transaction() as tx:
                await custody.destroy(tx, context)

            await _restore(content, backup)
            assert (await custody.opener.open(context)).reveal()
            assert await start() == 200
            with pytest.raises(CustodyUnavailable):
                await custody.opener.open(context)

            # A ledger put back to before its last entry is older than the content.
            await ledger_db.execute(
                "DELETE FROM {{tables.restore_entries}}"
                " WHERE seq = (SELECT max(seq) FROM {{tables.restore_entries}})"
            )
            with pytest.raises(RestoreRefused):
                await start()


@asynccontextmanager
async def _manager(database, schema: str):
    from pgdbm import AsyncDatabaseManager, DatabaseConfig

    manager = AsyncDatabaseManager(
        DatabaseConfig(connection_string=database.config.get_dsn(), schema=schema)
    )
    await manager.connect()
    try:
        yield manager
    finally:
        await manager.disconnect()
