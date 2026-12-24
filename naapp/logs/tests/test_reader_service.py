"""logs' readers on the app as production composes it (``create_app``): a real
coordination server and AWID, real PostgreSQL, a real TLS SMTP server and a
software passkey.

The team owner designates a human member of the team as a reader by a
human-role act delivered to logs' console origin, binding the reader's
passkey; the reader logs in on the console origin with it and reads its team's
log. A reinstalled logs is a new installation: the old one's readers end with
it, and the owner designates them afresh."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import sys
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
import pytest
from aweb.app_manifests import FetchedManifest
from aweb.installations import install_verified_manifest_on, uninstall_installation_on
from aweb_naapp.css import CSS_SHA256
from aweb_naapp.egress.send import EgressNotSent
from aweb_naapp.email import EmailSettings
from aweb_naapp.hooks.owner_act import HumanCredential
from aweb_naapp.manifest import load_manifest
from aweb_naapp.roles import holding_scope, read_holding
from aweb_naapp.runtime.clock import seconds_to_ns
from aweb_naapp.runtime.freshness import FRESHNESS_CEILING_SECONDS
from aweb_naapp.runtime.owner_act_router import OWNER_ACT_PATH
from aweb_naapp_testing import Member
from aweb_naapp_testing.human_members import HumanMember, HumanNamespace, human_namespace
from aweb_naapp_testing.owner_acts import AUDIENCE, TeamOwner
from aweb_naapp_testing.smtp import SmtpServer
from aweb_naapp_testing.team_server_site import TeamServerSite
from aweb_naapp_testing.webauthn import SoftAuthenticator
from awid.standing_clock import TimeInterval
from awid_service.testing import REGISTRY_URL, SERVICE_TOKEN

from aweb_logs.app import create_app
from aweb_logs.config import LogsSettings
from aweb_logs.readers import READER_ROLE

from .deployment import TEST_APP_ID, template, write_key_file
from .test_reader_routes import REMOVE_READER_TOOL, blocked_dns

# The deployment answers at the audience the owner's acts name.
ORIGIN = AUDIENCE
CONSOLE = "https://console.app.example.com"


class Unresolved:
    """Logs' resolver: only the team's coordination server resolves; no
    other host does, and every attempt at one is kept."""

    def __init__(self, site: TeamServerSite) -> None:
        self.hosts: list[str] = []
        self._site = site

    async def resolve(self, host: str) -> list[Any]:
        if host == self._site.name:
            return await self._site.resolver().resolve(host)
        self.hosts.append(host)
        raise EgressNotSent(f"{host} is not resolved in this test")


class Links(HTMLParser):
    def __init__(self, html: str) -> None:
        super().__init__()
        self.urls: list[str] = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.urls.extend(value for key, value in attrs if key == "href")


class Elements(HTMLParser):
    def __init__(self, html: str) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def first(self, tag: str, **attrs: str) -> dict[str, str | None]:
        return next(
            found
            for name, found in self.tags
            if name == tag and all(found.get(k) == v for k, v in attrs.items())
        )


class StandingClock:
    """The qualified time member standing is decided at, past the cutover:
    real time, exactly."""

    def __call__(self) -> TimeInterval:
        now = datetime.now(UTC)
        return TimeInterval(now, now, "test clock")


class Clock:
    """The monotonic clock logs reads its answers' freshness from. It moves
    only when a test advances it, so a slow answer never expires on arrival."""

    def __init__(self) -> None:
        self.now = time.monotonic_ns()

    def __call__(self) -> int:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now += seconds_to_ns(seconds)


@dataclass
class Deployment:
    member: Member
    owner: TeamOwner
    installation_id: str
    smtp: SmtpServer
    agent: httpx.AsyncClient
    console: httpx.AsyncClient
    # The owner's own client on the console origin: it delivers owner acts and
    # never carries a reader's session cookie, which the delivery refuses.
    owner_console: httpx.AsyncClient
    looked_up: list[str]
    # The installed manifest: logs' version 3, which declares its reader role.
    manifest: bytes
    server_db: Any
    # The coordination server's transport, whose ``down`` cuts logs off from it.
    server: Any
    db: Any
    humans: HumanNamespace
    clock: Clock
    # The composed runtime and what composed it.
    runtime: Any
    settings: LogsSettings
    email: EmailSettings
    devices: dict[str, SoftAuthenticator] = field(default_factory=dict)


async def install(
    server_db, team_id: str, data: bytes, *, expected_generation: int | None = None
) -> dict:
    """Install ``data`` for the team; over a retained installation row, the
    caller names that row's current generation, as the server requires."""
    manifest = load_manifest(data)
    fetched = FetchedManifest(
        origin=ORIGIN,
        url=ORIGIN + f"/manifests/v{manifest.manifest_version}.json",
        digest="sha256:" + hashlib.sha256(data).hexdigest(),
        data=data,
        manifest=manifest,
    )
    async with server_db.transaction() as tx:
        installation = await install_verified_manifest_on(
            tx,
            team_id=team_id,
            fetched=fetched,
            granted_scopes=["logs.readers"],
            expected_generation=expected_generation,
        )
    now = datetime.now(UTC)
    await server_db.execute(
        "UPDATE {{tables.app_hook_bindings}} SET state='active',"
        " activated_at=$2::timestamptz - INTERVAL '60 seconds', active_from=$2,"
        " activation_act_sha256=$3 WHERE team_id=$1 AND installation_id=$4 AND ended_by IS NULL",
        team_id,
        now - timedelta(minutes=1),
        "ab" * 32,
        installation["installation_id"],
    )
    return installation


def email_settings(smtp: SmtpServer, directory: Path) -> EmailSettings:
    password = directory / "smtp-password"
    password.write_text(smtp.password)
    password.chmod(0o600)
    return EmailSettings.from_env(
        "LOGS_",
        environ={
            "LOGS_EMAIL_SMTP_HOST": "localhost",
            "LOGS_EMAIL_SMTP_PORT": str(smtp.port),
            "LOGS_EMAIL_USERNAME": smtp.username,
            "LOGS_EMAIL_PASSWORD_FILE": str(password),
            "LOGS_EMAIL_FROM": "noreply@logs.example.com",
            "LOGS_EMAIL_CA_FILE": str(smtp.ca_file),
        },
    )


@pytest.fixture
async def deployment(
    request: pytest.FixtureRequest, coordination, test_db_factory, tmp_path
) -> AsyncIterator[Deployment]:
    member = Member(team_id=f"logs-{uuid4().hex[:12]}:readers.example")
    await coordination.add_member(member)
    await coordination.publish_server(member)
    await coordination.connect(member)
    db = await test_db_factory.create_db(suffix="logs_reader_service")
    ledger = await test_db_factory.create_db(suffix="logs_reader_service_purge_ledger")
    key_files = {
        entry["kid"]: write_key_file(tmp_path / f"key-{index}")
        for index, entry in enumerate(template()["app_keys"])
    }
    server_db = coordination.server.db.get_manager("aweb")
    # ``{"mail": False}`` runs it without mail; the rest are settings.
    overrides = dict(getattr(request, "param", {}))
    mail = overrides.pop("mail", True)
    settings = LogsSettings(
        _env_file=None,
        database_url=db.config.get_dsn(),
        purge_ledger_database_url=ledger.config.get_dsn(),
        db_schema=db.schema or "public",
        app_id=TEST_APP_ID,
        public_origin=ORIGIN,
        console_origin=CONSOLE,
        awid_registry_url=REGISTRY_URL,
        awid_service_token=SERVICE_TOKEN,
        app_key_files=key_files,
        **coordination.site.settings(),
        **overrides,
    )
    with blocked_dns() as looked_up, SmtpServer(tmp_path / "smtp") as smtp:
        async with human_namespace(
            coordination.registry, member.team_id.split(":", 1)[1]
        ) as humans:
            # logs reads AWID with the namespace's authority, where production
            # checks it in DNS.
            clock = Clock()
            email = email_settings(smtp, tmp_path) if mail else None
            service = create_app(
                settings,
                email=email,
                monotonic=clock,
                awid_transport=coordination.registry.transport,
                resolver=Unresolved(coordination.site),
                awid_domain_verifier=humans.authority,
                standing_clock=StandingClock(),
            )
            # Installed at the version 3 logs publishes, as an owner who
            # designates readers pins it.
            manifest = service.api_app.state.runtime.manifest_bytes
            installation = await install(server_db, member.team_id, manifest)
            async with service.api_app.router.lifespan_context(service.api_app):
                async with (
                    httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=service), base_url=ORIGIN
                    ) as agent,
                    httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=service), base_url=CONSOLE
                    ) as human,
                    httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=service), base_url=CONSOLE
                    ) as owner_console,
                ):
                    yield Deployment(
                        member=member,
                        # The owner addresses its human-role acts to the console origin.
                        owner=TeamOwner(
                            team_key=member.team_key,
                            verifier=None,  # type: ignore[arg-type]
                            team_id=member.team_id,
                            audience=CONSOLE,
                        ),
                        installation_id=installation["installation_id"],
                        smtp=smtp,
                        agent=agent,
                        console=human,
                        owner_console=owner_console,
                        looked_up=looked_up,
                        manifest=manifest,
                        server_db=server_db,
                        server=coordination.server.transport,
                        db=db,
                        humans=humans,
                        clock=clock,
                        runtime=service.api_app.state.runtime,
                        settings=settings,
                        email=email,
                    )


async def member_post(deployment: Deployment, path: str, value: dict) -> httpx.Response:
    body = json.dumps(value).encode()
    headers = deployment.member.headers(aud=ORIGIN, method="POST", path=path, body=body)
    return await deployment.agent.post(
        path, content=body, headers={**headers, "Content-Type": "application/json"}
    )


async def human(deployment: Deployment, alias: str) -> HumanMember:
    """A human member of the deployment's team, registered on AWID."""
    return await deployment.humans.register(
        Member(
            team_id=deployment.member.team_id,
            team_key=deployment.member.team_key,
            alias=alias,
            certificate_id=f"cert-{alias}",
        )
    )


def designation(
    deployment: Deployment,
    reader: HumanMember,
    *,
    installation_id: str | None = None,
    act: str = "human-role.designate",
) -> dict:
    """The body of the owner's act designating ``reader`` as a reader of the
    installation (or, with ``act="human-credential.replace"``, replacing its
    credential), binding a new passkey the deployment keeps for its scope."""
    installation_id = installation_id or deployment.installation_id
    device = SoftAuthenticator(CONSOLE)
    credential = device.bind(urlsplit(CONSOLE).hostname or "")
    signing, signature = deployment.owner.sign(
        act,
        {
            "app_id": TEST_APP_ID,
            "installation_id": installation_id,
            "role": READER_ROLE,
            "principal": reader.principal,
            "credential_sha256": HumanCredential.parse(credential).sha256,
        },
    )
    certificate = json.dumps(reader.member.certificate()).encode()
    scope = holding_scope(installation_id, deployment.member.team_id, READER_ROLE, reader.principal)
    deployment.devices[scope] = device
    return {
        "signing": base64.b64encode(signing).decode(),
        "signature": signature,
        "credential": credential,
        "certificate": base64.b64encode(certificate).decode(),
    }


async def deliver(deployment: Deployment, body: dict) -> httpx.Response:
    """The owner's act delivered to the console origin from the owner's own client."""
    return await deployment.owner_console.post(OWNER_ACT_PATH, json=body)


async def designate(
    deployment: Deployment, reader: HumanMember, *, installation_id: str | None = None
) -> httpx.Response:
    """The owner designates ``reader`` as a reader of the installation, binding a
    new passkey, by a human-role act delivered to the console origin."""
    return await deliver(
        deployment, designation(deployment, reader, installation_id=installation_id)
    )


async def designated_reader(deployment: Deployment, alias: str = "reader") -> str:
    """A human member the owner designated as a reader: its holding's scope."""
    reader = await human(deployment, alias)
    designated = await designate(deployment, reader)
    assert designated.status_code == 200, designated.text
    return holding_scope(
        deployment.installation_id, deployment.member.team_id, READER_ROLE, reader.principal
    )


async def log_in(deployment: Deployment, scope: str) -> httpx.Response:
    """The reader's passkey login on the console origin, for its holding's scope."""
    options = await deployment.console.post("/login/options", json={"scope": scope})
    assert options.status_code == 200, options.text
    return await deployment.console.post(
        "/login", json={"scope": scope, "assertion": deployment.devices[scope].get(options.json())}
    )


async def test_customer_gate_reports_the_setup_reader_and_its_live_session(
    deployment: Deployment,
    tmp_path: Path,
):
    reader = await human(deployment, "setup")
    designated = await designate(deployment, reader)
    assert designated.status_code == 200, designated.text
    team_id = deployment.member.team_id
    scope = holding_scope(deployment.installation_id, team_id, READER_ROLE, reader.principal)
    assert (await log_in(deployment, scope)).status_code == 200

    dsn = deployment.db.config.get_dsn()
    credentials = tmp_path / "logs-database-url"
    credentials.write_text(dsn, encoding="utf-8")
    credentials.chmod(0o400)
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "aweb_logs.gate_observe",
        "--database-url-file",
        str(credentials),
        "--schema",
        deployment.db.schema or "public",
        "--team-id",
        team_id,
        "--setup-principal",
        reader.principal,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=20)
    assert process.returncode == 0
    assert not stderr, stderr.decode()
    assert dsn.encode() not in stdout
    report = json.loads(stdout)
    assert not report["passed"] and report["readable"]
    assert {(item["code"], item["subject"]) for item in report["findings"]} == {
        ("role_assignment", reader.principal),
        ("active_session", reader.principal),
        ("setup_role_retained", reader.principal),
        ("setup_session_retained", reader.principal),
    }


async def test_an_owner_designated_reader_logs_in_with_its_bound_passkey_and_reads(
    deployment: Deployment,
):
    scope = await designated_reader(deployment)
    session = await log_in(deployment, scope)
    assert session.status_code == 200, session.text

    home = await deployment.console.get("/")
    assert home.status_code == 200, home.text
    scoped = [attrs for tag, attrs in Elements(home.text).tags if "data-console-scope" in attrs]
    assert [attrs["data-console-scope"] for attrs in scoped] == [scope]

    assert {"/events", "/follow", "/integrity"} <= set(Links(home.text).urls)
    for page in ("/events", "/follow", "/integrity"):
        viewed = await deployment.console.get(page)
        assert viewed.status_code == 200, page
    events = await deployment.console.get("/v1/events")
    verified = await deployment.console.get("/v1/verify")
    assert events.status_code == 200, events.text
    # The owner's act bound the credential: no enrolment follows it.
    assert [e["event_type"] for e in events.json()["events"]] == ["role.designated"]
    assert verified.json()["intact"] is True
    assert deployment.looked_up == []


@pytest.mark.parametrize("deployment", [{"mail": False}], indirect=True)
async def test_without_mail_the_owner_designates_and_replaces_a_reader_who_reads(
    deployment: Deployment,
):
    # A reader takes no notice contact, so none of its acts owes mail.
    health = await deployment.agent.get("/live")
    assert health.json()["labels"]["mail"] == "not_configured"
    reader = await human(deployment, "reader")
    designated = await designate(deployment, reader)
    assert designated.status_code == 200, designated.text
    scope = holding_scope(
        deployment.installation_id, deployment.member.team_id, READER_ROLE, reader.principal
    )
    session = await log_in(deployment, scope)
    assert session.status_code == 200, session.text
    assert (await deployment.console.get("/v1/events")).status_code == 200

    replaced = await deliver(
        deployment, designation(deployment, reader, act="human-credential.replace")
    )
    assert replaced.status_code == 200, replaced.text


async def test_the_agent_origin_serves_no_console_route_and_no_owner_act_delivery(
    deployment: Deployment,
):
    for path in (OWNER_ACT_PATH, "/enrolment/options", "/login/options"):
        assert (await deployment.agent.post(path, json={})).status_code == 404, path
    for path in ("/v1/events", "/v1/verify"):
        assert (await deployment.agent.get(path)).status_code == 404, path
    # A reader is designated only through the owner-act delivery.
    response = await deployment.console.post("/readers/designations", json={})
    assert response.status_code == 404


async def test_the_console_origin_serves_logs_pages_and_the_shell_assets_only_there(
    deployment: Deployment,
):
    for path in ("/login", "/enrolment", "/contact-proof"):
        response = await deployment.console.get(path)
        assert response.status_code == 200, path
        body = Elements(response.text).first("body")
        assert body["data-console-csrf-key"] == "aweb.logs.console.csrf", path
    for path in ("/", "/events", "/follow", "/integrity"):
        anonymous = await deployment.console.get(path)
        assert (anonymous.status_code, anonymous.headers["location"]) == (303, "/login"), path
        assert (await deployment.agent.get(path)).status_code == 404, path
    for path in (
        "/console-ui/console.js",
        "/console-ui/style.css",
        "/console-bootstrap/bootstrap.js",
        "/console-bootstrap/style.css",
        "/logs-viewer/follow.js",
        "/logs-viewer/filters.js",
        f"/css/aweb.{CSS_SHA256[:12]}.css",
    ):
        assert (await deployment.console.get(path)).status_code == 200, path
        assert (await deployment.agent.get(path)).status_code == 404, path


@pytest.mark.parametrize("deployment", [{"client_address_header": "X-Real-IP"}], indirect=True)
async def test_the_login_limit_is_kept_per_address_the_proxy_reports(deployment: Deployment):
    scope = await designated_reader(deployment)

    async def login_options(address: str) -> int:
        response = await deployment.console.post(
            "/login/options", json={"scope": scope}, headers={"X-Real-IP": address}
        )
        return response.status_code

    # Both clients reach the app from the proxy's one peer address.
    statuses = [await login_options("198.51.100.7") for _ in range(20)]
    assert statuses[0] == 200 and statuses[-1] == 429
    assert await login_options("198.51.100.8") == 200


async def test_a_member_removes_a_reader_but_never_the_last(deployment: Deployment):
    kept = await designated_reader(deployment, "reader")
    removed = await designated_reader(deployment, "second-reader")
    path = REMOVE_READER_TOOL["path"]

    response = await member_post(deployment, path, {"scope": removed})
    assert response.status_code == 200, response.text
    assert response.json() == {"scope": removed}

    # The removed reader no longer counts: the one kept is the last.
    last = await member_post(deployment, path, {"scope": kept})
    assert (last.status_code, last.json()["detail"]) == (409, "last_reader_protected")
    assert (await log_in(deployment, kept)).status_code == 200
    gone = await member_post(deployment, path, {"scope": removed})
    assert (gone.status_code, gone.json()["detail"]) == (404, "reader_unknown")
    assert deployment.looked_up == []


async def test_a_person_removes_a_reader_as_any_member(deployment: Deployment):
    """Person model N1: a person's call is a team request signed with the
    person's key, whoever holds that key. Logs admits it as it admits an
    agent's."""
    await designated_reader(deployment, "reader")
    removed = await designated_reader(deployment, "second-reader")
    person = await deployment.humans.register(
        Member(
            team_id=deployment.member.team_id,
            team_key=deployment.member.team_key,
            alias="ana",
            certificate_id="cert-ana",
        ),
        name="ana",
    )
    path = REMOVE_READER_TOOL["path"]
    body = json.dumps({"scope": removed}).encode()
    headers = person.member.headers(aud=ORIGIN, method="POST", path=path, body=body)

    response = await deployment.agent.post(
        path, content=body, headers={**headers, "Content-Type": "application/json"}
    )

    assert response.status_code == 200, response.text
    assert response.json() == {"scope": removed}


@pytest.mark.parametrize(
    "body", [{}, {"scope": 7}, {"scope": "x", "extra": 1}], ids=["empty", "number", "extra"]
)
async def test_a_malformed_removal_is_refused_without_echo(deployment: Deployment, body):
    response = await member_post(deployment, REMOVE_READER_TOOL["path"], body)
    assert (response.status_code, response.json()) == (400, {"detail": "request_invalid"})


async def test_the_console_origin_serves_no_reader_removal(deployment: Deployment):
    response = await deployment.console.post(REMOVE_READER_TOOL["path"], json={"scope": "x"})
    assert response.status_code == 404


def answers_expire(deployment: Deployment) -> None:
    """Every answer logs holds from the coordination server outlives its
    window, the longest any answer has: logs asks again before relying on it."""
    deployment.clock.advance(FRESHNESS_CEILING_SECONDS + 1)


async def age_out_fence(deployment: Deployment) -> None:
    """logs' shared installation record for the team reaches the end of its
    freshness window now, in database time: the record ages out without the
    test waiting for it."""
    aged = await deployment.db.fetch_value(
        "UPDATE {{tables.installation_fences}} SET fresh_until = clock_timestamp()"
        " WHERE app_id = $1 AND team_id = $2 RETURNING team_id",
        TEST_APP_ID,
        deployment.member.team_id,
    )
    assert aged == deployment.member.team_id


async def reinstall(deployment: Deployment) -> str:
    """The team uninstalls logs and installs it again: a new installation, whose id it returns."""
    team_id = deployment.member.team_id
    async with deployment.server_db.transaction() as tx:
        current = await tx.fetch_one(
            "SELECT generation FROM {{tables.team_app_installs}} WHERE team_id=$1 AND app_id=$2",
            team_id,
            TEST_APP_ID,
        )
        retired = await uninstall_installation_on(
            tx, team_id=team_id, app_id=TEST_APP_ID, expected_generation=current["generation"]
        )
    installed = await install(
        deployment.server_db,
        team_id,
        deployment.manifest,
        expected_generation=retired["generation"],
    )
    return installed["installation_id"]


async def live_credentials(deployment: Deployment, scope: str) -> int:
    return await deployment.db.fetch_value(
        "SELECT count(*) FROM {{tables.passkey_credentials}} c"
        " JOIN {{tables.passkey_approvers}} a USING (subject)"
        " WHERE a.scope = $1 AND c.revoked_at IS NULL",
        scope,
    )


async def test_a_reinstalled_logs_ends_the_old_readers_and_the_owner_designates_them_afresh(
    deployment: Deployment,
):
    reader = await human(deployment, "reader")
    assert (await designate(deployment, reader)).status_code == 200
    old = holding_scope(
        deployment.installation_id, deployment.member.team_id, READER_ROLE, reader.principal
    )
    assert (await log_in(deployment, old)).status_code == 200
    assert await live_credentials(deployment, old) == 1

    reinstalled = await reinstall(deployment)
    assert reinstalled != deployment.installation_id
    answers_expire(deployment)

    # Admitting the new installation retires the old one, and its readers end
    # with it, in the same transaction, before the owner's act takes effect.
    designated = await designate(deployment, reader, installation_id=reinstalled)
    assert designated.status_code == 200, designated.text
    assert (
        await read_holding(
            deployment.db,
            installation_id=deployment.installation_id,
            team_id=deployment.member.team_id,
            role=READER_ROLE,
            principal=reader.principal,
        )
        is None
    )
    assert await live_credentials(deployment, old) == 0
    assert (await deployment.console.get("/v1/events")).status_code == 401

    new = holding_scope(reinstalled, deployment.member.team_id, READER_ROLE, reader.principal)
    assert (await log_in(deployment, new)).status_code == 200
    assert (await deployment.console.get("/v1/events")).status_code == 200


async def set_governance_target(deployment: Deployment, *, active: bool) -> None:
    """Take logs' post-governance-hook binding in the team back to pending, so
    logs has no governance target, or activate it again."""
    team_id = deployment.member.team_id
    if active:
        now = datetime.now(UTC)
        await deployment.server_db.execute(
            "UPDATE {{tables.app_hook_bindings}} SET state='active',"
            " activated_at=$2::timestamptz - INTERVAL '60 seconds', active_from=$2,"
            " activation_act_sha256=$3 WHERE team_id=$1 AND hook='post-governance-hook'"
            " AND ended_by IS NULL",
            team_id,
            now - timedelta(minutes=1),
            "ab" * 32,
        )
    else:
        await deployment.server_db.execute(
            "UPDATE {{tables.app_hook_bindings}} SET state='pending', activated_at=NULL,"
            " active_from=NULL, activation_act_sha256=NULL"
            " WHERE team_id=$1 AND hook='post-governance-hook' AND ended_by IS NULL",
            team_id,
        )


async def governed_state(deployment: Deployment) -> tuple[int, ...]:
    """The counts a designation would change: holdings, credentials, consumed
    nonces, outbox events and chain events."""
    return tuple(
        [
            await deployment.db.fetch_value(f"SELECT count(*) FROM {{{{tables.{table}}}}}")
            for table in (
                "role_holdings",
                "passkey_credentials",
                "owner_act_nonces",
                "outbox_events",
                "chain_events",
            )
        ]
    )


async def test_a_designation_without_logs_governance_target_changes_nothing_until_it_returns(
    deployment: Deployment,
):
    reader = await human(deployment, "reader")
    body = designation(deployment, reader)
    before = await governed_state(deployment)

    await set_governance_target(deployment, active=False)
    answers_expire(deployment)
    refused = await deliver(deployment, body)
    assert (refused.status_code, refused.json()["detail"]) == (
        503,
        "release_context_unavailable",
    )
    assert await governed_state(deployment) == before

    # The same unexpired act is admitted once the target is back.
    await set_governance_target(deployment, active=True)
    answers_expire(deployment)
    admitted = await deliver(deployment, body)
    assert admitted.status_code == 200, admitted.text
    assert (
        await read_holding(
            deployment.db,
            installation_id=deployment.installation_id,
            team_id=deployment.member.team_id,
            role=READER_ROLE,
            principal=reader.principal,
        )
        is not None
    )


async def test_a_reader_signs_in_and_reads_after_logs_last_heard_of_its_installation(
    deployment: Deployment,
):
    # Nothing else happens in between: no owner act, delivery or ingest asks the
    # coordination server about the installation again.
    scope = await designated_reader(deployment)
    await age_out_fence(deployment)
    answers_expire(deployment)
    assert (await log_in(deployment, scope)).status_code == 200
    await age_out_fence(deployment)
    answers_expire(deployment)
    assert (await deployment.console.get("/v1/events")).status_code == 200


async def test_logs_refuses_a_reader_while_it_cannot_hear_of_the_installation(
    deployment: Deployment,
):
    scope = await designated_reader(deployment)
    assert (await log_in(deployment, scope)).status_code == 200
    await age_out_fence(deployment)
    answers_expire(deployment)
    deployment.server.down = True
    try:
        unavailable = (503, {"detail": "authority_unavailable"})
        options = await deployment.console.post("/login/options", json={"scope": scope})
        assert (options.status_code, options.json()) == unavailable
        read = await deployment.console.get("/v1/events")
        assert (read.status_code, read.json()) == unavailable
        page = await deployment.console.get("/")
        assert page.status_code == 503
        assert page.headers["content-type"].startswith("text/html")
        assert 'id="console-recovery-action" href="">Try again</a>' in page.text
        # A state change without its CSRF token is refused before logs asks
        # anything, and ends nothing.
        forged = await deployment.console.post("/logout")
        assert (forged.status_code, forged.json()) == (403, {"detail": "csrf_token_required"})
    finally:
        deployment.server.down = False
    # The outage refused those requests only: the session it held still reads.
    assert (await deployment.console.get("/v1/events")).status_code == 200


async def test_a_reader_signs_out_while_logs_cannot_hear_of_the_installation(
    deployment: Deployment,
):
    scope = await designated_reader(deployment)
    signed_in = await log_in(deployment, scope)
    csrf = {"X-CSRF-Token": signed_in.json()["csrf_token"]}
    await age_out_fence(deployment)
    answers_expire(deployment)
    deployment.server.down = True
    try:
        out = await deployment.console.post("/logout", headers=csrf)
        assert (out.status_code, out.json()) == (200, {"closed": True})
    finally:
        deployment.server.down = False
    read = await deployment.console.get("/v1/events")
    assert (read.status_code, read.json()) == (401, {"detail": "console_session_required"})
