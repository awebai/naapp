"""The H owner-acts journey with the real aw, end to end (make e2e only).

Real: AWID with DNS verification, aweb, CoreDNS, SMTP, this app's production
image behind TLS on two public hostnames, the Logs app as a team deployment
runs it (the audit target a designation's governance needs), the aw binary,
the holder's human key in a real Secret Service, and the shared handoff page
and routes. The only stand-in is the person: a software authenticator drives
the page's JSON routes from the holder's own network namespace, so aw's
loopback receives the code.

That same owner uses Chromium to enter a native value and approve a request.
An isolated released aw submits the request and retries it over team auth.
The upstream verifies the injected credential, Logs reads the linked audit
events, and the databases and key files are backed up at the end.

The owner signs the designation locally, so aw keeps no request to replay:
its proof is the app's own records (team_journey_support.assert_designated),
and a refused duplicate leaves them unchanged.

Topology, as on H: the holder (a human) runs aw on their own machine, where the
browser is; the team owner signs with the team's controller key on another.
Setup authority (the namespace key that creates the team) is used only to set
the lane up, and the team key is then moved to the controller's machine.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import stat
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from functools import partial
from pathlib import Path

import pexpect
import pytest
from aweb_naapp.roles import holding_scope
from aweb_naapp_testing.compose_lane import (
    CA_PATH,
    DEFAULT_SUBNET,
    REGISTRY_ORIGIN,
    TEAM_SERVER_ORIGIN,
    ComposeLane,
    await_awid_txt,
    identity_folder,
    machine_dir,
)
from aweb_naapp_testing.compose_lane import (
    docker as _docker,
)
from aweb_naapp_testing.lane_registry import found_registered_team
from customer_acceptance import (
    UPSTREAM,
    audit_events,
    audit_watermark,
    chromium,
    chromium_credential,
    confirm_native_bearer,
    create_agent,
    exercise_customer_use,
    start_upstream,
)
from nacl.signing import SigningKey
from team_journey_support import (
    Designation,
    Holding,
    activate_hooks,
    assert_designated,
    assert_unchanged,
    aw,
    aw_refused,
    credential_sha256,
    designate_command,
    designation_snapshot,
    first_json,
    install_app,
    publish_team_server,
    sql_literal,
)
from team_journey_support import Holder as SharedHolder

pytestmark = pytest.mark.e2e

APP_DIR = Path(__file__).resolve().parents[1]
REPO = APP_DIR.parents[1]
DOMAIN = "h.test"
# The public test destination the browser journey's credential goes to
# (ops/egress-echo): it answers with digests of the credentials it receives.
# Test values only. Render may take a minute to wake it.
ECHO = "egress-echo.onrender.com"
ECHO_WAKE_SECONDS = 180
# The team an aweb founding makes, which the apps serve.
TEAM = "admin"
# The lane's own app id: only the hosted origin may serve the hosted id "secrets".
APP_ID = "lane-secrets"
TEAM_ID = f"{TEAM}:{DOMAIN}"
REGISTRY = REGISTRY_ORIGIN
AWEB = TEAM_SERVER_ORIGIN
API = "https://api.secrets.svc.test"
CONSOLE = "https://console.secrets.svc.test"
ROLE = "secrets.owner"
# The lane's Logs, and the network both apps' hooks stay inside.
LOGS_APP_ID = "lane-logs"
READER_ROLE = "logs.reader"
LOGS_API = "https://api.logs.svc.test"
LOGS_CONSOLE = "https://console.logs.svc.test"
LANE_SUBNET = DEFAULT_SUBNET
# The lane's Secrets keeps its records in this schema of the lane's database.
SECRETS_SCHEMA = "secrets"
# The notice contact the owner designates the holder with.
CONTACT = "holder@h.test"
# Every setting the Logs base service names, as a deployment's .env gives
# them: Compose reads them when it loads the file, for every lane command.
LOGS_COMPOSE_ENV = {
    "LOGS_APP_ID": LOGS_APP_ID,
    "LOGS_PUBLIC_ORIGIN": LOGS_API,
    "LOGS_CONSOLE_ORIGIN": LOGS_CONSOLE,
    "TEAM_ID": TEAM_ID,
    "AWID_REGISTRY_URL": REGISTRY,
    "LOGS_EMAIL_SMTP_HOST": "mail.svc.test",
    "LOGS_EMAIL_SMTP_PORT": "1025",
    "LOGS_EMAIL_FROM": "logs@svc.test",
    "LOGS_EMAIL_CA_FILE": CA_PATH,
    "LOGS_EGRESS_DENIED_NETWORKS": "[]",
    # The team's coordination server behind the lane's TLS front, on the
    # lane's network: the operator's own, trusted through the lane's CA. Logs
    # lists no hook receiver of its own.
    "LOGS_HOOK_INTERNAL_DESTINATIONS": "allowed",
    "LOGS_HOOK_INTERNAL_CIDR": LANE_SUBNET,
    "LOGS_TEAM_SERVER_INTERNAL_ORIGINS": json.dumps([AWEB]),
    "LOGS_HOOK_CA_FILE": "/runtime/tls/ca.pem",
}
# What the TLS front serves, and the service behind each host.
UPSTREAMS = {
    "api.secrets.svc.test": "secrets:8770",
    "console.secrets.svc.test": "secrets:8770",
    "api.logs.svc.test": "logs:8765",
    "console.logs.svc.test": "logs:8765",
    UPSTREAM.removeprefix("https://"): "customer-upstream:8080",
}


def write_secrets_env(lane: ComposeLane) -> None:
    """The app's settings file. Compose checks every service's env_file when
    any service starts, so it is written before the lane's first service."""
    (lane.runtime / "secrets.env").write_text("".join(f"{k}={v}\n" for k, v in secrets_env().items()))


def secrets_env() -> dict[str, str]:
    """The lane's Secrets settings: its own member credential (no AWID
    service token), its key files, its mail, and its hook events to the
    lane's Logs, inside the lane's network."""
    return {
        "APP_ENV": "development",
        "SECRETS_DATABASE_URL": "postgresql://secrets:disposable@postgres:5432/secrets",
        # The custody restore ledger, a database of its own (aweb-acyp).
        "SECRETS_CUSTODY_LEDGER_DATABASE_URL": (
            "postgresql://secrets:disposable@postgres:5432/secretsledger"
        ),
        "SECRETS_MAX_BACKUP_AGE_SECONDS": str(30 * 86400),
        "SECRETS_DB_SCHEMA": SECRETS_SCHEMA,
        "SECRETS_APP_ID": APP_ID,
        "SECRETS_PUBLIC_ORIGIN": API,
        "SECRETS_CONSOLE_ORIGIN": CONSOLE,
        "SECRETS_AWID_REGISTRY_URL": REGISTRY,
        "SECRETS_AWID_MEMBER_CREDENTIALS": json.dumps({TEAM_ID: {
            "signing_key_file": "/run/secrets-keys/member.pem",
            "certificate_file": "/run/secrets-keys/member-cert.json"}}),
        "SECRETS_AUTH_CACHE_TTL_SECONDS": "1",
        "SECRETS_CUSTODY_KEY_FILE": "/run/secrets-keys/custody",
        "SECRETS_SECRET_REQUEST_KEY_FILE": "/run/secrets-keys/request",
        "SECRETS_SECRET_PARAMS_KEY_FILE": "/run/secrets-keys/params",
        "SECRETS_RESPONSE_KEY_FILE": "/run/secrets-keys/response",
        "SECRETS_RUNNER_SERVICE_KEY_FILE": "/run/secrets-keys/runner",
        "SECRETS_MANIFEST_REQUEST_KEY_FILE": "/run/secrets-keys/manifest",
        "SECRETS_APP_KEY_FILES": json.dumps({
            "secrets.hook-event-1": "/run/secrets-keys/event",
            "secrets.hook-delivery-1": "/run/secrets-keys/delivery",
            "secrets:grant-read-1": "/run/secrets-keys/grant",
            "secrets:hook-resolve-1": "/run/secrets-keys/resolve"}),
        "SECRETS_EMAIL_SMTP_HOST": "mail.svc.test",
        "SECRETS_EMAIL_SMTP_PORT": "1025",
        "SECRETS_EMAIL_CA_FILE": "/run/secrets-keys/hook-ca.pem",
        "SECRETS_EMAIL_USERNAME": "lane",
        "SECRETS_EMAIL_PASSWORD_FILE": "/run/secrets-keys/smtp",
        "SECRETS_EMAIL_FROM": "secrets@svc.test",
        "SECRETS_EGRESS_DENIED_NETWORKS": "[]",
        "SECRETS_INTERNAL_DESTINATIONS": "allowed",
        "SECRETS_EGRESS_CA_FILE": "/run/secrets-keys/hook-ca.pem",
        "SECRETS_HOOK_INTERNAL_ORIGINS": json.dumps([LOGS_API]),
        "SECRETS_HOOK_INTERNAL_DESTINATIONS": "allowed",
        "SECRETS_HOOK_INTERNAL_CIDR": LANE_SUBNET,
        "SECRETS_HOOK_CA_FILE": "/run/secrets-keys/hook-ca.pem",
        # The team's coordination server behind the lane's TLS front, on the
        # lane's network: the operator's own, trusted through the hook CA.
        "SECRETS_TEAM_SERVER_INTERNAL_ORIGINS": json.dumps([AWEB]),
    }


class Holder(SharedHolder):
    """The holder's machine, with the holder's own browser for this journey."""

    def __init__(self, lane: ComposeLane, container: str) -> None:
        super().__init__(container, DOMAIN)
        self.lane = lane

    def browser(
        self, page: str, purpose: str, *, page_check: bool, device: str = "authenticator.json",
    ) -> None:
        """The holder's browser, in the holder's network namespace."""
        args = [
            "run", "--rm", f"--network=container:{self.container}",
            "--user", f"{os.getuid()}:{os.getgid()}",
            f"--volume={self.lane.runtime}:/runtime", f"{self.lane.project}-browser",
            "--page", page, "--purpose", purpose, "--device", f"/runtime/holder/{device}",
            "--ca", "/runtime/tls/ca.pem",
        ]
        if not page_check:
            args.append("--no-page")
        result = _docker(*args, timeout=180)
        assert result.returncode == 0, result.stdout + result.stderr

    def login(self, console: str, scope: str) -> dict:
        """The answer to the holder's own passkey login on ``console``."""
        result = _docker(
            "run", "--rm", f"--network=container:{self.container}",
            "--user", f"{os.getuid()}:{os.getgid()}",
            f"--volume={self.lane.runtime}:/runtime", f"{self.lane.project}-browser",
            "--page", console + "/login", "--purpose", "login", "--scope", scope,
            "--device", "/runtime/holder/authenticator.json", "--ca", "/runtime/tls/ca.pem",
            timeout=180,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        return first_json(result.stdout)

    def refused_login(self, console: str, scope: str) -> None:
        """Wait until ``console`` refuses the holder as no member. The app may
        hold evidence of a replaced certificate for at most 60 seconds, and
        each login is two of the twelve the console admits a minute."""
        deadline = time.monotonic() + 120
        while (answer := self.login(console, scope))["status"] == 200:
            assert time.monotonic() < deadline, "the replaced certificate still signs in"
            time.sleep(15)
        assert answer == {"status": 403, "detail": "principal_not_member"}

    def run(self, principal: str, *args: str) -> str:
        """aw as the holder, to its end."""
        child = self.act(principal, *args)
        output = self.answer_passphrases(child)
        child.close()
        assert child.exitstatus == 0, output
        return output

    def run_in_browser(
        self, principal: str, console: str, purpose: str, *args: str,
        device: str = "authenticator.json",
    ) -> str:
        """aw as the holder, completing the handoff page it opens on ``console``."""
        child = self.act(principal, *args)
        output = self.answer_passphrases(child, until=r"Open this page to continue: (\S+)")
        link = re.search(r"Open this page to continue: (\S+)", output)
        assert link is not None, output
        page = link.group(1)
        assert page.startswith(console + "/handoff/"), page
        self.browser(page, purpose, page_check=False, device=device)
        child.expect(pexpect.EOF)
        rest = child.before
        child.close()
        assert child.exitstatus == 0, rest
        return output + rest


@pytest.fixture
def lane(tmp_path_factory: pytest.TempPathFactory, request: pytest.FixtureRequest) -> Iterator[ComposeLane]:
    if os.environ.get("SECRETS_E2E") != "1":
        pytest.skip("make e2e only")
    project = os.environ.get("NAAPP_E2E_PROJECT", "secrets-owner-acts-e2e")
    runtime = tmp_path_factory.mktemp("owner-acts")
    commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, text=True, capture_output=True, check=True).stdout.strip()
    lane = ComposeLane(
        project, runtime, APP_DIR / "docker-compose.e2e.yml",
        env={
            **LOGS_COMPOSE_ENV,
            "NAAPP_E2E_POSTGRES_USER": "secrets",
            "NAAPP_E2E_POSTGRES_DB": "secrets",
            "NAAPP_E2E_POSTGRES_PASSWORD": "disposable",
            "SECRETS_E2E_SOURCE_COMMIT": commit,
        },
        profiles=("logs", "browser", "chromium", "customer"),
        subnet=LANE_SUBNET,
    )
    # A journey that reaches a public destination opts into egress for
    # exactly its names, on Secrets alone; every other lane stays sealed.
    egress = request.node.get_closest_marker("public_egress")
    tls = lane.prepare(
        domain=DOMAIN,
        upstreams=UPSTREAMS,
        app_origins=(API, LOGS_API),
        controller_did="did:key:z6MkpendingpendingpendingpendingpendingpendingP",
        extra_tls_hosts=("mail.svc.test",),
        extra_front_aliases=("signer.svc.test", "human.svc.test"),
        public_egress=egress.args if egress else (),
        egress_service="secrets" if egress else None,
    )
    shutil.copyfile(tls.cert_file, runtime / "tls" / "smtp.pem").chmod(0o644)
    shutil.copyfile(tls.key_file, runtime / "tls" / "smtp-key.pem").chmod(0o644)
    write_secrets_env(lane)
    try:
        lane.start_core()
        lane.up("smtp-tls")
        lane.checked(lane.compose("build", "cli", "browser", "chromium"), "build lane clients")
        yield lane
    finally:
        request.node.add_report_section("teardown", "lane Compose", lane.close())


def grant_install_owner(lane: ComposeLane, did_key: str) -> None:
    """The server operator's local bootstrap of the team's first installation
    owner. Membership grants no install authority; only this does."""
    granted = lane.compose("exec", "-T", "aweb", "aweb", "install-admin", "grant", "--team-id", TEAM_ID,
                           "--principal-did", did_key, "--role", "owner")
    assert granted.returncode == 0, granted.stdout + granted.stderr


def admit_app_member(lane: ComposeLane, controller: str, name: str, home: Path) -> tuple[str, Path]:
    """One app as an ordinary member of the team: its key, the owner's
    add-member, and the member's own fetch of its certificate with its key
    alone, as any member does, in an identity home of its own under the
    runtime. Returns the key's PEM and the certificate's path."""
    key = SigningKey.generate()
    from awid.did import did_from_public_key  # noqa: PLC0415

    did = did_from_public_key(bytes(key.verify_key))
    added = aw(controller, "id", "team", "add-member", "--team", TEAM, "--namespace", DOMAIN,
               "--did", did, "--name", name, "--global")
    pem = (
        "-----BEGIN ED25519 PRIVATE KEY-----\n"
        + __import__("base64").b64encode(bytes(key)).decode()
        + "\n-----END ED25519 PRIVATE KEY-----\n"
    )
    home.mkdir(mode=0o700)
    (home / "signing.key").write_text(pem)
    (home / "signing.key").chmod(0o600)
    fetched = aw(controller, "--identity-home", f"/runtime/{home.relative_to(lane.runtime)}", "id", "team",
                 "fetch-cert", "--namespace", DOMAIN, "--team", TEAM, "--cert-id", added["certificate_id"],
                 "--registry", REGISTRY)
    return pem, home / fetched["cert_path"]


# One app's admission as a member of the team, in its own identity home
# under the runtime: (name, home) to its key's PEM and its certificate's path.
Admit = Callable[[str, Path], tuple[str, Path]]


def write_service_member(lane: ComposeLane, admit: Admit) -> None:
    """The app's own team member credential (no AWID service token), and its config."""
    keys = lane.runtime / "keys"
    keys.mkdir(mode=0o755)
    keys.chmod(0o755)  # mkdir's mode is masked by the launching umask
    pem, certificate = admit("secrets-service", lane.runtime / "secrets-member")
    lane.redact(pem)
    (keys / "member.pem").write_text(pem)
    shutil.copyfile(certificate, keys / "member-cert.json")
    for name in ("request", "params", "response", "runner", "smtp", "manifest", "event", "delivery", "grant", "resolve"):
        # The app's shared key-file format: 64 hex characters, each independent.
        value = secrets.token_hex(32)
        lane.redact(value)
        (keys / name).write_text(value + "\n")
    # The lane's CA for hook deliveries and team-server reads.
    shutil.copyfile(lane.runtime / "tls" / "ca.pem", keys / "hook-ca.pem")
    for path in keys.iterdir():
        path.chmod(0o644)
    write_secrets_env(lane)


def write_logs_files(lane: ComposeLane, admit: Admit) -> None:
    """The lane's Logs files, which the base service names: its member key
    and certificate, its own keys, its mail credentials and the URLs of its
    content and purge-ledger databases, each its own database."""
    files = lane.runtime / "logs"
    files.mkdir(mode=0o755)
    files.chmod(0o755)  # mkdir's mode is masked by the launching umask
    pem, certificate = admit("logs-service", lane.runtime / "logs-member")
    lane.redact(pem)
    (files / "awid-member-key").write_text(pem)
    shutil.copyfile(certificate, files / "awid-member-certificate")
    for name in ("logs-chain", "logs-resolve", "logs-grants", "logs-governance"):
        value = secrets.token_hex(32)
        lane.redact(value)
        (files / name).write_text(value + "\n")
    (files / "smtp-username").write_text("logs-service")
    password = secrets.token_urlsafe(16)
    lane.redact(password)
    (files / "smtp-password").write_text(password)
    (files / "database-url").write_text("postgresql://secrets:disposable@postgres:5432/logs\n")
    (files / "purge-ledger-database-url").write_text("postgresql://secrets:disposable@postgres:5432/logsledger\n")
    for path in files.iterdir():
        path.chmod(0o644)


def create_app_databases(lane: ComposeLane) -> None:
    """Logs' content and purge-ledger databases, and Secrets' custody ledger;
    Secrets' content database is the postgres service's own."""
    for database in ("logs", "logsledger", "secretsledger"):
        created = lane.compose("exec", "-T", "postgres", "psql", "-U", "secrets", "-d", "secrets", "-v",
                               "ON_ERROR_STOP=1", "-c", f"CREATE DATABASE {database}")
        assert created.returncode == 0, created.stdout + created.stderr


def initialize_disposable_custody(lane: ComposeLane) -> None:
    keys = lane.runtime / "keys"
    path = keys / "custody"
    assert not path.exists()
    lane.checked(lane.compose("build", "secrets"), "build the custody initializer image")
    result = _docker(
        "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true", "--user", f"{os.getuid()}:{os.getgid()}",
        "-v", f"{keys}:/run/secrets-keys:rw", "--entrypoint", "/app/.venv/bin/python",
        f"{lane.project}-secrets", "-m", "aweb_secrets.key_init", "--path", "/run/secrets-keys/custody",
    )
    lane.checked(result, "initialize the disposable custody key")
    if result.stdout or result.stderr:
        raise AssertionError("the image initializer printed output")
    assert stat.S_IMODE(path.stat().st_mode) == 0o400
    lane.redact(path.read_text().strip())
    # The disposable bind mount is also read by the image's service UID and
    # by the test runner's backup. Production keeps its service-owned 0400.
    path.chmod(0o644)


def start_apps(lane: ComposeLane, admit: Admit) -> None:
    """The lane's Secrets and Logs, with their members, files and databases,
    behind the TLS front."""
    write_service_member(lane, admit)
    initialize_disposable_custody(lane)
    write_logs_files(lane, admit)
    create_app_databases(lane)
    lane.up("secrets", "logs")


def install_apps(lane: ComposeLane, controller: str, owner_did_key: str) -> None:
    """The owner publishes the team's coordination server, the operator
    grants the owner installation, and the owner installs Secrets and Logs
    from their internal origins."""
    publish_team_server(controller, TEAM, DOMAIN, AWEB, REGISTRY)
    grant_install_owner(lane, owner_did_key)
    install_app(controller, API)
    install_app(controller, LOGS_API)


def test_the_owner_designates_a_human_holder_registered_on_another_machine(lane: ComposeLane) -> None:
    released_aw = os.environ.get("NAAPP_AW_BINARY")
    assert released_aw, "set NAAPP_AW_BINARY to the pinned Linux aw release"
    aw_binary = Path(released_aw)
    controller = lane.machine("controller", aw_binary=aw_binary)
    installed_version = subprocess.check_output(
        [str(REPO / "scripts/install-aw.sh"), "--version"], text=True,
    ).strip()
    version = lane.checked(_docker("exec", controller, "aw", "version"), "inspect released aw")
    assert version.splitlines()[0] == f"aw {installed_version}", version
    holder = Holder(lane, lane.machine("holder", aw_binary=aw_binary))

    # Setup authority: the namespace, its root human (the holder) and the team.
    prepared = aw(holder.container, "id", "namespace", "prepare-controller", "--domain", DOMAIN, "--registry", REGISTRY)
    lane.publish_awid_txt(DOMAIN, prepared["controller_did"])
    await_awid_txt(holder.container, DOMAIN, prepared["controller_did"])
    child = holder.spawn("--json", "id", "human", "init", "--domain", DOMAIN, "--as-root")
    output = holder.answer_passphrases(child)
    child.close()
    assert child.exitstatus == 0, output
    human = first_json(output)
    principal = human["id"]
    found_registered_team(
        lane, holder.container, home=lane.runtime / "holder", domain=DOMAIN, name=TEAM,
        registry=REGISTRY,
        create=lambda: _docker("exec", holder.container, "aw", "--json", "id", "team", "create",
                               "--name", TEAM, "--namespace", DOMAIN, "--registry", REGISTRY,
                               timeout=300),
    )

    # The team key moves to the owner's machine; the holder keeps none.
    team_key = lane.runtime / "holder" / ".awid" / "team-keys" / DOMAIN / f"{TEAM}.key"
    owner_keys = lane.runtime / "controller" / ".awid" / "team-keys" / DOMAIN
    owner_keys.mkdir(parents=True)
    shutil.move(str(team_key), owner_keys / f"{TEAM}.key")

    # The owner's own agent identity: the namespace root issues it on the
    # holder's machine, where its controller key is, straight into the
    # owner's machine's identity folder (a fresh explicit target). Only the
    # owner's own key and certificate land there; the namespace controller key
    # stays where it is.
    owner = aw(holder.container, "--identity-home", identity_folder("controller"), "id", "create", "--name", "owner",
               "--domain", DOMAIN, "--root-parent", "--registry", REGISTRY)
    # Then the owner's membership, and the holder's.
    invite = aw(controller, "id", "team", "invite", "--team", TEAM, "--namespace", DOMAIN, "--member-global")
    # The owner's machine holds no namespace authority, so the membership
    # names the address the namespace root already issued to this identity.
    lane.redact(invite["token"])
    accepted = _docker(
        "exec", "-i", controller, "aw", "--json", "id", "team", "accept-invite", "--token-stdin",
        "--name", "owner", "--global", "--address", owner["address"], input=invite["token"] + "\n",
    )
    lane.checked(accepted, "accept the controller's invite")
    aw(controller, "init", "--url", AWEB, "--name", "owner", "--do-not-touch-agents-md")
    added = aw(controller, "id", "team", "add-member", "--team", TEAM, "--namespace", DOMAIN,
               "--did", human["did_key"], "--did-aw", principal, "--name", "holder", "--global")
    child = holder.act(principal, "--json", "id", "team", "fetch-cert",
                         "--namespace", DOMAIN, "--team", TEAM, "--cert-id", added["certificate_id"], "--registry", REGISTRY)
    output = holder.answer_passphrases(child)
    child.close()
    assert child.exitstatus == 0, output

    # The apps, as their owner installs them, from their internal origins.
    start_apps(lane, partial(admit_app_member, lane, controller))
    install_apps(lane, controller, owner["did_key"])
    # The holder's machine installs the app host-only: plugin install is not a
    # human act, and with no agent identity here nothing is registered. Then
    # the human connects to this server, so its --human commands reach it.
    aw(holder.container, "plugin", "install", API)
    child = holder.act(principal, "init", "--url", AWEB)
    output = holder.answer_passphrases(child)
    child.close()
    assert child.exitstatus == 0, output

    # The holder registers a passkey on their own machine and exports it.
    child = holder.act(principal, "app", "credential", "register",
                         APP_ID, "--role", ROLE, "--out", "/runtime/holder/export.json")
    output = holder.answer_passphrases(child, until=r"Open this page to continue: (\S+)")
    page = re.search(r"Open this page to continue: (\S+)", output).group(1)
    assert page.startswith(CONSOLE + "/handoff/"), page
    holder.browser(page, "credential", page_check=False)
    child.expect(pexpect.EOF)
    rest = child.before
    child.close()
    assert child.exitstatus == 0, rest
    fingerprint = re.search(r"Fingerprint: ([0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4})", output + rest).group(1)
    exported = json.loads((lane.runtime / "holder" / "export.json").read_text())

    # The designation's governance needs its audit target: the owner
    # activates the apps' hook bindings and waits until they are in effect.
    hooks = activate_hooks(controller, {"secrets": APP_ID, "logs": LOGS_APP_ID})
    installed = hooks["active"]["secrets/production/post-governance-hook"]
    holding = Holding(app_id=APP_ID, installation_id=installed["installation_id"],
                      generation=installed["generation"], team_id=TEAM_ID, role=ROLE, principal=principal)
    designation = Designation(holding=holding, audience=CONSOLE,
                              credential_sha256=credential_sha256(exported["credential"]), contact=CONTACT)
    query = partial(lane.query, "secrets", "secrets")
    baseline = designation_snapshot(query, holding, schema=SECRETS_SCHEMA)

    # The owner signs only for that exact credential: the fingerprint matches.
    shutil.copyfile(lane.runtime / "holder" / "export.json", lane.runtime / "controller" / "export.json")
    command = designate_command(APP_ID, ROLE, principal, "/runtime/controller/export.json", CONTACT)
    result = _docker("exec", controller, *command, timeout=300)
    assert result.returncode == 0, result.stdout + result.stderr
    assert fingerprint in result.stderr, result.stderr
    assert "human-role.designate" in result.stdout
    designated = designation_snapshot(query, holding, schema=SECRETS_SCHEMA)
    assert_designated(baseline, designated, designation)

    # A second designation of the same holding, a fresh act, is refused by
    # the app, and leaves its records as the first one left them.
    code = aw_refused(controller, *command[1:])
    assert code == "owner_required", code
    assert_unchanged(designated, designation_snapshot(query, holding, schema=SECRETS_SCHEMA))

    # The holder holds the role: a session handoff starts for it.
    child = holder.act(principal, "--json", "app", "human", APP_ID, "--help")
    listed = holder.answer_passphrases(child)
    assert "confirm" in listed and "draft-change" in listed, listed

    scopes = signs_in_again_after_a_reissue(lane, controller, holder, human, hooks)
    value = start_upstream(lane)
    secret_id = confirm_native_bearer(
        lane, controller, holder.container, CONSOLE, scopes[APP_ID],
        installed["installation_id"], CONTACT, value,
    )
    agent, requester = create_agent(
        lane, controller, holder.container,
        binary=aw_binary, team=TEAM, domain=DOMAIN, registry=REGISTRY, aweb=AWEB,
    )
    exercise_customer_use(
        lane,
        controller=controller, holder=holder.container,
        agent=agent, agent_principal=requester, owner_principal=principal,
        owner_scope=scopes[APP_ID], reader_scope=scopes[LOGS_APP_ID],
        contact=CONTACT, api=API, console=CONSOLE, logs=LOGS_CONSOLE,
        installation_id=installed["installation_id"], secret_id=secret_id, value=value,
    )


def signs_in_again_after_a_reissue(
    lane: ComposeLane, controller: str, holder: Holder, human: dict, hooks: dict
) -> dict[str, str]:
    """A renewed certificate and credential registration restore passkey login
    for the original Logs reader and Secrets owner holdings."""
    principal = human["id"]
    aw(holder.container, "plugin", "install", LOGS_API)
    holder.run_in_browser(principal, LOGS_CONSOLE, "credential", "app", "credential", "register", LOGS_APP_ID,
                          "--role", READER_ROLE, "--out", "/runtime/holder/logs-export.json")
    shutil.copyfile(lane.runtime / "holder" / "logs-export.json", lane.runtime / "controller" / "logs-export.json")
    designated = _docker("exec", controller, "aw", "app", "role", "designate", LOGS_APP_ID, "--role", READER_ROLE,
                         "--principal", principal, "--credential", "/runtime/controller/logs-export.json", "--yes",
                         timeout=300)
    assert designated.returncode == 0, designated.stdout + designated.stderr
    apps = (
        (LOGS_APP_ID, LOGS_CONSOLE, READER_ROLE, "logs"),
        (APP_ID, CONSOLE, ROLE, "secrets"),
    )
    scopes = {
        app_id: holding_scope(
            hooks["active"][f"{service}/production/post-governance-hook"]["installation_id"],
            TEAM_ID, role, principal,
        )
        for app_id, _, role, service in apps
    }
    for app_id, console, _, _ in apps:
        answer = holder.login(console, scopes[app_id])
        assert answer["status"] == 200, (app_id, answer)

    reissued = aw(controller, "id", "team", "reissue-cert", "holder", "--team", TEAM, "--namespace", DOMAIN,
                  "--did", human["did_key"], "--did-aw", principal, "--global", "--registry", REGISTRY)
    assert reissued["old_certificate_id"] != reissued["new_certificate_id"]
    for app_id, console, _, _ in apps:
        holder.refused_login(console, scopes[app_id])

    holder.run(principal, "--json", "id", "team", "fetch-cert", "--namespace", DOMAIN, "--team", TEAM,
               "--cert-id", reissued["new_certificate_id"], "--registry", REGISTRY, "--force")
    for app_id, console, role, database in apps:
        # Registration refreshes the certificate for the existing holding.
        # The new passkey is never designated or used to sign back in.
        holder.run_in_browser(
            principal, console, "credential", "app", "credential", "register", app_id,
            "--role", role,
            device="recovery-authenticator.json",
        )
        answer = holder.login(console, scopes[app_id])
        schema = "public" if database == "logs" else SECRETS_SCHEMA
        certificate_id = sql_literal(reissued["new_certificate_id"])
        scope = sql_literal(scopes[app_id])
        renewed = lane.query(
            "secrets", database,
            f"SELECT convert_from(certificate, 'UTF8')::jsonb->>'certificate_id' = {certificate_id}"
            f" FROM {schema}.role_holdings WHERE b3_scope = {scope} AND ended_in IS NULL",
        ) == "t"
        assert answer["status"] == 200 and renewed, (app_id, answer, renewed)
    return scopes


def aweb_answer(machine: str, cwd: str, *args: str) -> dict:
    """``aweb --json`` on ``machine`` in ``cwd``, which must succeed; its one JSON answer.
    Nothing reads its input, so a prompt finds no terminal."""
    result = _docker("exec", "-w", cwd, machine, "aweb", "--json", *args, timeout=300)
    assert result.returncode == 0, (args, result.stdout, result.stderr)
    return json.loads(result.stdout)


def found_with_aweb(lane: ComposeLane, *finish_flags: str) -> dict:
    """A founder, with the released aweb, creates the organisation of their
    own domain on the lane's registry, with the lane's server built from the
    commit that release was built from; ``finish_flags`` join the create command prepare shows. Returns
    the founder's machine, working folder, protected home and create's answer."""
    released = os.environ.get("NAAPP_AWEB_BINARY")
    assert released, "set NAAPP_AWEB_BINARY to the pinned Linux aweb release"
    founder = lane.machine("founder", aweb_binary=Path(released))
    pinned = {
        flag: subprocess.check_output([str(REPO / "scripts/install-aweb.sh"), flag], text=True).strip()
        for flag in ("--version", "--commit")
    }
    version = lane.checked(_docker("exec", founder, "aweb", "version"), "inspect released aweb")
    assert version.splitlines()[0] == f"aweb {pinned['--version']}", version
    assert pinned["--commit"] in version, version

    cwd = f"{machine_dir('founder')}/org"
    (lane.runtime / "founder" / "org").mkdir(mode=0o700)
    home = f"{machine_dir('founder')}/founder-home"
    prepared = aweb_answer(
        founder, cwd, "org", "prepare", "--root-domain", DOMAIN, "--registry", REGISTRY, "--home", home,
    )
    assert (prepared["status"], prepared["code"]) == ("pending", "dns_pending"), prepared
    assert prepared["dns"]["name"] == f"_awid.{DOMAIN}", prepared

    # The founder adds the record prepare showed: the lane's DNS serves it.
    controller = re.fullmatch(
        rf"awid=v1; controller=(did:key:\S+); registry={re.escape(REGISTRY)};", prepared["dns"]["value"],
    )
    assert controller, prepared["dns"]
    lane.publish_awid_txt(DOMAIN, controller[1], registry=REGISTRY)
    await_awid_txt(founder, DOMAIN, controller[1])

    finish = shlex.split(prepared["finish_command"])
    assert finish[:4] == ["aweb", "org", "create", "--root-domain"] and finish[5] == "NAME", finish
    finish[5] = "founders"
    created = aweb_answer(founder, cwd, *finish[1:], *finish_flags)
    assert (created["status"], created["code"]) == ("created", "organisation_ready"), created
    for field in ("founder_id", "admin_team_id", "registry_url", "dns", "admin_certificate"):
        assert created[field] == prepared[field], field
    return {"machine": founder, "cwd": cwd, "home": home, "created": created, "controller": controller[1]}


def test_a_founder_creates_an_own_domain_organisation_with_aweb(lane: ComposeLane) -> None:
    """The first step on the new stack: with the released aweb, a founder
    creates the organisation of their own domain on the lane's registry."""
    founding = found_with_aweb(lane)
    namespace = lane.http(founding["machine"], "GET", f"{REGISTRY}/v1/namespaces/{DOMAIN}")
    assert namespace.status_code == 200, namespace.text
    assert namespace.json()["controller_did"] == founding["controller"], namespace.json()
    definition = (lane.runtime / "founder" / "org" / "aweb-org.yaml").read_text()
    assert f"organization: {DOMAIN}\n" in definition, definition


def admit_with_aweb(lane: ComposeLane, founding: dict, name: str, home: Path) -> dict:
    """A member of the team by the founder's own commands: an address of the
    domain, created into its standing home ``home`` (under the founder's
    machine folder) with the founding's controller, the founder's admission
    with the team key the founding retained, and the member's own fetch of
    its certificate. Returns the home as the machine names it, the member's
    keys, its key's PEM and its certificate's path on the runner."""
    machine, cwd, founder_home = founding["machine"], founding["cwd"], founding["home"]
    named = f"/runtime/{home.relative_to(lane.runtime)}"
    created = aweb_answer(machine, cwd, "--identity-home", named, "id", "create", "--name", name,
                          "--domain", DOMAIN, "--founder-home", founder_home)
    added = aweb_answer(machine, cwd, "id", "team", "add-member", "--team", TEAM, "--namespace", DOMAIN,
                        "--member", f"{DOMAIN}/{name}", "--founder-home", founder_home)
    fetched = aweb_answer(machine, cwd, "--identity-home", named, "id", "team", "fetch-cert",
                          "--namespace", DOMAIN, "--team", TEAM, "--cert-id", added["certificate_id"])
    assert (fetched["team_id"], fetched["alias"]) == (TEAM_ID, name), fetched
    certificate = Path(fetched["cert_path"])
    certificate = lane.runtime / certificate.relative_to("/runtime") if certificate.is_absolute() else home / certificate
    return {"home": named, "did_key": created["did_key"], "did_aw": created["did_aw"],
            "pem": (home / "signing.key").read_text(), "certificate": certificate}


def register_with_aweb(lane: ComposeLane, founding: dict, installer: str, app_id: str, role: str,
                       console: str, export: str) -> str:
    """The founder, at their own terminal, registers a passkey for an app
    role: aweb opens the app's handoff page, the founder's Chromium creates
    the passkey there and returns to aweb's loopback, and aweb writes the
    export. Returns the fingerprint aweb showed."""
    child = pexpect.spawn(
        "docker",
        ["exec", "-it", "-w", founding["cwd"], founding["machine"], "aweb", "--team", TEAM_ID,
         "app", "credential", "register", app_id, "--role", role, "--app-home", installer, "--out", export],
        encoding="utf-8", timeout=180, echo=False,
    )
    found = child.expect([r"Open this page to continue: (\S+)", pexpect.EOF])
    shown = child.before + (child.match.group(0) if found == 0 else "")
    assert found == 0, shown
    page = child.match.group(1)
    assert page.startswith(console + "/handoff/"), page
    report = chromium_credential(lane, founding["machine"], page, home="founder")
    assert report["states"] == ["ready", "navigated"] and report["credentials"] == 1, report
    child.expect(pexpect.EOF)
    shown += child.before
    child.close()
    assert child.exitstatus == 0, shown
    fingerprint = re.search(r"Fingerprint: ([0-9a-f]{4}(?: [0-9a-f]{4}){3})", shown)
    assert fingerprint, shown
    return fingerprint.group(1)


def designate_with_aweb(founding: dict, installer: str, app_id: str, role: str, export: str,
                        *extra: str) -> subprocess.CompletedProcess[str]:
    """The owner's designation of the founder as holder of an app role with
    that exact export, signed with the team key the founding retained."""
    return _docker("exec", "-w", founding["cwd"], founding["machine"], "aweb", "--json",
                   "--identity-home", installer, "app", "role", "designate", app_id, "--role", role,
                   "--principal", founding["created"]["founder_id"], "--credential", export, *extra,
                   "--founder-home", founding["home"], "--yes", timeout=300)


def founder_holding_roles(lane: ComposeLane) -> dict:
    """The organisation's founder, with the released aweb alone: the team's
    agent installs Secrets and Logs, the founder activates their audit
    bindings, registers their own console passkeys in Chromium and holds
    secrets.owner and logs.reader. Returns the founding, the agent's home and
    the founder's holding scope on each console."""
    founding = found_with_aweb(lane, "--service", AWEB)
    machine, founder = founding["machine"], founding["created"]["founder_id"]
    folder = lane.runtime / "founder"

    def admit(name: str, home: Path) -> tuple[str, Path]:
        member = admit_with_aweb(lane, founding, name, folder / name)
        return member["pem"], member["certificate"]

    start_apps(lane, admit)
    # The team's agent, in its own standing home, connected to the team's
    # server; the operator makes it the owner of the team's installations,
    # and it installs both apps from their internal origins.
    agent = admit_with_aweb(lane, founding, "installer", folder / "installer")
    installer = agent["home"]
    aweb_answer(machine, founding["cwd"], "--identity-home", installer, "team", "connect",
                "--service", AWEB, "--team", TEAM_ID)
    grant_install_owner(lane, agent["did_key"])
    for origin in (API, LOGS_API):
        installed = aweb_answer(machine, founding["cwd"], "--identity-home", installer, "plugin", "install", origin)
        assert installed["approved"], installed
        assert installed["provenance"]["registered_team"] == TEAM_ID, installed

    hooks = activate_hooks(machine, {"secrets": APP_ID, "logs": LOGS_APP_ID},
                           client=("aweb", "--identity-home", installer),
                           signer=("--founder-home", founding["home"]))
    installations = {
        app_id: hooks["active"][f"{service}/production/post-governance-hook"]
        for app_id, service in ((APP_ID, "secrets"), (LOGS_APP_ID, "logs"))
    }

    # secrets.owner: the founder's passkey, and the owner's designation of
    # exactly that credential, checked in Secrets' own tables.
    export = f"{machine_dir('founder')}/secrets-export.json"
    fingerprint = register_with_aweb(lane, founding, installer, APP_ID, ROLE, CONSOLE, export)
    exported = json.loads((folder / "secrets-export.json").read_text())
    holding = Holding(app_id=APP_ID, installation_id=installations[APP_ID]["installation_id"],
                      generation=installations[APP_ID]["generation"], team_id=TEAM_ID, role=ROLE,
                      principal=founder)
    designation = Designation(holding=holding, audience=CONSOLE,
                              credential_sha256=credential_sha256(exported["credential"]), contact=CONTACT)
    query = partial(lane.query, "secrets", "secrets")
    baseline = designation_snapshot(query, holding, schema=SECRETS_SCHEMA)
    designated = designate_with_aweb(founding, installer, APP_ID, ROLE, export, "--notice-contact", CONTACT)
    assert designated.returncode == 0, designated.stdout + designated.stderr
    assert fingerprint in designated.stderr, designated.stderr
    assert_designated(baseline, designation_snapshot(query, holding, schema=SECRETS_SCHEMA), designation)

    # logs.reader, the same way, for the founder to read the audit.
    logs_export = f"{machine_dir('founder')}/logs-export.json"
    fingerprint = register_with_aweb(lane, founding, installer, LOGS_APP_ID, READER_ROLE, LOGS_CONSOLE, logs_export)
    designated = designate_with_aweb(founding, installer, LOGS_APP_ID, READER_ROLE, logs_export)
    assert designated.returncode == 0, designated.stdout + designated.stderr
    assert fingerprint in designated.stderr, designated.stderr
    scopes = {
        console: holding_scope(installations[app_id]["installation_id"], TEAM_ID, role, founder)
        for app_id, console, role in ((APP_ID, CONSOLE, ROLE), (LOGS_APP_ID, LOGS_CONSOLE, READER_ROLE))
    }
    return {"founding": founding, "installer": installer, "scopes": scopes}


def probed(lane: ComposeLane, service: str, script: str, target: str) -> str:
    """The one word ``script`` prints inside the lane's ``service``; the
    probe itself must succeed, so a broken probe is never read as a refusal."""
    result = lane.compose("exec", "-T", service, "/app/.venv/bin/python", "-c", script, target)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout.strip()


def resolution(lane: ComposeLane, service: str, name: str) -> str:
    """"resolved" or "unresolved": ``name`` inside the lane's ``service``."""
    return probed(lane, service, (
        "import socket, sys\n"
        "try:\n    socket.getaddrinfo(sys.argv[1], 443); print('resolved')\n"
        "except socket.gaierror:\n    print('unresolved')\n"
    ), name)


def connection(lane: ComposeLane, service: str, address: str) -> str:
    """"connected" or "refused": a TCP connection from the lane's
    ``service`` to ``address`` on 443."""
    return probed(lane, service, (
        "import socket, sys\n"
        "try:\n    socket.create_connection((sys.argv[1], 443), timeout=5).close(); print('connected')\n"
        "except OSError:\n    print('refused')\n"
    ), address)


def test_the_founder_installs_the_apps_and_holds_their_roles_with_aweb(lane: ComposeLane) -> None:
    """The founder holds both roles with aweb alone, and the passkeys
    Chromium keeps sign them in to both consoles. The lane opted into no
    egress: Secrets can neither resolve the public echo nor reach it."""
    roles = founder_holding_roles(lane)
    for console, scope in roles["scopes"].items():
        signed = chromium(lane, roles["founding"]["machine"], console, scope, "signin", home="founder")
        assert signed == {"state": "signed-in"}, (console, signed)
    assert resolution(lane, "secrets", ECHO) == "unresolved"
    assert connection(lane, "secrets", socket.gethostbyname(ECHO)) == "refused"


def wake_echo() -> None:
    """The public echo, woken from the runner: GET until it answers 200,
    within a limit. A down echo fails here, loudly, before the journey."""
    deadline = time.monotonic() + ECHO_WAKE_SECONDS
    while True:
        try:
            with urllib.request.urlopen(f"https://{ECHO}/", timeout=30) as answer:
                if answer.status == 200:
                    return
        except (urllib.error.URLError, TimeoutError) as error:
            failure = repr(error)
        else:
            failure = f"HTTP {answer.status}"
        assert time.monotonic() < deadline, f"the public echo https://{ECHO}/ is down: {failure}"
        time.sleep(2)


@pytest.mark.public_egress(ECHO)
def test_a_team_agent_uses_the_owners_credential_and_the_reader_sees_it(lane: ComposeLane) -> None:
    """The browser journey, end to end on the released aweb: the owner adds a
    credential on the one page in its five counted steps; the team's agent
    uses it with aweb secrets request; the echo receives exactly the
    Authorization Secrets injects; and the reader reads the use in the Logs
    console in Chromium. Test values only."""
    wake_echo()
    roles = founder_holding_roles(lane)
    machine, installer = roles["founding"]["machine"], roles["installer"]
    # The opt-in: Secrets resolves the echo's exact name and nothing else.
    assert resolution(lane, "secrets", ECHO) == "resolved"
    assert resolution(lane, "secrets", ECHO.split(".", 1)[1]) == "unresolved"

    value = secrets.token_urlsafe(24)
    lane.redact(value)
    ref = f"echo-{secrets.token_hex(4)}"
    path = f"/aehy/{secrets.token_hex(8)}"
    destination = f"https://{ECHO}{path}"
    added = chromium(lane, machine, CONSOLE, roles["scopes"][CONSOLE], "add-credential", home="founder",
                     ref=ref, value=value, destination=destination)
    assert added == {"state": "applied", "steps": 5}, added

    before = audit_watermark(lane)
    request_id = secrets.token_hex(16)
    use = lane.runtime / "founder" / "use.json"
    use.write_text(json.dumps({"method": "GET", "url": destination}))
    use.chmod(0o644)
    used = _docker("exec", "-w", roles["founding"]["cwd"], machine, "aweb", "--identity-home", installer,
                   "secrets", "request", "--secret", ref, "--request_id", request_id,
                   "--body-file", f"{machine_dir('founder')}/use.json", timeout=300)
    assert value not in used.stdout + used.stderr
    assert used.returncode == 0, used.stdout + used.stderr
    reply = json.loads(used.stdout)
    assert (reply["state"], reply["request_id"], reply["result"]["status"]) == ("completed", request_id, 200), reply
    body = reply["result"]["body"]
    echoed = json.loads(body) if isinstance(body, str) else body
    assert (echoed["method"], echoed["path"]) == ("GET", path), echoed
    injected = hashlib.sha256(f"Bearer {value}".encode()).hexdigest()
    assert echoed["credentials"]["authorization"] == [injected], echoed

    source = audit_events(lane, before)
    audit = chromium(lane, machine, LOGS_CONSOLE, roles["scopes"][LOGS_CONSOLE], "read-audit", home="founder",
                     event_ids=list(source))
    assert value not in json.dumps(audit)
    assert {event_id: event["hook"] for event_id, event in audit.items()} == source
    uses = [event["payload"] for event in audit.values()
            if event["hook"] == "post-secret-use-hook" and event["payload"].get("use_ref") == reply["request_ref"]]
    assert [event["action"] for event in uses] == ["admitted", "dispatching", "completed"], uses
