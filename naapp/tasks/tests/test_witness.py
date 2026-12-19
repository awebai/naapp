"""Tasks' witness, against the real AWID and coordination server.

The team is prepared as B7 prepares it: created by its namespace controller,
private, its server published and Tasks installed there. The witness then
checks it cold with no registry credential, given the member's certificate
and key as files or the member's standing home. The homes here are written as
the reader's ported Go tests write them (test_member_home): component
evidence of the witness's path through a home, not of a home aw wrote.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import io
import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aweb_member_home as member_home
import pytest
import yaml
from aweb_member_home import INSTALLED_CHAIN_FILE
from aweb_naapp_testing import Member
from aweb_naapp_testing.human_members import human_namespace
from aweb_naapp_testing.server import coordination_server
from awid.did import did_key_from_signing_key
from awid.id_certificates import id_certificate_signing_bytes
from awid.signing import canonical_json_bytes
from awid.standing_clock import TimeInterval
from awid_service.testing import REGISTRY_URL, dns_naming
from nacl.signing import SigningKey

import witness
from aweb_tasks.config import TasksSettings

from .deployment import TEST_APP_ID, served_manifest, write_key_files
from .test_app import ALL_SCOPES, DOMAIN, NAMESPACE_KEY, ORIGIN, install, team_members
from .test_member_home import (
    certificate_path,
    make_standing_home,
    save_signing_key,
    save_teams,
    write_file,
)
from .test_member_standing import configure_standing
from .test_member_standing import coordination_registry as coordination_registry


@pytest.fixture(autouse=True)
def standing_cutover(request, monkeypatch, tmp_path):
    """Past the cutover; the registry issues standing unless the test is marked
    ``no_standing_issued``."""
    configure_standing(
        monkeypatch, tmp_path, issue=request.node.get_closest_marker("no_standing_issued") is None
    )


def member_files(tmp_path: Path, member: Member) -> tuple[Path, Path]:
    certificate = tmp_path / "member-certificate.json"
    certificate.write_text(json.dumps(member.certificate()))
    key = tmp_path / "member-key.pem"
    key.write_bytes(
        b"-----BEGIN ED25519 PRIVATE KEY-----\n"
        + base64.b64encode(bytes(member.member_key))
        + b"\n-----END ED25519 PRIVATE KEY-----\n"
    )
    return certificate, key


@pytest.fixture(params=["", "/api"], ids=["at-origin", "mounted-under-api"])
async def pilot(request, coordination_registry, test_db_factory, monkeypatch, tmp_path):
    """The team's server, at its origin or mounted under /api as the pilot's is:
    its record publishes the mounted base, and its origin is the pilot origin."""
    async with coordination_server(
        coordination_registry, test_db_factory, monkeypatch, tmp_path / "pilot",
        mount=request.param,
    ) as coordination:
        yield coordination


async def private_team(coordination, member: Member) -> None:
    """``member``'s team, private and made by its namespace controller."""
    await coordination.registry.add_team(
        member.team_id, member.team_did_key, visibility="private",
        namespace_controller=NAMESPACE_KEY,
    )


async def installed(coordination, test_db_factory, tmp_path, member: Member) -> TasksSettings:
    """``member``'s server published, the member connected and Tasks
    installed there; the Tasks settings the witness runs with."""
    await coordination.publish_server(member)
    await coordination.connect(member)
    key_files = write_key_files(tmp_path)
    await install(
        coordination.server.db.get_manager("aweb"), member.team_id,
        served_manifest(key_files, origin=ORIGIN), ALL_SCOPES,
    )
    db = await test_db_factory.create_db(suffix="tasks_witness")
    return TasksSettings(
        _env_file=None, database_url=db.config.get_dsn(), db_schema=db.schema,
        app_id=TEST_APP_ID, public_origin=ORIGIN, awid_registry_url=REGISTRY_URL,
        app_key_files=key_files, **coordination.site.settings(),
    )


def team_argv(coordination, member: Member) -> list[str]:
    name, domain = member.team_id.split(":", 1)
    return [
        "--registry-url", REGISTRY_URL, "--pilot-origin", coordination.server.url,
        "--team-domain", domain, "--team-name", name,
    ]


@pytest.fixture
async def prepared(pilot, test_db_factory, tmp_path) -> dict[str, Any]:
    coordination = pilot
    """A private team made by its namespace controller, with Tasks installed
    at its published server, and the Tasks settings the witness runs with."""
    (member,) = team_members("witness", ["wendy"])
    await private_team(coordination, member)
    await coordination.registry.add_certificate(member.certificate(), team_key=member.team_key)
    settings = await installed(coordination, test_db_factory, tmp_path, member)
    certificate, key = member_files(tmp_path, member)
    return {
        "team_id": member.team_id,
        "settings": settings,
        "argv": [
            *team_argv(coordination, member),
            "--member-certificate", str(certificate), "--member-key", str(key),
        ],
    }


async def agent_with_chain(coordination, holder: Member, agent: Member) -> dict[str, Any]:
    """``agent`` registered as an agent identity under ``holder``, a human of
    the team's namespace, with ``agent``'s team certificate published; its
    installed chain. The chain is built as
    naapp-lib/tests/console/test_handoff_direct_child_start.py:42-63 builds it."""
    async with human_namespace(coordination.registry, DOMAIN) as namespace:
        human = await namespace.register(holder)
        agent_id = (await human.client.register_did(agent.did_key, bytes(agent.member_key))).did_aw
        agent.extra_cert_fields = {"member_did_aw": agent_id}
        fields = {
            "v": 1, "type": "aweb.id-certificate", "id": agent_id, "domain": DOMAIN,
            "parent": {"kind": "identity", "id": human.principal}, "kind": "agent",
            "issuer_key": holder.did_key,
            "issued_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        bundle = {"v": 1, "type": "aweb.id-chain",
                  "certificates": [human.identity, signed_id_certificate(fields, holder.member_key)]}
        await human.client.register_id_certificate(
            bundle, signer=lambda payload: (agent.did_key, agent.member_key.sign(payload).signature),
            expected_head=None, invitation_id=None,
        )
    await coordination.registry.add_certificate(agent.certificate(), team_key=agent.team_key)
    return bundle


def signed_id_certificate(fields: dict[str, Any], key: SigningKey) -> dict[str, Any]:
    signature = key.sign(id_certificate_signing_bytes(fields)).signature
    return {"certificate": fields, "signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode()}


def root_agent_chain(member: Member) -> dict[str, Any]:
    """``member``'s chain as a local identity: one agent certificate for its
    did:key, issued by the team's namespace controller, as the public
    humanless-root-agent vector (aweb 81d110e4
    docs/vectors/id-certificates-v1.json) is."""
    fields = {
        "v": 1, "type": "aweb.id-certificate", "id": member.did_key, "domain": DOMAIN,
        "parent": {"kind": "namespace", "id": DOMAIN}, "kind": "agent",
        "issuer_key": did_key_from_signing_key(bytes(NAMESPACE_KEY)),
        "issued_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return {"v": 1, "type": "aweb.id-chain", "certificates": [signed_id_certificate(fields, NAMESPACE_KEY)]}


def write_member_home(root: Path, member: Member, chain: dict[str, Any] | None, *, base: str) -> Path:
    """A standing home holding ``member``'s connected membership, as the
    reader's ported Go tests write one: the marker, the signing key, the
    identity (with a stable ID only when the member registered one), the one
    membership and its certificate, the workspace binding and the installed
    chain in canonical JSON, as aw installs it."""
    make_standing_home(root)
    save_signing_key(root / "signing.key", bytes(member.member_key))
    stable_id = member.extra_cert_fields.get("member_did_aw")
    write_file(root / "identity.yaml", yaml.safe_dump({
        "did": member.did_key, **({"stable_id": stable_id} if stable_id else {}),
        "custody": "self", "identity_scope": "local", "registry_url": REGISTRY_URL,
    }, sort_keys=False))
    cert = certificate_path(member.team_id)
    save_teams(root, [{"team_id": member.team_id, "alias": member.alias, "cert_path": cert,
                       "registry_url": REGISTRY_URL, "aweb_url": base}], active=member.team_id)
    write_file(root / cert, json.dumps(member.certificate(), indent=2) + "\n")
    write_file(root / "workspace.yaml", yaml.safe_dump({
        "aweb_url": base,
        "memberships": [{"team_id": member.team_id, "alias": member.alias, "cert_path": cert}],
    }, sort_keys=False))
    if chain is not None:
        write_file(root / INSTALLED_CHAIN_FILE, canonical_json_bytes(chain))
    return root


def read_only(root: Path) -> None:
    """The home as a read-only mount presents it: nothing in it writable."""
    for path in sorted(root.rglob("*"), reverse=True):
        path.chmod(0o500 if path.is_dir() else 0o400)
    root.chmod(0o500)


def contents(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


@pytest.fixture
async def through_home(pilot, test_db_factory, tmp_path) -> dict[str, Any]:
    """The prepared team, its member an agent under a human of the team's
    namespace, given to the witness as its standing home."""
    coordination = pilot
    holder, member = team_members("witness", ["hana", "wendy"])
    await private_team(coordination, holder)
    chain = await agent_with_chain(coordination, holder, member)
    settings = await installed(coordination, test_db_factory, tmp_path, member)
    home = write_member_home(tmp_path / "member-home", member, chain, base=coordination.base)
    yield {
        "team_id": member.team_id,
        "member": member,
        "holder_chain": {"v": 1, "type": "aweb.id-chain", "certificates": chain["certificates"][:1]},
        "home": home,
        "settings": settings,
        "argv": [*team_argv(coordination, member), "--member-home", str(home)],
    }
    for path in [home, *home.rglob("*")]:
        if path.is_dir():
            path.chmod(0o700)


@pytest.fixture
async def through_local_home(pilot, test_db_factory, tmp_path) -> dict[str, Any]:
    """The prepared team, its member a local identity with no stable ID,
    given to the witness as its standing home."""
    coordination = pilot
    (member,) = team_members("witness", ["wendy"])
    await private_team(coordination, member)
    await coordination.registry.add_certificate(member.certificate(), team_key=member.team_key)
    settings = await installed(coordination, test_db_factory, tmp_path, member)
    home = write_member_home(tmp_path / "member-home", member, root_agent_chain(member), base=coordination.base)
    yield {
        "team_id": member.team_id,
        "member": member,
        "home": home,
        "settings": settings,
        "argv": [*team_argv(coordination, member), "--member-home", str(home)],
    }
    for path in [home, *home.rglob("*")]:
        if path.is_dir():
            path.chmod(0o700)


async def stored_events(coordination, prepared: dict[str, Any]) -> list[str]:
    rows = await coordination.server.db.get_manager("aweb").fetch_all(
        "SELECT event_type FROM {{tables.app_events}} WHERE team_id = $1", prepared["team_id"]
    )
    return [row["event_type"] for row in rows]


def exact_now() -> TimeInterval:
    """The witness's standing clock in tests: the wall time, taken as exact."""
    now = datetime.now(UTC)
    return TimeInterval(now, now, "test clock")


async def run(coordination, prepared: dict[str, Any], *, controller: SigningKey = NAMESPACE_KEY,
              settings: TasksSettings | None = None,
              argv: list[str] | None = None) -> tuple[int, list[str]]:
    out = io.StringIO()
    status = await witness.run(
        argv if argv is not None else prepared["argv"],
        settings=settings or prepared["settings"], out=out,
        awid_transport=coordination.registry.transport,
        awid_txt_resolver=dns_naming(DOMAIN, controller),
        resolver=coordination.site.resolver(),
        standing_clock=exact_now,
    )
    return status, out.getvalue().splitlines()


async def test_the_witness_passes_a_prepared_private_team_with_no_registry_credential(
    pilot, prepared
) -> None:
    status, lines = await run(pilot, prepared)

    assert status == 0, lines
    assert [line.split()[:2] for line in lines] == [
        ["ok", "key_act"], ["ok", "certificate"], ["ok", "team_server"], ["ok", "grant"],
        ["ok", "standing"], ["ok", "egress"],
    ]
    # The team's server stored the one event the witness sent it.
    assert await stored_events(pilot, prepared) == [f"{TEST_APP_ID}/task.status"]


@pytest.mark.no_standing_issued
async def test_the_witness_refuses_a_member_without_standing_before_any_effect(
    pilot, prepared
) -> None:
    status, lines = await run(pilot, prepared)

    assert status == 1
    assert lines[-1] == "refused standing standing_not_issued"
    assert await stored_events(pilot, prepared) == []


async def test_the_witness_refuses_a_key_act_dns_does_not_name(pilot, prepared) -> None:
    status, lines = await run(pilot, prepared, controller=SigningKey.generate())

    assert (status, lines) == (1, ["refused key_act team_key_unverified"])


async def test_the_witness_needs_the_tasks_service_token_unset(pilot, prepared) -> None:
    settings = prepared["settings"].model_copy(
        update={"awid_service_token": "a-service-token-of-at-least-32-bytes"}
    )

    status, lines = await run(pilot, prepared, settings=settings)

    assert status == 2
    assert lines[0].startswith("error: ")


# -- Through the member's standing home -----------------------------------------


def replaced(argv: list[str], flag: str, value: str) -> list[str]:
    at = argv.index(flag)
    return [*argv[: at + 1], value, *argv[at + 2 :]]


async def passes_through_a_read_only_home(pilot, given: dict[str, Any]) -> None:
    home = given["home"]
    before = contents(home)
    read_only(home)

    status, lines = await run(pilot, given)

    assert status == 0, lines
    assert [line.split()[:2] for line in lines] == [
        ["ok", "key_act"], ["ok", "certificate"], ["ok", "team_server"], ["ok", "grant"],
        ["ok", "standing"], ["ok", "egress"],
    ]
    assert f"member={given['member'].did_key}" in lines[1]
    assert await stored_events(pilot, given) == [f"{TEST_APP_ID}/task.status"]
    assert contents(home) == before


async def test_the_witness_passes_through_a_read_only_member_home(pilot, through_home) -> None:
    await passes_through_a_read_only_home(pilot, through_home)


async def test_the_witness_passes_through_a_read_only_local_member_home(pilot, through_local_home) -> None:
    assert "stable_id" not in (through_local_home["home"] / "identity.yaml").read_text()
    await passes_through_a_read_only_home(pilot, through_local_home)


@pytest.mark.parametrize(
    ("record", "edit"),
    [
        pytest.param("workspace.yaml", lambda text: "aweb_url: https://other.example/api\n" + text,
                     id="repeated key"),
        pytest.param("teams.yaml", lambda text: text.replace("memberships:\n", "memberships: [\n", 1),
                     id="unterminated sequence"),
    ],
)
async def test_the_witness_refuses_a_record_go_does_not_decode_before_any_remote_work(
    pilot, through_home, record, edit
) -> None:
    home = through_home["home"]
    write_file(home / record, edit((home / record).read_text()))

    status, lines = await run(pilot, through_home)

    assert (status, lines) == (1, ["refused certificate credentials_unreadable"])


@pytest.mark.parametrize(
    "marker",
    [
        pytest.param('{"type":"aweb-standing-home","vers\u0130on":1}', id="dotted I"),
        pytest.param('{"type":"aweb-standing-home","vers\u0131on":1}', id="dotless I"),
    ],
)
async def test_the_witness_refuses_a_marker_go_does_not_recognize_before_any_remote_work(
    pilot, through_home, marker
) -> None:
    write_file(through_home["home"] / member_home.MARKER_FILE, marker + "\n")

    status, lines = await run(pilot, through_home)

    assert (status, lines) == (1, ["refused certificate home_unrecognized"])


@pytest.mark.parametrize(
    "spelling",
    [
        pytest.param("{parent}/./{name}", id="dot component"),
        pytest.param("{parent}//{name}", id="repeated separator"),
        pytest.param("/{parent}/{name}", id="leading double separator"),
    ],
)
async def test_the_witness_refuses_a_home_path_that_is_not_clean_before_any_remote_work(
    pilot, through_home, spelling
) -> None:
    home = through_home["home"]
    argv = replaced(through_home["argv"], "--member-home", spelling.format(parent=home.parent, name=home.name))

    status, lines = await run(pilot, through_home, argv=argv)

    assert (status, lines) == (1, ["refused certificate home_selection_invalid"])


@pytest.mark.parametrize(
    ("flag", "value", "code"),
    [
        ("--registry-url", "https://other-registry.example", "registry_pin_mismatch"),
        ("--pilot-origin", "https://other-pilot.example", "service_binding_mismatch"),
        ("--team-name", "other-team", "not_a_member"),
    ],
)
async def test_the_witness_refuses_a_home_bound_elsewhere_before_any_remote_work(
    pilot, through_home, flag, value, code
) -> None:
    argv = replaced(through_home["argv"], flag, value)

    status, lines = await run(pilot, through_home, argv=argv)

    assert (status, lines) == (1, [f"refused certificate {code}"])


async def test_the_witness_refuses_a_home_without_a_creator_chain_before_any_remote_work(
    pilot, through_home
) -> None:
    (through_home["home"] / INSTALLED_CHAIN_FILE).unlink()

    status, lines = await run(pilot, through_home)

    assert (status, lines) == (1, ["refused certificate chain_required"])


async def test_the_witness_refuses_a_home_whose_chain_is_another_identitys(
    pilot, through_home
) -> None:
    write_file(through_home["home"] / INSTALLED_CHAIN_FILE, canonical_json_bytes(through_home["holder_chain"]))

    status, lines = await run(pilot, through_home)

    assert status == 1
    assert [line.split()[:2] for line in lines[:-1]] == [["ok", "key_act"]]
    assert lines[-1] == "refused certificate chain_invalid"
    assert await stored_events(pilot, through_home) == []


async def test_the_witness_refuses_a_home_bound_to_another_base_of_the_pilot(
    pilot, through_home
) -> None:
    home = through_home["home"]
    other_base = pilot.server.url + "/elsewhere"
    for record in ("workspace.yaml", "teams.yaml"):
        text = (home / record).read_text()
        write_file(home / record, text.replace(f"aweb_url: {pilot.base}\n", f"aweb_url: {other_base}\n"))
    assert f"aweb_url: {other_base}" in (home / "teams.yaml").read_text()

    status, lines = await run(pilot, through_home)

    assert status == 1
    assert [line.split()[:2] for line in lines[:-1]] == [["ok", "key_act"], ["ok", "certificate"]]
    assert lines[-1] == "refused team_server home_other_server"


@pytest.mark.parametrize(
    "extra",
    [
        pytest.param(["--member-key", os.devnull], id="home and key file"),
        pytest.param(None, id="neither"),
    ],
)
async def test_the_witness_takes_the_home_or_the_file_pair(pilot, through_home, extra) -> None:
    argv = through_home["argv"]
    argv = [*argv, *extra] if extra is not None else argv[: argv.index("--member-home")]

    status, lines = await run(pilot, through_home, argv=argv)

    assert status == 2
    assert lines[0].startswith("error: ")


# -- In the Tasks image ---------------------------------------------------------

WITNESS_MOUNT = Path(witness.__file__).resolve().parent
READER_MOUNT = Path(member_home.__file__).resolve().parent


def mounted_modules(mount: Path) -> set[str]:
    """The top-level names a directory on PYTHONPATH makes importable."""
    return {
        path.stem if path.suffix == ".py" else path.name
        for path in mount.iterdir()
        if (path.suffix == ".py" and path.is_file()) or (path / "__init__.py").is_file()
    }


def test_the_two_mounts_add_only_the_witness_and_its_reader() -> None:
    """Dispatch mounts naapp/tasks/witness at /witness and
    naapp-lib/testing/src at /testing, read-only, on PYTHONPATH ahead of the
    image's own packages: they hold only the witness, its reader and the test
    package the witness never imports, so neither can shadow what the image
    installs."""
    assert mounted_modules(WITNESS_MOUNT) == {"witness"}
    assert mounted_modules(READER_MOUNT) == {"aweb_member_home", "aweb_naapp_testing"}


def test_the_witness_imports_the_product_from_outside_the_mounts(tmp_path: Path) -> None:
    """Run as Dispatch runs it, with the two mounts on PYTHONPATH and neither
    the working directory nor the script's on the path, every module the
    witness and its reader import, other than themselves and the standard
    library, comes from the installed environment and not from a mount."""
    imported: set[str] = set()
    for source in (Path(witness.__file__), Path(member_home.__file__)):
        tree = ast.parse(source.read_text())
        imported |= {
            (node.module if isinstance(node, ast.ImportFrom) else alias.name).split(".")[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.Import | ast.ImportFrom)
            and not (isinstance(node, ast.ImportFrom) and node.level)
            for alias in node.names
        }
    product = sorted(imported - sys.stdlib_module_names - {"__future__", "aweb_member_home"})
    assert {"aweb_naapp", "aweb_tasks", "awid", "yaml"} <= set(product)
    probe = (
        "import importlib, json, sys\n"
        "names = sys.argv[1:]\n"
        "print(json.dumps({n: importlib.import_module(n).__file__ for n in names}))\n"
    )
    ran = subprocess.run(
        [sys.executable, "-c", probe, "witness", "aweb_member_home", *product],
        cwd=tmp_path, capture_output=True, text=True, check=True,
        env={"PATH": os.environ["PATH"], "PYTHONSAFEPATH": "1",
             "PYTHONPATH": f"{WITNESS_MOUNT}{os.pathsep}{READER_MOUNT}"},
    )
    files = {name: Path(path).resolve() for name, path in json.loads(ran.stdout).items()}
    assert files["witness"].parent == WITNESS_MOUNT
    assert files["aweb_member_home"].parent == READER_MOUNT
    for name in product:
        assert not files[name].is_relative_to(WITNESS_MOUNT), name
        assert not files[name].is_relative_to(READER_MOUNT), name
