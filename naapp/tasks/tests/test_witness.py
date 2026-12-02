"""Tasks' witness, against the real AWID and coordination server.

The team is prepared as B7 prepares it: created by its namespace controller,
private, its server published and Tasks installed there. The witness then
checks it cold with no registry credential.
"""

from __future__ import annotations

import base64
import io
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from aweb_naapp_testing import Member
from aweb_naapp_testing.server import coordination_server
from awid.standing_clock import TimeInterval
from awid_service.testing import REGISTRY_URL, dns_naming
from nacl.signing import SigningKey

import witness
from aweb_tasks.config import TasksSettings

from .deployment import TEST_APP_ID, served_manifest, write_key_files
from .test_app import ALL_SCOPES, DOMAIN, NAMESPACE_KEY, ORIGIN, install, team_members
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


@pytest.fixture
async def prepared(pilot, test_db_factory, tmp_path) -> dict[str, Any]:
    coordination = pilot
    """A private team made by its namespace controller, with Tasks installed
    at its published server, and the Tasks settings the witness runs with."""
    (member,) = team_members("witness", ["wendy"])
    await coordination.registry.add_team(
        member.team_id, member.team_did_key, visibility="private",
        namespace_controller=NAMESPACE_KEY,
    )
    await coordination.registry.add_certificate(member.certificate(), team_key=member.team_key)
    await coordination.publish_server(member)
    await coordination.connect(member)
    key_files = write_key_files(tmp_path)
    await install(
        coordination.server.db.get_manager("aweb"), member.team_id,
        served_manifest(key_files, origin=ORIGIN), ALL_SCOPES,
    )
    db = await test_db_factory.create_db(suffix="tasks_witness")
    settings = TasksSettings(
        _env_file=None, database_url=db.config.get_dsn(), db_schema=db.schema,
        app_id=TEST_APP_ID, public_origin=ORIGIN, awid_registry_url=REGISTRY_URL,
        app_key_files=key_files, **coordination.site.settings(),
    )
    certificate, key = member_files(tmp_path, member)
    name, domain = member.team_id.split(":", 1)
    return {
        "team_id": member.team_id,
        "settings": settings,
        "argv": [
            "--registry-url", REGISTRY_URL, "--pilot-origin", coordination.server.url,
            "--team-domain", domain, "--team-name", name,
            "--member-certificate", str(certificate), "--member-key", str(key),
        ],
    }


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
              settings: TasksSettings | None = None) -> tuple[int, list[str]]:
    out = io.StringIO()
    status = await witness.run(
        prepared["argv"], settings=settings or prepared["settings"], out=out,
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
