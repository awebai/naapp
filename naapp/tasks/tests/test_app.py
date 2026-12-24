"""The Tasks app through its HTTP routes, against the real AWID and aweb server.

Requests are signed by real member certificates; installation uses the
server's own pinned-manifest writer with the scopes each case grants. No
verifier, grant source, database or clock-free lease is mocked: the lease
clock is injected only so expiry can be reached without waiting a day.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from time import monotonic_ns
from typing import Any
from uuid import uuid4

import httpx
import pytest
from aweb.app_manifests import FetchedManifest
from aweb.installations import (
    get_installation_on,
    install_verified_manifest_on,
    uninstall_installation_on,
)
from aweb_naapp.manifest import load_manifest
from aweb_naapp.runtime.event_emit import AppEvents
from aweb_naapp.runtime.installation import InstallationRefused
from aweb_naapp.runtime.team_auth import Principal
from aweb_naapp_testing import Member
from aweb_naapp_testing.human_members import human_namespace
from awid.standing_clock import TimeInterval
from awid_service.testing import REGISTRY_URL, SERVICE_TOKEN, dns_naming
from nacl.signing import SigningKey

from aweb_tasks.app import REFUSAL_STATUS, create_app
from aweb_tasks.config import TasksSettings
from aweb_tasks.decisions import Code
from aweb_tasks.store import TaskStore

from .deployment import TEST_APP_ID, served_manifest, write_key_files

ORIGIN = "https://tasks.example.test"
DOMAIN = "tasks.example"
NAMESPACE_KEY = SigningKey.generate()
ALL_SCOPES = ["tasks.read", "tasks.write", "tasks.override"]


@dataclass
class Clock:
    """The lease clock: real time, moved forward by the tests that need expiry."""

    offset: timedelta = field(default_factory=timedelta)
    uncertainty: timedelta = field(default_factory=timedelta)

    def __call__(self) -> datetime:
        return datetime.now(UTC) + self.offset

    def interval(self) -> TimeInterval:
        """The standing clock's form: the same time as its earliest bound,
        exact unless a test widens ``uncertainty``."""
        now = self()
        return TimeInterval(now, now + self.uncertainty, "test clock")


@dataclass
class World:
    coordination: Any
    db: Any
    settings: TasksSettings
    runtime: Any
    client: httpx.AsyncClient
    clock: Clock
    teams: dict[str, list[Member]]

    async def call(self, member: Member, method: str, path: str, body: Any = None) -> httpx.Response:
        data = b"" if body is None else json.dumps(body).encode()
        headers = member.headers(aud=ORIGIN, method=method, path=path, body=data)
        if body is not None:
            headers["Content-Type"] = "application/json"
        return await self.client.request(method, path, content=data, headers=headers)

    async def ok(self, member: Member, method: str, path: str, body: Any = None) -> Any:
        response = await self.call(member, method, path, body)
        assert response.status_code == 200, response.text
        return response.json()


def team_members(label: str, aliases: list[str]) -> list[Member]:
    team_id = f"{label}-{uuid4().hex[:10]}:{DOMAIN}"
    first = Member(team_id=team_id, certificate_id="c_1", alias=aliases[0])
    rest = [
        Member(team_id=team_id, team_key=first.team_key, certificate_id=f"c_{i}", alias=alias)
        for i, alias in enumerate(aliases[1:], start=2)
    ]
    return [first, *rest]


async def install(
    server_db: Any, team_id: str, data: bytes, scopes: list[str], *, expected_generation: int | None = None
) -> None:
    manifest = load_manifest(data)
    fetched = FetchedManifest(
        origin=ORIGIN, url=ORIGIN + "/.well-known/aweb-app.json",
        digest="sha256:" + hashlib.sha256(data).hexdigest(), data=data, manifest=manifest,
    )
    async with server_db.transaction() as tx:
        await install_verified_manifest_on(
            tx, team_id=team_id, fetched=fetched, granted_scopes=scopes, expected_generation=expected_generation
        )


@pytest.fixture(name="world")
async def world_fixture(coordination, test_db_factory, tmp_path):
    teams = {
        # The team under test, its neighbour with its own installation, and
        # installations that grant less.
        "ours": (team_members("ours", ["alice", "bob"]), ALL_SCOPES),
        "neighbour": (team_members("neighbour", ["carol"]), ALL_SCOPES),
        "read-only": (team_members("readonly", ["dora"]), ["tasks.read"]),
        "no-override": (team_members("nooverride", ["erin"]), ["tasks.read", "tasks.write"]),
        "uninstalled": (team_members("uninstalled", ["frank"]), None),
    }
    db = await test_db_factory.create_db(suffix="tasks_http")
    key_files = write_key_files(tmp_path)
    settings = TasksSettings(
        _env_file=None, database_url=db.config.get_dsn(), db_schema=db.schema,
        app_id=TEST_APP_ID, public_origin=ORIGIN, awid_registry_url=REGISTRY_URL,
        awid_service_token=SERVICE_TOKEN, app_key_files=key_files,
        # The coordination server is the operator's own, on its network.
        **coordination.site.settings(),
    )
    server_db = coordination.server.db.get_manager("aweb")
    manifest = served_manifest(key_files, origin=ORIGIN)
    for members, scopes in teams.values():
        for member in members:
            await coordination.add_member(member, namespace_controller=NAMESPACE_KEY)
        await coordination.publish_server(members[0])
        for member in members:
            await coordination.connect(member)
        if scopes is not None:
            await install(server_db, members[0].team_id, manifest, scopes)
    clock = Clock()
    app = create_app(
        settings, awid_transport=coordination.registry.transport,
        awid_txt_resolver=dns_naming(DOMAIN, NAMESPACE_KEY),
        # A member with a stable ID has its identity read under the namespace's authority.
        awid_domain_verifier=coordination.registry.namespace_authority,
        resolver=coordination.site.resolver(), clock=clock,
        standing_clock=clock.interval,
    )
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as client:
            yield World(coordination, db, settings, app.state.runtime, client, clock, {name: members for name, (members, _) in teams.items()})


def code(response: httpx.Response) -> str:
    return response.json()["detail"]["code"]


def test_every_refusal_has_a_status() -> None:
    assert set(REFUSAL_STATUS) == set(Code)
    assert REFUSAL_STATUS[Code.NOT_FOUND] == 404
    assert {status for c, status in REFUSAL_STATUS.items() if c is not Code.NOT_FOUND} == {409}


async def test_a_member_creates_shows_and_lists_numbered_tasks(world: World) -> None:
    alice, bob = world.teams["ours"]
    first = await world.ok(alice, "POST", "/v1/tasks", {"title": "Ship it", "labels": ["release"]})
    second = await world.ok(bob, "POST", "/v1/tasks", {"title": "Test it", "type": "bug", "priority": 1})
    assert (first["number"], second["number"]) == (1, 2)
    assert first["creator"] == {
        "team_id": alice.team_id, "did_key": alice.did_key, "did_aw": None,
        "certificate_id": alice.certificate_id, "alias": "alice",
    }
    shown = await world.ok(bob, "GET", "/v1/tasks/1")
    assert (shown["title"], shown["status"], shown["claim"], shown["labels"]) == ("Ship it", "open", None, ["release"])
    bugs = await world.ok(alice, "GET", "/v1/tasks?type=bug")
    assert [t["number"] for t in bugs] == [2]
    # Every list filter (spec §5): status, label, assignee, parent, type and priority.
    await world.ok(alice, "POST", "/v1/tasks", {"title": "Child", "parent": 1, "assignee": bob.did_key})
    await world.ok(bob, "PATCH", "/v1/tasks/2", {"status": "blocked"})
    for query, numbers in [
        ("status=blocked", [2]), ("status=open", [1, 3]), ("label=release", [1]),
        (f"assignee={bob.did_key}", [3]), ("parent=1", [3]), ("priority=1", [2]),
    ]:
        listed = await world.ok(alice, "GET", f"/v1/tasks?{query}")
        assert [t["number"] for t in listed] == numbers, query


async def test_a_person_calls_tasks_as_any_member(world: World) -> None:
    """Person model N1: a person's call is a team request signed with the
    person's key, whoever holds that key. Tasks admits it as it admits an
    agent's, and records the person's stable id and name."""
    alice = world.teams["ours"][0]
    ana = Member(team_id=alice.team_id, team_key=alice.team_key, certificate_id="c_ana", alias="ana")
    async with human_namespace(world.coordination.registry, DOMAIN) as namespace:
        person = await namespace.register(ana, name="ana")
    await world.coordination.connect(ana)

    created = await world.ok(ana, "POST", "/v1/tasks", {"title": "Asked by a person"})

    assert created["creator"] == {
        "team_id": ana.team_id, "did_key": ana.did_key, "did_aw": person.principal,
        "certificate_id": "c_ana", "alias": "ana",
    }
    assert [t["number"] for t in await world.ok(alice, "GET", "/v1/tasks")] == [created["number"]]


async def test_comment_add_accepts_text_files_and_legacy_json(world: World) -> None:
    alice, bob = world.teams["ours"]
    await world.ok(alice, "POST", "/v1/tasks", {"title": "Comment on this"})
    path = "/v1/tasks/1/comments"
    text = "First line\nCafé and \"quotes\"\n"

    async def post_text(data: bytes) -> httpx.Response:
        headers = alice.headers(aud=ORIGIN, method="POST", path=path, body=data)
        headers["Content-Type"] = "text/plain; charset=utf-8"
        return await world.client.post(path, content=data, headers=headers)

    response = await post_text(text.encode())
    assert response.status_code == 200, response.text
    await world.ok(bob, "POST", path, {"body": "Legacy JSON"})
    assert (await post_text(b"\xff")).status_code == 400
    assert (await post_text(b"")).status_code == 422
    assert (await world.call(bob, "POST", path, "JSON scalar")).status_code == 422
    comments = await world.ok(bob, "GET", path)
    assert [(comment["author"]["alias"], comment["body"]) for comment in comments] == [
        ("alice", text), ("bob", "Legacy JSON"),
    ]


async def test_a_refusal_answers_the_shared_shape_with_its_status(world: World) -> None:
    alice, bob = world.teams["ours"]
    await world.ok(alice, "POST", "/v1/tasks", {"title": "Mine"})
    await world.ok(alice, "POST", "/v1/tasks/1/claim", {})
    response = await world.call(bob, "POST", "/v1/tasks/1/claim", {})
    assert response.status_code == 409
    detail = response.json()["detail"]
    assert set(detail) == {"code", "message"} and detail["code"] == "claimed_by_other"
    missing = await world.call(bob, "GET", "/v1/tasks/99")
    assert (missing.status_code, code(missing)) == (404, "not_found")


async def test_claim_close_and_history(world: World) -> None:
    alice, bob = world.teams["ours"]
    await world.ok(alice, "POST", "/v1/tasks", {"title": "Work"})
    claimed = await world.ok(alice, "POST", "/v1/tasks/1/claim", {})
    assert claimed["claim"]["holder"] == alice.did_key and claimed["claim"]["holder_alias"] == "alice"
    assert [t["number"] for t in await world.ok(bob, "GET", "/v1/active")] == [1]
    # The holder filter lists one holder's claims (spec §3, §5).
    assert [t["number"] for t in await world.ok(bob, "GET", f"/v1/active?holder={alice.did_key}")] == [1]
    assert await world.ok(bob, "GET", f"/v1/active?holder={bob.did_key}") == []
    assert await world.ok(bob, "GET", "/v1/ready") == []
    # Only closing is protected: another member may still edit and comment,
    # and reassigning the task does not move its claim (spec §4).
    edited = await world.ok(
        bob, "PATCH", "/v1/tasks/1", {"title": "Work, renamed", "status": "blocked", "assignee": bob.did_key}
    )
    assert (edited["assignee"], edited["claim"]["holder"]) == (bob.did_key, alice.did_key)
    await world.ok(bob, "POST", "/v1/tasks/1/comments", {"body": "found a snag"})
    refused = await world.call(bob, "POST", "/v1/tasks/1/close", {})
    assert (refused.status_code, code(refused)) == (409, "claimed_by_other")
    refused = await world.call(bob, "PATCH", "/v1/tasks/1", {"status": "closed"})
    assert code(refused) == "claimed_by_other"
    closed = await world.ok(alice, "POST", "/v1/tasks/1/close", {})
    assert (closed["status"], closed["claim"], closed["closer"]["alias"]) == ("closed", None, "alice")
    history = await world.ok(bob, "GET", "/v1/tasks/1/history")
    assert [e["kind"] for e in history] == [
        "created", "claimed", "updated", "status", "commented", "claim_ended", "closed",
    ]
    assert history[-2]["detail"]["previous_holder"] == alice.did_key
    assert [c["author"]["alias"] for c in await world.ok(alice, "GET", "/v1/tasks/1/comments")] == ["bob"]
    # A closed task reopens (spec §5).
    reopened = await world.ok(bob, "POST", "/v1/tasks/1/reopen", {})
    assert (reopened["status"], reopened["claim"]) == ("open", None)
    last = (await world.ok(bob, "GET", "/v1/tasks/1/history"))[-1]
    assert (last["kind"], last["cause"], last["detail"]) == ("status", "reopen", {"status": "open"})


async def test_expiry_frees_a_claim_and_a_late_renewal_is_refused(world: World) -> None:
    alice, bob = world.teams["ours"]
    await world.ok(alice, "POST", "/v1/tasks", {"title": "Work"})
    alices = (await world.ok(alice, "POST", "/v1/tasks/1/claim", {}))["claim"]
    world.clock.offset = timedelta(hours=24)
    # An expired claim leaves the task open again: ready shows it.
    assert [t["number"] for t in await world.ok(bob, "GET", "/v1/ready")] == [1]
    bobs = (await world.ok(bob, "POST", "/v1/tasks/1/claim", {}))["claim"]
    assert bobs["holder"] == bob.did_key and bobs["revision"] == alices["revision"] + 1
    late = await world.call(alice, "POST", "/v1/tasks/1/claim/renew", {"revision": alices["revision"]})
    assert code(late) == "lease_changed"
    late = await world.call(alice, "POST", "/v1/releases", {"number": 1, "revision": alices["revision"]})
    assert code(late) == "lease_changed"
    assert (await world.ok(bob, "GET", "/v1/tasks/1"))["claim"]["holder"] == bob.did_key


async def test_locks_take_renew_break_and_release(world: World) -> None:
    alice, bob = world.teams["ours"]
    taken = await world.ok(bob, "POST", "/v1/locks", {"resource": "repo/main", "reason": "merging"})
    assert taken["lock"]["holder"] == bob.did_key and taken["lock"]["expires_at"]
    refused = await world.call(alice, "POST", "/v1/locks", {"resource": "repo/main"})
    assert (refused.status_code, code(refused)) == (409, "locked_by_other")
    assert code(await world.call(alice, "POST", "/v1/locks/release", {"resource": "repo/main"})) == "not_holder"
    assert [lock["resource"] for lock in await world.ok(alice, "GET", f"/v1/locks?holder={bob.did_key}")] == ["repo/main"]
    renewed = await world.ok(bob, "POST", "/v1/locks/renew", {"resource": "repo/main"})
    assert renewed["revision"] == taken["revision"] + 1 and renewed["reason"] == "merging"
    stale = await world.call(alice, "POST", "/v1/locks/break", {"resource": "repo/main", "revision": taken["revision"]})
    assert code(stale) == "lease_changed"
    broken = await world.ok(alice, "POST", "/v1/locks/break", {"resource": "repo/main", "revision": renewed["revision"]})
    assert broken["lock"] is None
    assert await world.ok(alice, "GET", "/v1/locks") == []


async def test_takeover_transfers_and_close_claimed_ends_every_claim(world: World) -> None:
    alice, bob = world.teams["ours"]
    await world.ok(alice, "POST", "/v1/tasks", {"title": "Epic", "type": "epic"})
    await world.ok(alice, "POST", "/v1/tasks", {"title": "Child", "parent": 1})
    held = (await world.ok(bob, "POST", "/v1/tasks/1/claim", {}))["claim"]
    child = (await world.ok(bob, "POST", "/v1/tasks/2/claim", {}))["claim"]
    assert code(await world.call(bob, "POST", "/v1/tasks/1/takeover", {"revision": held["revision"]})) == "not_overridable"
    taken = await world.ok(alice, "POST", "/v1/tasks/1/takeover", {"revision": held["revision"]})
    assert taken["claim"]["holder"] == alice.did_key
    history = await world.ok(alice, "GET", "/v1/tasks/1/history")
    assert history[-1]["kind"] == "taken_over" and history[-1]["detail"]["previous_holder"] == bob.did_key
    assert code(await world.call(alice, "POST", "/v1/tasks/1/close", {})) == "has_open_children"
    assert code(await world.call(alice, "POST", "/v1/tasks/1/close", {"with_children": True})) == "claimed_by_other"
    closed = await world.ok(alice, "POST", "/v1/tasks/1/close-claimed", {
        "revision": taken["claim"]["revision"], "with_children": True,
    })
    assert closed["status"] == "closed"
    shown = await world.ok(bob, "GET", "/v1/tasks/2")
    assert (shown["status"], shown["claim"]) == ("closed", None)
    ended = (await world.ok(bob, "GET", "/v1/tasks/2/history"))[-2]
    assert ended["kind"] == "claim_ended" and ended["detail"]["previous_holder"] == bob.did_key
    assert ended["detail"]["revision"] == child["revision"] + 1


async def test_dependencies_drive_ready_and_blocked_and_refuse_cycles(world: World) -> None:
    alice, _ = world.teams["ours"]
    for title in ("Build", "Test"):
        await world.ok(alice, "POST", "/v1/tasks", {"title": title})
    shown = await world.ok(alice, "POST", "/v1/tasks/2/dependencies", {"on": 1})
    assert shown["waits_on"] == [1]
    assert code(await world.call(alice, "POST", "/v1/tasks/1/dependencies", {"on": 2})) == "dependency_cycle"
    assert [t["number"] for t in await world.ok(alice, "GET", "/v1/ready")] == [1]
    assert [t["number"] for t in await world.ok(alice, "GET", "/v1/blocked")] == [2]
    await world.ok(alice, "POST", "/v1/tasks/1/close", {})
    assert [t["number"] for t in await world.ok(alice, "GET", "/v1/ready")] == [2]
    await world.ok(alice, "DELETE", "/v1/tasks/2/dependencies/1")
    assert code(await world.call(alice, "DELETE", "/v1/tasks/2/dependencies/1")) == "not_found"
    assert code(await world.call(alice, "PATCH", "/v1/tasks/1", {"parent": 1})) == "parent_cycle"


async def test_release_all_releases_only_the_callers_leases(world: World) -> None:
    alice, bob = world.teams["ours"]
    for title in ("One", "Two"):
        await world.ok(alice, "POST", "/v1/tasks", {"title": title})
    await world.ok(alice, "POST", "/v1/tasks/1/claim", {})
    await world.ok(bob, "POST", "/v1/tasks/2/claim", {})
    await world.ok(alice, "POST", "/v1/locks", {"resource": "db"})
    released = await world.ok(alice, "POST", "/v1/releases", {"all": True})
    assert released == {"released_claims": [1], "released_locks": ["db"]}
    assert [t["number"] for t in await world.ok(alice, "GET", "/v1/active")] == [2]
    bad = await world.call(alice, "POST", "/v1/releases", {})
    assert bad.status_code == 422


async def test_each_installation_holds_its_own_tasks(world: World) -> None:
    alice, _ = world.teams["ours"]
    (carol,) = world.teams["neighbour"]
    await world.ok(alice, "POST", "/v1/tasks", {"title": "Ours"})
    assert code(await world.call(carol, "GET", "/v1/tasks/1")) == "not_found"
    theirs = await world.ok(carol, "POST", "/v1/tasks", {"title": "Theirs"})
    assert theirs["number"] == 1
    assert [t["title"] for t in await world.ok(alice, "GET", "/v1/tasks")] == ["Ours"]
    # Lock names belong to an installation: the same name locks independently in each.
    await world.ok(alice, "POST", "/v1/locks", {"resource": "shared-name"})
    await world.ok(carol, "POST", "/v1/locks", {"resource": "shared-name"})


async def test_an_uninstalled_installations_tasks_are_unreachable_and_a_new_one_starts_empty(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Spec §2: an uninstalled installation's data is unreachable, and a new
    installation starts empty, numbered from 1. The app observes the uninstall
    within the grant's max age, as naapp-lib's owner-act tests observe it
    (tests/runtime/test_owner_act_router.py: the same window, crossed once)."""
    monkeypatch.setenv("AWEB_APP_GRANT_MAX_AGE_SECONDS", "2")
    alice, _ = world.teams["ours"]
    await world.ok(alice, "POST", "/v1/tasks", {"title": "Before"})
    observed = await world.runtime.installation_grants().status_for(alice.team_id)
    assert observed is not None and observed.state == "active" and observed.max_age_seconds == 2
    server_db = world.coordination.server.db.get_manager("aweb")
    async with server_db.transaction() as tx:
        current = await get_installation_on(tx, team_id=alice.team_id, app_id=TEST_APP_ID)
        await uninstall_installation_on(
            tx, team_id=alice.team_id, app_id=TEST_APP_ID, expected_generation=current["generation"]
        )
    # Cross the observed grant's deadline once; do not clear the cache or force a read.
    await asyncio.sleep(max(0, (observed.fresh_until - monotonic_ns()) / 1e9) + 0.01)
    refused = await world.call(alice, "GET", "/v1/tasks/1")
    assert (refused.status_code, code(refused)) == (403, "scope_denied")

    async with server_db.transaction() as tx:
        retired = await get_installation_on(tx, team_id=alice.team_id, app_id=TEST_APP_ID)
    await install(
        server_db, alice.team_id, served_manifest(dict(world.settings.app_key_files), origin=ORIGIN),
        ALL_SCOPES, expected_generation=retired["generation"],
    )
    # The app's last observation (no scopes) is fresh until its own deadline;
    # cross it once, as above, before the new installation is read.
    stale = await world.runtime.installation_grants().status_for(alice.team_id)
    await asyncio.sleep(max(0, (stale.fresh_until - monotonic_ns()) / 1e9) + 0.01)
    assert await world.ok(alice, "GET", "/v1/tasks") == []
    assert (await world.ok(alice, "POST", "/v1/tasks", {"title": "After"}))["number"] == 1


@pytest.mark.parametrize(
    ("team", "method", "path", "body"),
    [
        ("read-only", "POST", "/v1/tasks", {"title": "x"}),
        ("no-override", "POST", "/v1/tasks/1/takeover", {"revision": 1}),
        ("no-override", "POST", "/v1/locks/break", {"resource": "r", "revision": 1}),
        ("no-override", "POST", "/v1/tasks/1/close-claimed", {}),
        ("uninstalled", "GET", "/v1/tasks", None),
    ],
    ids=["write-without-scope", "takeover-without-override", "break-without-override",
         "close-claimed-without-override", "not-installed"],
)
async def test_the_installation_grant_admits_each_tool(world: World, team: str, method: str, path: str, body: Any) -> None:
    (member,) = world.teams[team]
    response = await world.call(member, method, path, body)
    assert (response.status_code, code(response)) == (403, "scope_denied")


@pytest.mark.parametrize("override", ["takeover", "break", "close-claimed"])
async def test_a_neighbouring_installation_cannot_override_ours(world: World, override: str) -> None:
    """Spec §4: a member of a neighbouring team, with every scope on its own
    installation, cannot take over, break or close-claimed what ours holds."""
    alice, _ = world.teams["ours"]
    (carol,) = world.teams["neighbour"]
    await world.ok(alice, "POST", "/v1/tasks", {"title": "Ours"})
    claimed = await world.ok(alice, "POST", "/v1/tasks/1/claim", {})
    locked = await world.ok(alice, "POST", "/v1/locks", {"resource": "ours"})
    path, body = {
        "takeover": ("/v1/tasks/1/takeover", {"revision": claimed["claim"]["revision"]}),
        "break": ("/v1/locks/break", {"resource": "ours", "revision": locked["revision"]}),
        "close-claimed": ("/v1/tasks/1/close-claimed", {}),
    }[override]
    refused = await world.call(carol, "POST", path, body)
    # The neighbour's request is admitted against its own installation, which
    # has no task 1 and no lock on "ours".
    assert (refused.status_code, code(refused)) == {
        "takeover": (404, "not_found"), "break": (409, "lease_changed"), "close-claimed": (404, "not_found"),
    }[override]
    shown = await world.ok(alice, "GET", "/v1/tasks/1")
    assert (shown["status"], shown["claim"]["holder"]) == ("open", alice.did_key)
    assert [lock["holder"] for lock in await world.ok(alice, "GET", "/v1/locks")] == [alice.did_key]


async def test_an_installation_without_override_still_has_the_ordinary_tools(world: World) -> None:
    (erin,) = world.teams["no-override"]
    await world.ok(erin, "POST", "/v1/tasks", {"title": "Ordinary"})
    await world.ok(erin, "POST", "/v1/tasks/1/claim", {})
    assert (await world.ok(erin, "POST", "/v1/tasks/1/close", {}))["status"] == "closed"


@pytest.mark.parametrize(
    ("path", "claim_first"),
    [("/v1/tasks/1/close", False), ("/v1/tasks/1/claim/renew", True), ("/v1/tasks/1/close-claimed", False)],
    ids=["close", "claim-renew", "close-claimed"],
)
async def test_a_tool_whose_inputs_are_all_optional_takes_no_body(world: World, path: str, claim_first: bool) -> None:
    # aw sends no body when none of a tool's body parameters is given.
    alice, _ = world.teams["ours"]
    await world.ok(alice, "POST", "/v1/tasks", {"title": "Work"})
    if claim_first:
        await world.ok(alice, "POST", "/v1/tasks/1/claim", {})
    await world.ok(alice, "POST", path)


async def stale_fence_on_task_insert(db: Any, installation_id: str) -> None:
    """From now on, inserting a task of ``installation_id`` makes its fence
    stale inside that write, as a grant going stale mid-request does."""
    await db.execute(f"""
        CREATE FUNCTION {db.schema}.stale_fence() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            UPDATE {db.schema}.installation_fences SET fresh_until = NULL
             WHERE installation_id = NEW.installation_id;
            RETURN NEW;
        END $$;
        CREATE TRIGGER stale_fence AFTER INSERT ON {db.schema}.tasks
            FOR EACH ROW WHEN (NEW.installation_id = '{installation_id}') EXECUTE FUNCTION {db.schema}.stale_fence();
    """)


async def test_a_fence_that_refuses_after_admission_answers_and_commits_nothing(world: World) -> None:
    alice, _ = world.teams["ours"]
    (carol,) = world.teams["neighbour"]
    await world.ok(alice, "GET", "/v1/tasks")  # admits our installation, so its fence row exists
    ours = await world.db.fetch_value(
        "SELECT installation_id FROM {{tables.installation_fences}} WHERE team_id = $1", alice.team_id
    )
    # Our installation's fence goes stale while a write is in flight: the
    # fence's recheck before commit must refuse it.
    await stale_fence_on_task_insert(world.db, ours)
    refused = await world.call(alice, "POST", "/v1/tasks", {"title": "Lost"})
    assert (refused.status_code, code(refused)) == (503, "authority_unavailable"), refused.text
    assert set(refused.json()["detail"]) == {"code", "message"}
    assert await world.db.fetch_value("SELECT count(*) FROM {{tables.tasks}} WHERE installation_id = $1", ours) == 0
    assert await world.db.fetch_value("SELECT count(*) FROM {{tables.events}} WHERE installation_id = $1", ours) == 0
    # The neighbouring installation is unaffected.
    assert (await world.ok(carol, "POST", "/v1/tasks", {"title": "Theirs"}))["number"] == 1


async def test_a_holders_write_records_the_renewal_it_makes(world: World) -> None:
    alice, _ = world.teams["ours"]
    for title in ("Work", "Prerequisite"):
        await world.ok(alice, "POST", "/v1/tasks", {"title": title})
    await world.ok(alice, "POST", "/v1/tasks/1/claim", {})
    await world.ok(alice, "POST", "/v1/tasks/1/comments", {"body": "progress"})
    await world.ok(alice, "POST", "/v1/tasks/1/dependencies", {"on": 2})
    history = await world.ok(alice, "GET", "/v1/tasks/1/history")
    renewals = [(e["cause"], e["detail"]["revision"], e["actor"]["alias"]) for e in history if e["kind"] == "claim_renewed"]
    assert renewals == [("comment-add", 2, "alice"), ("dep-add", 3, "alice")]
    # An update that changes nothing is no write: it renews nothing.
    before = len(history)
    shown = await world.ok(alice, "PATCH", "/v1/tasks/1", {})
    assert shown["claim"]["revision"] == 3
    assert len(await world.ok(alice, "GET", "/v1/tasks/1/history")) == before


async def test_a_write_the_fence_refuses_enqueues_no_event(world: World) -> None:
    """The app's events are enqueued in the write's own fenced transaction, so
    a write the installation fence refuses before commit leaves none behind."""
    alice, _ = world.teams["ours"]
    # The deployment's emits, with an events origin; no drain runs for them,
    # so what they enqueue stays in the outbox to be counted.
    emitting = AppEvents.from_settings(
        world.settings.model_copy(update={"app_events_origin": "https://aweb.example.test"}),
        world.runtime.manifest,
    )
    permit = await world.runtime.installation_fence().permit(alice.team_id)
    tasks = TaskStore(
        permit.database(), installation_id=permit.admitted.installation_id,
        principal=Principal(
            team_id=alice.team_id, did_key=alice.did_key, did_aw=None, address=None, alias=alice.alias,
            certificate_id=alice.certificate_id, team_did_key=alice.team_did_key,
        ),
        events=emitting, app_id=TEST_APP_ID,
    )

    async def outbox() -> int:
        return await world.db.fetch_value("SELECT count(*) FROM {{tables.outbox_events}}")

    await tasks.create(title="Kept", body="", type="task", priority=2, labels=[], parent=None, assignee=None)
    assert await outbox() == 1  # an admitted write does enqueue its event
    await stale_fence_on_task_insert(world.db, permit.admitted.installation_id)
    with pytest.raises(InstallationRefused) as refused:
        await tasks.create(title="Lost", body="", type="task", priority=2, labels=[], parent=None, assignee=None)
    assert refused.value.code == "authority_unavailable"
    assert await outbox() == 1
    assert await world.db.fetch_value("SELECT count(*) FROM {{tables.tasks}}") == 1
