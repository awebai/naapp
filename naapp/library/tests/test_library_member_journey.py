from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from scripts import library_member_journey as journey

PUBLIC = "https://library.example"
MANIFEST = json.dumps({"app": {"id": "library", "origin": PUBLIC}, "manifest_version": 2}).encode()


class Recorded:
    """Answers a journey's requests from a table keyed by (route, method, url),
    where route is "public", "member" or "member-origin", and records them."""

    def __init__(self, answers: dict[tuple[str, str, str], journey.Answer]) -> None:
        self.answers = answers
        self.sent: list[tuple[str, str, str, bytes | None]] = []

    def _answer(self, route: str, method: str, url: str, body: bytes | None) -> journey.Answer:
        self.sent.append((route, method, url, body))
        try:
            return self.answers[(route, method, url)]
        except KeyError:
            raise AssertionError(f"unexpected request {route} {method} {url}") from None

    def public(self, url: str) -> journey.Answer:
        return self._answer("public", "GET", url, None)

    def member(
        self, method: str, url: str, *, body: bytes | None = None, via_origin: bool = False
    ) -> journey.Answer:
        return self._answer("member-origin" if via_origin else "member", method, url, body)


def ok(value: object) -> journey.Answer:
    return journey.Answer(200, json.dumps(value).encode())


def refused(status: int, code: str = "scope_denied") -> journey.Answer:
    return journey.Answer(status, json.dumps({"detail": {"code": code}}).encode())


def discovery(**overrides: journey.Answer) -> dict[tuple[str, str, str], journey.Answer]:
    digest = "sha256:" + hashlib.sha256(MANIFEST).hexdigest()
    catalog = {
        "app_id": "library",
        "variants": [{"manifest_version": 2, "url": "/manifests/v2.json", "digest": digest}],
    }
    answers = {
        ("public", "GET", f"{PUBLIC}/.well-known/aweb-app-versions.json"): ok(catalog),
        ("public", "GET", f"{PUBLIC}/manifests/v2.json"): journey.Answer(200, MANIFEST),
        ("public", "GET", f"{PUBLIC}/.well-known/aweb-app.json"): journey.Answer(404, b'{"detail":"Not Found"}'),
    }
    for key, answer in overrides.items():
        answers[{"catalog": ("public", "GET", f"{PUBLIC}/.well-known/aweb-app-versions.json"),
                 "manifest": ("public", "GET", f"{PUBLIC}/manifests/v2.json"),
                 "legacy": ("public", "GET", f"{PUBLIC}/.well-known/aweb-app.json")}[key]] = answer
    return answers


def test_discovery_serves_the_v2_manifest_and_no_legacy_document() -> None:
    proven = journey.check_discovery(Recorded(discovery()), PUBLIC)
    assert proven == [
        "journey.discovery.catalog",
        "journey.discovery.manifest-v2",
        "journey.discovery.legacy-absent",
    ]


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"catalog": journey.Answer(503, b"")}, "catalog"),
        ({"manifest": journey.Answer(200, b'{"app":{"id":"library"},"manifest_version":2,"x":1}')}, "digest"),
        ({"legacy": journey.Answer(200, MANIFEST)}, "aweb-app.json"),
    ],
)
def test_discovery_refuses_a_missing_catalog_a_drifted_manifest_or_a_served_legacy_document(
    overrides: dict[str, journey.Answer], message: str
) -> None:
    with pytest.raises(journey.JourneyError, match=message):
        journey.check_discovery(Recorded(discovery(**overrides)), PUBLIC)


def admission(status_public: int, status_origin: int) -> dict[tuple[str, str, str], journey.Answer]:
    def answer(status: int) -> journey.Answer:
        return ok({"profiles": []}) if status == 200 else refused(status)

    return {
        ("member", "GET", f"{PUBLIC}/v1/shelf"): answer(status_public),
        ("member-origin", "GET", f"{PUBLIC}/v1/shelf"): answer(status_origin),
    }


def test_before_the_repin_a_member_is_refused_at_the_edge_and_the_origin() -> None:
    recorded = Recorded(admission(403, 403))
    assert journey.check_refused_before_repin(recorded, PUBLIC) == ["journey.admission.refused-before-repin"]
    assert {route for route, *_ in recorded.sent} == {"member", "member-origin"}


@pytest.mark.parametrize(("public", "origin"), [(200, 403), (403, 200), (503, 403), (401, 403)])
def test_before_the_repin_anything_but_403_on_both_routes_fails(public: int, origin: int) -> None:
    with pytest.raises(journey.JourneyError, match="before the re-pin"):
        journey.check_refused_before_repin(Recorded(admission(public, origin)), PUBLIC)


def test_after_the_repin_a_member_reads_the_shelf_at_the_edge_and_the_origin() -> None:
    assert journey.check_shelf_read(Recorded(admission(200, 200)), PUBLIC) == ["journey.admission.shelf-read"]


@pytest.mark.parametrize(("public", "origin"), [(403, 200), (200, 403), (503, 200)])
def test_after_the_repin_a_refusal_on_either_route_names_the_route(public: int, origin: int) -> None:
    route = "public" if public != 200 else "origin"
    with pytest.raises(journey.JourneyError, match=route):
        journey.check_shelf_read(Recorded(admission(public, origin)), PUBLIC)


REF = "journey-0123456789ab"
PROFILE = f"{PUBLIC}/v1/profiles/{REF}"


def summary(**changes: str) -> dict[str, str]:
    """The shelf summary Library answers for the journey's throwaway profile."""
    value = {"profile_ref": REF, "version": journey.THROWAWAY_VERSION,
             "digest": journey.throwaway_digest(REF)}
    value.update(changes)
    return value


def round_trip(**overrides: journey.Answer) -> dict[tuple[str, str, str], journey.Answer]:
    answers = {
        ("member", "POST", f"{PUBLIC}/v1/profiles"): ok(summary()),
        ("member", "GET", PROFILE): ok(summary()),
        ("member", "DELETE", PROFILE): ok({"deleted": True}),
    }
    keys = {"create": ("member", "POST", f"{PUBLIC}/v1/profiles"), "delete": ("member", "DELETE", PROFILE),
            "read": ("member", "GET", PROFILE)}
    for key, answer in overrides.items():
        answers[keys[key]] = answer
    return answers


class AfterDelete(Recorded):
    """Answers a profile read 200 until it is deleted, then 404."""

    def member(self, method, url, *, body=None, via_origin=False):
        if method == "GET" and url == PROFILE and any(m == "DELETE" for _, m, *_ in self.sent):
            self.sent.append(("member", method, url, body))
            return refused(404, "not_found")
        return super().member(method, url, body=body, via_origin=via_origin)


def test_a_throwaway_profile_is_published_read_back_and_removed() -> None:
    recorded = AfterDelete(round_trip())
    assert journey.check_publish_round_trip(recorded, PUBLIC, profile_ref=REF) == [
        "journey.publish.round-trip",
        "journey.publish.cleanup",
    ]
    methods = [method for _, method, url, _ in recorded.sent]
    assert methods == ["POST", "GET", "DELETE", "GET"]
    files = json.loads(recorded.sent[0][3])["files"]
    assert [entry["path"] for entry in files] == ["profile.yaml"]
    assert files[0]["sha256"] == "sha256:" + hashlib.sha256(files[0]["content_utf8"].encode()).hexdigest()


def test_a_failed_publish_is_a_failure() -> None:
    with pytest.raises(journey.JourneyError, match="publish"):
        journey.check_publish_round_trip(
            AfterDelete(round_trip(create=refused(403))), PUBLIC, profile_ref=REF
        )


def test_a_failed_cleanup_is_a_failure() -> None:
    with pytest.raises(journey.JourneyError, match="cleanup"):
        journey.check_publish_round_trip(
            AfterDelete(round_trip(delete=refused(503, "unavailable"))), PUBLIC, profile_ref=REF
        )


def test_a_profile_still_readable_after_its_delete_is_a_failed_cleanup() -> None:
    with pytest.raises(journey.JourneyError, match="cleanup"):
        journey.check_publish_round_trip(Recorded(round_trip()), PUBLIC, profile_ref=REF)


def test_the_status_of_an_aw_raw_request_is_the_first_line_of_its_stderr() -> None:
    assert journey.answer_from_aw(0, b"[]", "HTTP 200\n").status == 200
    assert journey.answer_from_aw(1, b"{}", "HTTP 403\nrequest failed with status 403\n").status == 403
    with pytest.raises(journey.JourneyError, match="no HTTP status"):
        journey.answer_from_aw(1, b"", "dial tcp: connection refused\n")


def test_materialize_runs_origin_then_public_then_the_strict_client_for_each_runtime(
    tmp_path, monkeypatch
) -> None:
    calls: list[tuple[str, str, bool]] = []
    payloads: list[tuple[str, dict]] = []

    class Tunnel:
        def __init__(self, *, canonical_url: str, origin_url: str) -> None:
            assert (canonical_url, origin_url) == (PUBLIC, "https://origin.example")

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

    def raw(aw, source_home, public_url, runtime, root, *, profile_ref, origin_tunnel=None):
        calls.append(("raw", runtime, origin_tunnel is not None))
        payload = {"runtime": runtime}
        payloads.append((runtime, payload))
        return payload

    def validate(payload, runtime, *, expected_ref, expected_version, expected_digest):
        assert payload == {"runtime": runtime}
        assert (expected_ref, expected_version, expected_digest) == ("developer", "0.1.8", "sha256:" + "a" * 64)
        return {}

    def strict(aw, home, runtime, root, *, expected_ref, expected_version, expected_digest):
        calls.append(("strict", runtime, False))
        assert (home / ".aw").is_dir()
        return {}

    monkeypatch.setattr(journey.gate, "OriginConnectTunnel", Tunnel)
    monkeypatch.setattr(journey.gate, "raw_materialize", raw)
    monkeypatch.setattr(journey.gate, "validate_candidate_payload", validate)
    monkeypatch.setattr(journey.gate, "strict_materialize", strict)
    source = tmp_path / "member"
    (source / ".aw").mkdir(parents=True)
    args = type("Args", (), {
        "aw": tmp_path / "aw", "source_home": source, "expected_profile_ref": "developer",
        "expected_profile_version": "0.1.8", "expected_profile_digest": "sha256:" + "a" * 64,
    })()
    work = tmp_path / "work"
    work.mkdir()
    proven = journey.check_materialize(args, {"public_url": PUBLIC, "origin_url": "https://origin.example"}, work)
    assert calls == [
        ("raw", "claude-code", True), ("raw", "claude-code", False), ("strict", "claude-code", False),
        ("raw", "pi", True), ("raw", "pi", False), ("strict", "pi", False),
    ]
    assert proven == list(journey.MATERIALIZE_PREDICATES)


def test_the_journey_proves_the_materialize_predicates_and_reports_its_own_checks() -> None:
    assert set(journey.postdeploy_predicate_inventory()) == set(journey.MATERIALIZE_PREDICATES)
    assert journey.JOURNEY_CHECKS == set(
        journey.DISCOVERY_PREDICATES + journey.BEFORE_REPIN_PREDICATES + journey.AFTER_REPIN_PREDICATES
    )
    assert not journey.JOURNEY_CHECKS & set(journey.postdeploy_predicate_inventory())
    assert journey.CANDIDATE_ONLY_POSTDEPLOY_PREDICATES <= journey.POSTDEPLOY_PREDICATES
    assert {row["id"] for row in journey.aatk_predicate_coverage()} == journey.POSTDEPLOY_PREDICATES


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["after-repin", "--source-home", "relative", "--aw", "/bin/sh"], "absolute"),
        (["after-repin", "--source-home", "{workspace}", "--aw", "/nonexistent/aw"], "no aw"),
        (["after-repin", "--source-home", "{workspace}", "--aw", "{aw}",
          "--expected-profile-ref", "developer", "--expected-profile-version", "0.1.8",
          "--expected-profile-digest", "latest"], "sha256"),
    ],
)
def test_the_journey_refuses_unusable_inputs_before_any_request(argv, message, tmp_path, monkeypatch, capsys) -> None:
    workspace = tmp_path / "member"
    (workspace / ".aw").mkdir(parents=True)
    aw = tmp_path / "aw"
    aw.write_text("#!/bin/sh\necho 'aw 1.0.0'\n")
    aw.chmod(0o755)
    argv = [item.format(workspace=workspace, aw=aw) for item in argv]
    monkeypatch.setattr(journey.sys, "argv", ["library_member_journey.py", *argv])
    monkeypatch.setattr(journey, "MemberRequests", None)  # any request would fail loudly
    assert journey.main() == 2
    assert message in capsys.readouterr().err



class DroppedReply(Recorded):
    """A Library that commits the create and then loses its reply: the profile
    exists, the member sees a 502 or no status at all."""

    def __init__(self, *, lost: str, lookup: journey.Answer | None = None) -> None:
        super().__init__({})
        self.lost = lost
        self.lookup = lookup
        self.stored = False

    def member(self, method, url, *, body=None, via_origin=False):
        self.sent.append(("member", method, url, body))
        if method == "POST":
            self.stored = True  # the mutation commits
            if self.lost == "no-status":
                raise journey.JourneyError("aw request exited 1 with no HTTP status")
            return journey.Answer(502, b"Bad Gateway")
        if method == "GET":
            if self.lookup is not None:
                return self.lookup
            return ok(summary()) if self.stored else refused(404, "not_found")
        if method == "DELETE":
            self.stored = False
            return ok({"deleted": True})
        raise AssertionError((method, url))


@pytest.mark.parametrize("lost", ["502", "no-status"])
def test_an_ambiguous_publish_is_looked_up_and_its_profile_removed(lost: str) -> None:
    library = DroppedReply(lost=lost)
    with pytest.raises(journey.JourneyError, match="publish") as raised:
        journey.check_publish_round_trip(library, PUBLIC, profile_ref=REF)
    assert not library.stored, "the committed throwaway profile was left behind"
    methods = [method for _, method, _, _ in library.sent]
    assert methods.count("POST") == 1, "an ambiguous create is never retried"
    assert methods == ["POST", "GET", "DELETE", "GET"]
    assert "removed" in str(raised.value)


class LateCommit(DroppedReply):
    """The create's reply is lost before it commits: the first lookups find
    nothing, then the in-flight publish commits at the ref."""

    def __init__(self, *, commits_after_lookups: int | None) -> None:
        super().__init__(lost="502")
        self.commits_after_lookups = commits_after_lookups
        self.lookups = 0

    def member(self, method, url, *, body=None, via_origin=False):
        if method == "POST":
            self.sent.append(("member", method, url, body))
            return journey.Answer(502, b"Bad Gateway")  # not committed yet
        if method == "GET" and not any(m == "DELETE" for _, m, *_ in self.sent):
            self.lookups += 1
            if self.commits_after_lookups is not None and self.lookups > self.commits_after_lookups:
                self.stored = True
        return super().member(method, url, body=body, via_origin=via_origin)


@pytest.fixture
def no_wait(monkeypatch):
    waits: list[float] = []
    monkeypatch.setattr(journey.time, "sleep", waits.append)
    return waits


def test_a_publish_that_commits_after_the_first_lookup_is_found_and_removed(no_wait) -> None:
    library = LateCommit(commits_after_lookups=1)
    with pytest.raises(journey.JourneyError, match="removed"):
        journey.check_publish_round_trip(library, PUBLIC, profile_ref=REF)
    assert not library.stored, "the late commit was left behind"
    assert [m for _, m, *_ in library.sent].count("POST") == 1
    assert no_wait, "the lookups are spread over a settling window"


def test_absence_at_every_settling_lookup_is_still_reported_as_unconfirmed(no_wait) -> None:
    library = LateCommit(commits_after_lookups=None)
    with pytest.raises(journey.JourneyError, match=f"cleanup unconfirmed for {REF}") as raised:
        journey.check_publish_round_trip(library, PUBLIC, profile_ref=REF)
    assert library.lookups == journey.SETTLE_LOOKUPS
    assert "nothing was left" not in str(raised.value)
    assert sum(no_wait) <= journey.SETTLE_LOOKUPS * journey.SETTLE_INTERVAL_SECONDS


def test_an_ambiguous_publish_whose_lookup_is_uncertain_reports_the_ref() -> None:
    library = DroppedReply(lost="no-status", lookup=journey.Answer(503, b"unavailable"))
    with pytest.raises(journey.JourneyError, match=f"cleanup uncertain for {REF}") as raised:
        journey.check_publish_round_trip(library, PUBLIC, profile_ref=REF)
    assert "503" in str(raised.value) and "unavailable" not in str(raised.value)


def test_a_definite_refusal_of_the_publish_needs_no_cleanup() -> None:
    recorded = AfterDelete(round_trip(create=refused(403)))
    with pytest.raises(journey.JourneyError, match="refused"):
        journey.check_publish_round_trip(recorded, PUBLIC, profile_ref=REF)
    assert [method for _, method, _, _ in recorded.sent] == ["POST"]


@pytest.mark.parametrize(
    "wrong",
    [{"profile_ref": "someone-else"}, {"version": "9.9.9"}, {"digest": "sha256:" + "0" * 64}],
)
def test_a_read_back_of_another_profile_is_a_failure_and_is_still_cleaned_up(wrong: dict) -> None:
    recorded = AfterDelete(round_trip(read=ok(summary(**wrong))))
    with pytest.raises(journey.JourneyError, match="read back"):
        journey.check_publish_round_trip(recorded, PUBLIC, profile_ref=REF)
    assert [method for _, method, _, _ in recorded.sent][-2:] == ["DELETE", "GET"]


def test_the_throwaway_digest_is_libraries_own_profile_digest() -> None:
    from library.digest import PROFILE_PAYLOAD_SCHEMA, payload_digest

    assert journey.throwaway_digest(REF) == payload_digest(journey.throwaway_profile(REF), PROFILE_PAYLOAD_SCHEMA)


@pytest.mark.parametrize(
    ("setup", "message"),
    [
        ("no-workspace", "does not exist"),
        ("no-aw-dir", "has no .aw"),
        ("aw-not-executable", "cannot execute"),
        ("bad-public-url", "https origin"),
    ],
)
def test_unusable_inputs_are_refused_before_any_request(
    setup: str, message: str, tmp_path, monkeypatch, capsys
) -> None:
    workspace = tmp_path / "member"
    if setup != "no-workspace":
        workspace.mkdir()
    if setup not in {"no-workspace", "no-aw-dir"}:
        (workspace / ".aw").mkdir()
    aw = tmp_path / "aw"
    aw.write_text("#!/bin/sh\necho 'aw 1.0.0'\n")
    aw.chmod(0o644 if setup == "aw-not-executable" else 0o755)
    config = {"public_url": "https://library.example", "origin_url": "https://origin.example"}
    if setup == "bad-public-url":
        config["public_url"] = "https://user@library.example/path"
    monkeypatch.setattr(journey, "load_config", lambda: config)

    def no_request(*args, **kwargs):
        raise AssertionError("a request was sent before the inputs were checked")

    monkeypatch.setattr(journey, "check_discovery", no_request)
    monkeypatch.setattr(journey, "MemberRequests", no_request)
    monkeypatch.setattr(journey.sys, "argv",
                        ["library_member_journey.py", "before-repin", "--source-home", str(workspace), "--aw", str(aw)])
    assert journey.main() == 2
    assert message in capsys.readouterr().err


MARKER = "provider-marker-7f3a"


@pytest.mark.parametrize("escape", [False, True])
def test_a_managed_path_problem_names_the_runtime_and_index_never_the_path(tmp_path, escape: bool) -> None:
    home = tmp_path / "home"
    home.mkdir()
    managed = ["AGENTS.md", f"{MARKER}/CLAUDE.md"]
    (home / "AGENTS.md").write_text("# fixture\n")
    if escape:
        outside = tmp_path / MARKER
        outside.mkdir()
        (outside / "CLAUDE.md").write_text("outside\n")
        (home / MARKER).symlink_to(outside)
    with pytest.raises(journey.gate.GateError) as raised:
        journey.gate.verify_managed_paths(home, managed, "pi")
    message = str(raised.value)
    assert MARKER not in message and str(tmp_path) not in message
    assert "pi" in message and "index 1" in message


def test_a_strict_client_path_problem_never_reaches_the_journeys_stderr(tmp_path, monkeypatch, capsys) -> None:
    workspace = tmp_path / "member"
    (workspace / ".aw").mkdir(parents=True)
    aw = tmp_path / "aw"
    aw.write_text("#!/bin/sh\necho 'aw 1.0.0'\n")
    aw.chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(journey, "load_config",
                        lambda: {"public_url": "https://library.example", "origin_url": "https://origin.example"})

    def the_strict_client_wrote_a_missing_marker_path(requests, public_url):
        journey.gate.verify_managed_paths(home, [f"{MARKER}/AGENTS.md"], "claude-code")

    monkeypatch.setattr(journey, "check_discovery", the_strict_client_wrote_a_missing_marker_path)
    monkeypatch.setattr(journey.sys, "argv",
                        ["library_member_journey.py", "before-repin", "--source-home", str(workspace), "--aw", str(aw)])
    assert journey.main() == 2
    err = capsys.readouterr().err
    assert MARKER not in err and str(tmp_path) not in err
    assert "claude-code" in err and "index 0" in err



def test_an_aw_request_that_times_out_is_a_journey_error(tmp_path) -> None:
    aw = tmp_path / "aw"
    aw.write_text("#!/bin/sh\nsleep 5\n")
    aw.chmod(0o755)
    workspace = tmp_path / "member"
    (workspace / ".aw").mkdir(parents=True)
    requests = journey.MemberRequests(aw=aw, source_home=workspace, public_url=PUBLIC,
                                      origin_url="https://origin.example", work=tmp_path, timeout=0.5)
    with pytest.raises(journey.JourneyError, match="timed out"):
        requests.member("POST", f"{PUBLIC}/v1/profiles", body=b"{}")


def test_a_publish_whose_reply_times_out_is_still_reconciled(no_wait) -> None:
    class TimedOutCreate(DroppedReply):
        def member(self, method, url, *, body=None, via_origin=False):
            if method == "POST":
                self.sent.append(("member", method, url, body))
                self.stored = True
                raise journey.JourneyError("aw request timed out after 120 s")
            return super().member(method, url, body=body, via_origin=via_origin)

    library = TimedOutCreate(lost="no-status")
    with pytest.raises(journey.JourneyError, match="timed out.*removed"):
        journey.check_publish_round_trip(library, PUBLIC, profile_ref=REF)
    assert not library.stored


def test_a_relative_aw_is_resolved_once_from_the_invoking_directory(tmp_path, monkeypatch) -> None:
    invoking = tmp_path / "invoking"
    (invoking / "tools").mkdir(parents=True)
    aw = invoking / "tools" / "aw"
    aw.write_text("#!/bin/sh\necho 'aw 1.0.0'\n")
    aw.chmod(0o755)
    workspace = tmp_path / "member"
    (workspace / ".aw").mkdir(parents=True)
    monkeypatch.chdir(invoking)
    monkeypatch.setattr(journey, "load_config",
                        lambda: {"public_url": "https://library.example", "origin_url": "https://origin.example"})
    used: list[Path] = []

    class Stop(Exception):
        pass

    def capture(**kwargs):
        used.append(kwargs["aw"])
        raise Stop

    monkeypatch.setattr(journey, "MemberRequests", capture)
    monkeypatch.setattr(journey.sys, "argv", ["library_member_journey.py", "before-repin",
                                               "--source-home", str(workspace), "--aw", "tools/aw"])
    with pytest.raises(Stop):
        journey.main()
    assert used == [aw.resolve()]
    assert used[0].is_absolute()
