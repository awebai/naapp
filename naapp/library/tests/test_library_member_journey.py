from __future__ import annotations

import hashlib
import json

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


def round_trip(**overrides: journey.Answer) -> dict[tuple[str, str, str], journey.Answer]:
    answers = {
        ("member", "POST", f"{PUBLIC}/v1/profiles"): ok({"profile_ref": REF}),
        ("member", "GET", PROFILE): ok({"profile_ref": REF}),
        ("member", "DELETE", PROFILE): ok({"deleted": True}),
    }
    keys = {"create": ("member", "POST", f"{PUBLIC}/v1/profiles"), "delete": ("member", "DELETE", PROFILE)}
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
        (["after-repin", "--source-home", "/tmp", "--aw", "/nonexistent/aw"], "no aw"),
        (["after-repin", "--source-home", "/tmp", "--aw", "/bin/sh",
          "--expected-profile-ref", "developer", "--expected-profile-version", "0.1.8",
          "--expected-profile-digest", "latest"], "sha256"),
    ],
)
def test_the_journey_refuses_unusable_inputs_before_any_request(argv, message, monkeypatch, capsys) -> None:
    monkeypatch.setattr(journey.sys, "argv", ["library_member_journey.py", *argv])
    monkeypatch.setattr(journey, "MemberRequests", None)  # any request would fail loudly
    assert journey.main() == 2
    assert message in capsys.readouterr().err
