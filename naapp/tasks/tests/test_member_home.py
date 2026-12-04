"""The witness's standing-home reader (naapp-lib/testing/src/aweb_member_home.py).

Component tests of the Python copy of aw's standing-home read path, ported
from its Go tests at aweb 81d110e4, cli/go/aweb/internal/standinghome, on
synthetic homes written as those tests write them: service_test.go :61-477,
chain_test.go :9 and :19, marker_unix_test.go :30 and :74, resolve_test.go
:153, :279, :354, :488 and :562. Go's selection by environment and by the
default directory, and its marker writer, are not copied, so the cases that
exercise them are not ported. These are component evidence only: no supported
aw command writes a standing home yet.
"""

from __future__ import annotations

import ast
import base64
import fcntl
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any

import aweb_member_home as member_home
import pytest
import yaml
from aweb_member_home import (
    INSTALLED_CHAIN_FILE,
    MARKER_FILE,
    STATE_FRESH,
    STATE_STANDING,
    CertificateKeyMismatch,
    Home,
    NotStandingError,
    Service,
    StandingHomeRefused,
    load_installed_chain,
    load_service,
    load_signed_service,
    resolve,
)
from awid.did import did_key_from_signing_key, generate_keypair
from awid.team_certificate import issue_team_certificate

PILOT_BASE = "https://pilot.example/api"
PILOT_REGISTRY = "https://api.awdid.org"
PILOT_TEAM = "backend:awebai.org"
FROZEN_REGISTRY = "https://api.awid.ai"
VALID_MARKER = '{"type":"aweb-standing-home","version":1}'


@pytest.fixture
def temp(tmp_path: Path) -> Path:
    """The test's directory with the platform's ambient temp links resolved
    (macOS /var -> /private/var), as Go's canonicalTempDir."""
    return tmp_path.resolve()


def write_file(path: Path, content: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_bytes(content.encode() if isinstance(content, str) else content)
    path.chmod(0o600)


def make_standing_home(root: Path) -> Path:
    write_file(root / MARKER_FILE, VALID_MARKER + "\n")
    return root


def make_frozen_home(root: Path) -> Path:
    write_file(root / "signing.key", "frozen key")
    write_file(root / "identity.yaml", "did: did:key:z6Mk\n")
    return root


def save_identity(root: Path, did: str, registry: str) -> None:
    record = {"did": did, "custody": "self", "identity_scope": "local", "created_at": "2026-11-30T12:00:00Z"}
    if registry:
        record["registry_url"] = registry
    write_file(root / "identity.yaml", yaml.safe_dump(record, sort_keys=False))


def certificate_path(team: str) -> str:
    """awconfig.TeamCertificateRelativePath."""
    return "team-certs/" + team.strip().replace("__", "____").replace(":", "__") + ".pem"


def save_teams(root: Path, memberships: list[dict[str, str]], active: str = PILOT_TEAM) -> None:
    written = []
    for membership in memberships:
        entry = {k: v for k, v in membership.items() if v}
        entry["registry_operator_origin"] = ""
        written.append(entry)
    write_file(root / "teams.yaml", yaml.safe_dump({"active_team": active, "memberships": written}, sort_keys=False))


def bound_home(temp: Path, base: str, identity_registry: str, team_service: str, team_registry: str) -> Home:
    """A standing home written the way aw writes a connected one:
    identity.yaml with its registry, teams.yaml with one membership, and
    workspace.yaml naming the service."""
    root = make_standing_home(temp / "home")
    save_identity(root, "did:key:z6MkexampleKey", identity_registry)
    cert = certificate_path(PILOT_TEAM)
    save_teams(root, [{"team_id": PILOT_TEAM, "alias": "seat", "cert_path": cert,
                       "registry_url": team_registry, "aweb_url": team_service}])
    write_file(root / "workspace.yaml", yaml.safe_dump(
        {"aweb_url": base, "memberships": [{"team_id": PILOT_TEAM, "alias": "seat", "cert_path": cert}]},
        sort_keys=False,
    ))
    return resolve(root)


def save_signing_key(path: Path, seed: bytes) -> None:
    write_file(path, b"-----BEGIN ED25519 PRIVATE KEY-----\n" + base64.b64encode(seed)
               + b"\n-----END ED25519 PRIVATE KEY-----\n")


def save_certificate(home: Home, team: str, member_did_key: str, alias: str = "seat") -> None:
    team_key, _ = generate_keypair()
    certificate, _ = issue_team_certificate(
        team_id=team, team_signing_key=team_key, member_did_key=member_did_key, alias=alias,
        identity_scope="local",
    )
    write_file(home.root / certificate_path(PILOT_TEAM), json.dumps(certificate, indent=2) + "\n")


def signed_home(temp: Path, cert_team: str) -> tuple[Home, bytes]:
    """bound_home with the seat's signing key and its certificate for
    ``cert_team``, signed by a team key, stored where the membership names."""
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    key, _ = generate_keypair()
    save_signing_key(home.root / "signing.key", key)
    save_identity(home.root, did_key_from_signing_key(key), PILOT_REGISTRY)
    save_certificate(home, cert_team, did_key_from_signing_key(key))
    return home, key


def refusal(call: Any, *args: Any) -> StandingHomeRefused:
    with pytest.raises(StandingHomeRefused) as caught:
        call(*args)
    return caught.value


# -- service_test.go ----------------------------------------------------------


def test_load_service_returns_the_bound_base_and_registry(temp: Path) -> None:
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    assert load_service(home, PILOT_TEAM) == Service(
        base=PILOT_BASE, audience="https://pilot.example", registry=PILOT_REGISTRY, team=PILOT_TEAM,
        recorded_identity_registry=PILOT_REGISTRY, recorded_team_registry=PILOT_REGISTRY, alias="seat",
    )


def test_load_service_returns_the_checked_values_as_recorded(temp: Path) -> None:
    home = bound_home(temp, PILOT_BASE, "HTTPS://API.AWDID.ORG", PILOT_BASE, PILOT_REGISTRY)
    service = load_service(home, "")
    assert (service.team, service.recorded_identity_registry, service.recorded_team_registry) == (
        PILOT_TEAM, "HTTPS://API.AWDID.ORG", PILOT_REGISTRY,
    )


def test_load_service_ignores_inherited_locators(temp: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWEB_URL", "https://frozen.example")
    monkeypatch.setenv("AWID_REGISTRY_URL", "https://other-registry.example")
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    service = load_service(home, PILOT_TEAM)
    assert (service.base, service.registry) == (PILOT_BASE, PILOT_REGISTRY)


@pytest.mark.parametrize(
    ("base", "identity_registry", "team_service", "team_registry", "want"),
    [
        pytest.param("https://Pilot.Example/api/", PILOT_REGISTRY, "", PILOT_REGISTRY, "aweb_url", id="non-canonical base"),
        pytest.param(PILOT_BASE, PILOT_REGISTRY, "https://other.example/api", PILOT_REGISTRY, "team", id="team names another"),
        pytest.param(PILOT_BASE, PILOT_REGISTRY, "", PILOT_REGISTRY, "team", id="no team service"),
        pytest.param(PILOT_BASE, "not a registry", PILOT_BASE, "", "registry", id="malformed registry"),
        pytest.param(PILOT_BASE, "https://user@api.awdid.org", PILOT_BASE, "", "registry", id="registry userinfo"),
        pytest.param(PILOT_BASE, "https://api.awid.ai/v2", PILOT_BASE, "", "registry", id="frozen with a path"),
        pytest.param(PILOT_BASE, "https://api.awid.ai/api", PILOT_BASE, "", "frozen", id="frozen /api alias"),
        pytest.param(PILOT_BASE, "", PILOT_BASE, "", "registry", id="no registry"),
        pytest.param(PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, "https://other-registry.example", "registry", id="crossed registry"),
        pytest.param(PILOT_BASE, FROZEN_REGISTRY, PILOT_BASE, FROZEN_REGISTRY, "frozen", id="frozen registry"),
        pytest.param(PILOT_BASE, "", PILOT_BASE, FROZEN_REGISTRY, "frozen", id="frozen team registry"),
    ],
)
def test_load_service_refuses_an_unverified_binding(
    temp: Path, base: str, identity_registry: str, team_service: str, team_registry: str, want: str
) -> None:
    home = bound_home(temp, base, identity_registry, team_service, team_registry)
    assert want in str(refusal(load_service, home, PILOT_TEAM))


def test_load_service_needs_a_standing_home_with_a_binding(temp: Path) -> None:
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    assert refusal(load_service, Home(root=home.root, state=STATE_FRESH), PILOT_TEAM).code == "no_standing_identity"
    (home.root / "workspace.yaml").unlink()
    refusal(load_service, home, PILOT_TEAM)


def test_load_service_refuses_a_workspace_with_no_service(temp: Path) -> None:
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    path = home.root / "workspace.yaml"
    kept = [line for line in path.read_text().split("\n") if not line.startswith("aweb_url:")]
    path.write_text("\n".join(kept))
    refusal(load_service, home, PILOT_TEAM)


def test_load_service_returns_the_canonical_registry(temp: Path) -> None:
    home = bound_home(temp, PILOT_BASE, "HTTPS://API.AWDID.ORG", PILOT_BASE, PILOT_REGISTRY)
    assert load_service(home, PILOT_TEAM).registry == PILOT_REGISTRY


def test_load_service_refuses_a_padded_stored_base(temp: Path) -> None:
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    path = home.root / "workspace.yaml"
    data = path.read_text()
    padded = data.replace("aweb_url: " + PILOT_BASE, f'aweb_url: " {PILOT_BASE} "', 1)
    assert padded != data, f"the fixture's workspace.yaml has no plain aweb_url line:\n{data}"
    path.write_text(padded)
    refusal(load_service, home, PILOT_TEAM)


def test_load_service_uses_the_selected_team(temp: Path) -> None:
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    assert refusal(load_service, home, "other:awebai.org").code == "not_a_member"
    assert load_service(home, "").base == PILOT_BASE


def test_load_service_never_echoes_a_refused_url(temp: Path) -> None:
    secret = "s3cr3t-token"

    def with_credentials(origin: str) -> str:
        return origin.replace("https://", f"https://user:{secret}@", 1)

    home = bound_home(temp / "registry", PILOT_BASE, with_credentials(PILOT_REGISTRY), PILOT_BASE, "")
    assert secret not in str(refusal(load_service, home, PILOT_TEAM))
    home = bound_home(temp / "team", PILOT_BASE, PILOT_REGISTRY, with_credentials(PILOT_BASE), PILOT_REGISTRY)
    assert secret not in str(refusal(load_service, home, PILOT_TEAM))
    home = bound_home(temp / "workspace", PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    path = home.root / "workspace.yaml"
    path.write_text(path.read_text().replace("aweb_url: " + PILOT_BASE, "aweb_url: " + with_credentials(PILOT_BASE), 1))
    assert secret not in str(refusal(load_service, home, PILOT_TEAM))


def test_load_service_compares_registries_as_origins(temp: Path) -> None:
    home = bound_home(temp / "dot", PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, "https://api.awdid.org.")
    assert load_service(home, PILOT_TEAM).registry == PILOT_REGISTRY
    crossed = bound_home(temp / "crossed", PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, "https://other-registry.example")
    assert "crossed" in str(refusal(load_service, crossed, PILOT_TEAM))


def test_load_service_refuses_a_home_changed_while_read(temp: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)

    def change() -> None:
        save_teams(home.root, [{"team_id": PILOT_TEAM, "alias": "seat", "cert_path": certificate_path(PILOT_TEAM),
                                "registry_url": PILOT_REGISTRY, "aweb_url": "https://elsewhere.example/api"}])

    monkeypatch.setattr(member_home, "_after_service_read", change)
    assert "changed while" in str(refusal(load_service, home, PILOT_TEAM))


def lock_exclusive(home: Home) -> int:
    """A writer's exclusive hold of the home's lock (awconfig.TryLockExistingExclusive)."""
    fd = os.open(home.root / MARKER_FILE, os.O_RDONLY)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return fd


def test_load_service_does_not_read_during_an_update(temp: Path) -> None:
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    update = lock_exclusive(home)
    try:
        assert "being updated" in str(refusal(load_service, home, PILOT_TEAM))
    finally:
        os.close(update)
    load_service(home, PILOT_TEAM)


def test_load_service_leaves_the_home_unchanged(temp: Path) -> None:
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    before = sorted(os.listdir(home.root))
    load_service(home, PILOT_TEAM)
    assert sorted(os.listdir(home.root)) == before


def test_load_service_does_not_recreate_a_moved_home(temp: Path) -> None:
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    home.root.rename(home.root.with_name("home-moved"))
    refusal(load_service, home, PILOT_TEAM)
    assert not os.path.lexists(home.root)


def test_load_signed_service_selects_the_checked_teams_certificate(temp: Path) -> None:
    home, key = signed_home(temp, PILOT_TEAM)
    signed = load_signed_service(home, "")
    assert signed.service.team == PILOT_TEAM and signed.service.base == PILOT_BASE
    assert signed.certificate is not None and signed.certificate["team_id"] == PILOT_TEAM
    assert signed.signing_key == key
    assert signed.workspace is not None
    assert [m["team_id"] for m in signed.workspace["memberships"]] == [PILOT_TEAM]
    assert signed.identity is not None and signed.identity["did"] == did_key_from_signing_key(key)
    assert signed.membership is not None and signed.membership["team_id"] == PILOT_TEAM
    assert signed.membership["cert_path"] == certificate_path(PILOT_TEAM)
    assert signed.chain is None


def test_load_signed_service_refuses_an_identity_record_for_another_key(temp: Path) -> None:
    home, _ = signed_home(temp, PILOT_TEAM)
    save_identity(home.root, "did:key:z6MkexampleKey", PILOT_REGISTRY)
    assert "identity recorded" in str(refusal(load_signed_service, home, ""))


def test_load_signed_service_is_not_changed_during_the_reading(
    temp: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home, key = signed_home(temp, PILOT_TEAM)
    writer_locked: list[bool] = []

    def swap() -> None:
        try:
            os.close(lock_exclusive(home))
            writer_locked.append(True)
        except BlockingIOError:
            writer_locked.append(False)
        save_certificate(home, PILOT_TEAM, did_key_from_signing_key(key), alias="swapped")

    monkeypatch.setattr(member_home, "_after_service_read", swap)
    assert "changed while it was read" in str(refusal(load_signed_service, home, ""))
    assert writer_locked == [False], "a writer took the home's lock during the reading"


def test_load_signed_service_refuses_another_teams_certificate(temp: Path) -> None:
    home, _ = signed_home(temp, "other:awebai.org")
    assert "for team" in str(refusal(load_signed_service, home, ""))


def test_load_signed_service_refuses_another_members_certificate(temp: Path) -> None:
    home, _ = signed_home(temp, PILOT_TEAM)
    other, _ = generate_keypair()
    save_signing_key(home.root / "signing.key", other)
    assert "another key" in str(refusal(load_signed_service, home, ""))


def test_load_signed_service_reports_a_rotated_key_with_the_reading(temp: Path) -> None:
    home, _ = signed_home(temp, PILOT_TEAM)
    rotated, _ = generate_keypair()
    save_signing_key(home.root / "signing.key", rotated)
    rotated_did = did_key_from_signing_key(rotated)
    save_identity(home.root, rotated_did, PILOT_REGISTRY)
    with pytest.raises(CertificateKeyMismatch) as caught:
        load_signed_service(home, "")
    mismatch = caught.value
    assert mismatch.signing_did_key == rotated_did and mismatch.member_did_key != rotated_did
    assert "another key" in str(mismatch)
    read = mismatch.reading
    assert read is not None and read.service.base
    assert read.identity is not None and read.identity["did"] == rotated_did
    assert read.certificate is not None and read.certificate["member_did_key"] == mismatch.member_did_key
    assert read.signing_key == rotated


# -- chain_test.go and marker_unix_test.go ------------------------------------


def test_load_installed_chain_is_absent_without_a_file(temp: Path) -> None:
    assert load_installed_chain(make_standing_home(temp / "home")) is None


def test_load_installed_chain_refuses_what_the_record_reader_refuses(temp: Path) -> None:
    oversized = make_standing_home(temp / "oversized")
    write_file(oversized / INSTALLED_CHAIN_FILE, bytes(64 * 1024 + 1))
    refusal(load_installed_chain, oversized)
    malformed = make_standing_home(temp / "malformed")
    write_file(malformed / INSTALLED_CHAIN_FILE, "{}")
    refusal(load_installed_chain, malformed)
    linked = make_standing_home(temp / "linked")
    write_file(temp / "elsewhere.json", "{}")
    (linked / INSTALLED_CHAIN_FILE).symlink_to(temp / "elsewhere.json")
    refusal(load_installed_chain, linked)


def within_deadline(call: Any, *args: Any) -> BaseException | None:
    """``call``'s refusal; fails the test if the call blocks, as opening a FIFO
    would."""
    result: list[BaseException | None] = []

    def run() -> None:
        try:
            call(*args)
            result.append(None)
        except BaseException as exc:  # noqa: BLE001 - handed back to the test
            result.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(5)
    assert result, "reading the home blocked"
    return result[0]


@pytest.mark.parametrize(("name", "reason"), [("linked", "linked"), ("fifo", "unrecognized")])
def test_marker_must_be_a_regular_unlinked_file(temp: Path, name: str, reason: str) -> None:
    valid = make_standing_home(temp / "valid")
    root = temp / name
    root.mkdir(mode=0o700)
    if name == "linked":
        (root / MARKER_FILE).symlink_to(valid / MARKER_FILE)
    else:
        os.mkfifo(root / MARKER_FILE, 0o600)
    refused = within_deadline(resolve, root)
    assert isinstance(refused, NotStandingError) and refused.reason == reason


def test_load_installed_chain_never_opens_a_fifo(temp: Path) -> None:
    root = make_standing_home(temp / "fifo-chain")
    os.mkfifo(root / INSTALLED_CHAIN_FILE, 0o600)
    assert isinstance(within_deadline(load_installed_chain, root), StandingHomeRefused)


# -- resolve_test.go ------------------------------------------------------------


def test_resolve_refuses_homes_that_are_not_standing(temp: Path) -> None:
    frozen = make_frozen_home(temp / "frozen")
    mixed = make_standing_home(temp / "mixed")
    write_file(mixed / "identity.json", "{}")
    link_target = make_frozen_home(temp / "link-target")
    linked_home = temp / "linked-home"
    linked_home.symlink_to(link_target)
    linked_entry = make_standing_home(temp / "linked-entry")
    (linked_entry / INSTALLED_CHAIN_FILE).symlink_to(link_target / "signing.key")
    linked_dir = make_standing_home(temp / "linked-dir")
    (linked_dir / "id-issuance").symlink_to(temp)
    unrecognized = temp / "unrecognized"
    write_file(unrecognized / "notes.txt", "partial")
    malformed = temp / "malformed"
    write_file(malformed / MARKER_FILE, '{"type":"aweb-standing-home","version":2}')
    for root, reason in [
        (frozen, "unrecognized"), (mixed, "mixed"), (linked_home, "linked"), (linked_entry, "linked"),
        (linked_dir, "linked"), (unrecognized, "unrecognized"), (malformed, "unrecognized"),
    ]:
        with pytest.raises(NotStandingError) as caught:
            resolve(root)
        assert caught.value.reason == reason, root.name


def test_resolve_keeps_a_recognized_create_attempt(temp: Path) -> None:
    root = make_standing_home(temp / "attempt")
    write_file(root / member_home.CREATE_ATTEMPT_FILE, "{}")
    assert resolve(root) == Home(root=root, state=STATE_STANDING)


def test_resolve_keeps_an_attempt_with_only_its_key(temp: Path) -> None:
    root = make_standing_home(temp / "key-only")
    write_file(root / "signing.key", "key")
    assert resolve(root).state == STATE_STANDING


def test_resolve_treats_a_pre_marker_interruption_as_fresh(temp: Path) -> None:
    root = temp / "pre-marker"
    write_file(root / ".tmp.987654321", "partial marker")
    assert resolve(root).state == STATE_FRESH

    mixed = temp / "pre-marker-mixed"
    write_file(mixed / ".tmp.1", "partial")
    write_file(mixed / "notes.txt", "other")
    frozen = make_frozen_home(temp / "pre-marker-frozen")
    write_file(frozen / ".tmp.2", "partial")
    linked = temp / "pre-marker-linked"
    linked.mkdir(mode=0o700)
    (linked / ".tmp.3").symlink_to(temp)
    directory = temp / "pre-marker-dir"
    (directory / ".tmp.4").mkdir(parents=True, mode=0o700)
    for home, reason in [(mixed, "unrecognized"), (frozen, "unrecognized"), (linked, "linked"),
                         (directory, "unrecognized")]:
        with pytest.raises(NotStandingError) as caught:
            resolve(home)
        assert caught.value.reason == reason, home.name


def test_resolve_refuses_an_oversized_marker(temp: Path) -> None:
    control = temp / "control"
    write_file(control / MARKER_FILE, VALID_MARKER + "\n")
    assert resolve(control).state == STATE_STANDING
    oversized = temp / "oversized"
    write_file(oversized / MARKER_FILE, VALID_MARKER + " " * 2048 + "x")
    with pytest.raises(NotStandingError) as caught:
        resolve(oversized)
    assert caught.value.reason == "unrecognized"


# -- What Go's decoders refuse --------------------------------------------------
#
# The records decode as awconfig decodes them at 81d110e4: YAML with yaml.v3
# v3.0.1, the credential manifest and marker with encoding/json into their
# typed structs. Each case was checked against Go 1.26.11 (yaml.v3 decode.go
# mapping(); json.Unmarshal of every JSON case here, and of every non-ASCII
# rune as a key, which only U+017F and U+212A match to an ASCII field).


@pytest.mark.parametrize(
    "spelling",
    [
        pytest.param("{parent}/./{name}", id="dot component"),
        pytest.param("{parent}/../{parent_name}/{name}", id="dot-dot component"),
        pytest.param("{parent}//{name}", id="repeated separator"),
        pytest.param("/{parent}/{name}", id="leading double separator"),
    ],
)
def test_resolve_refuses_a_path_that_is_not_clean(temp: Path, spelling: str) -> None:
    root = make_standing_home(temp / "home")
    raw = spelling.format(parent=root.parent, parent_name=root.parent.name, name=root.name)
    assert refusal(resolve, raw).code == "home_selection_invalid"


def test_resolve_drops_only_trailing_separators(temp: Path) -> None:
    root = make_standing_home(temp / "home")
    assert resolve(f"{root}//") == Home(root=root, state=STATE_STANDING)


@pytest.mark.parametrize(
    ("record", "edit", "code"),
    [
        pytest.param("workspace.yaml", lambda text: "aweb_url: https://other.example/api\n" + text,
                     "credentials_unreadable", id="workspace key"),
        pytest.param("workspace.yaml", lambda text: '"aweb_url": https://other.example/api\n' + text,
                     "credentials_unreadable", id="workspace key quoted"),
        pytest.param("teams.yaml", lambda text: text.replace("  alias: seat\n", "  alias: seat\n  alias: seat\n"),
                     "credentials_unreadable", id="membership key"),
        pytest.param("identity.yaml", lambda text: "did: did:key:z6Mkother\n" + text,
                     "identity_unreadable", id="identity key"),
    ],
)
def test_load_service_refuses_a_record_with_a_repeated_key(temp: Path, record: str, edit: Any, code: str) -> None:
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    write_file(home.root / record, edit((home.root / record).read_text()))
    assert refusal(load_service, home, PILOT_TEAM).code == code


@pytest.mark.parametrize(
    ("record", "edit", "code"),
    [
        pytest.param("teams.yaml", lambda text: text.replace("memberships:\n", "memberships: [\n", 1),
                     "credentials_unreadable", id="teams"),
        pytest.param("workspace.yaml", lambda text: text + "aweb_url: [\n", "credentials_unreadable", id="workspace"),
        pytest.param("identity.yaml", lambda text: text + "did: {\n", "identity_unreadable", id="identity"),
    ],
)
def test_load_service_refuses_a_record_that_does_not_parse(temp: Path, record: str, edit: Any, code: str) -> None:
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    write_file(home.root / record, edit((home.root / record).read_text()))
    refused = refusal(load_service, home, PILOT_TEAM)
    assert refused.code == code
    assert "[" not in str(refused) and "{" not in str(refused)


def current_projection(home: Home) -> str:
    """The projection of the home's credentials now (awconfig CaptureCredentials)."""
    return member_home._capture_credentials(home.root).current


def save_credential_records(home: Home, manifest: str, marker: str | None = None) -> None:
    projection = current_projection(home)
    write_file(home.root / "credential-generation.json", manifest.replace('"P"', f'"{projection}"'))
    if marker is not None:
        write_file(home.root / "credential-update.json", marker.replace('"P"', f'"{projection}"'))


@pytest.mark.parametrize(
    "manifest",
    [
        '{"generation":1.5,"projection":"P"}',
        '{"generation":1.0,"projection":"P"}',
        '{"generation":1e0,"projection":"P"}',
        '{"generation":9223372036854775808,"projection":"P"}',
        '{"generation":"1","projection":"P"}',
        '{"generation":true,"projection":"P"}',
        '{"generation":NaN,"projection":"P"}',
        '{"generation":1,"projection":null}',
        '{"generation":1,"projection":7}',
        '{"generation":0,"projection":"P"}',
        "[]",
        '"x"',
        "null",
        '﻿{"generation":1,"projection":"P"}',
        '{"generation":1,"projection":"P"} x',
        '{"generat\u0130on":1,"projection":"P"}',
        '{"generat\u0131on":1,"projection":"P"}',
    ],
)
def test_load_service_refuses_a_manifest_go_does_not_decode(temp: Path, manifest: str) -> None:
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    save_credential_records(home, manifest)
    assert refusal(load_service, home, PILOT_TEAM).code == "credentials_unreadable"


@pytest.mark.parametrize(
    "manifest",
    [
        '{"generation":1,"projection":"P"}',
        '{"generation":9223372036854775807,"projection":"P"}',
        '{"GENERATION":1,"Projection":"P"}',
        '{"generation":2,"projection":"P","generation":1}',
        '{"generation":1,"projection":"P","projection":null}',
        '{"generation":1,"projection":"P","extra":[1,{"a":2}]}',
    ],
)
def test_load_service_reads_a_manifest_as_go_decodes_it(temp: Path, manifest: str) -> None:
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    save_credential_records(home, manifest, '{"txid":"t","target_generation":1}')
    assert load_service(home, PILOT_TEAM).base == PILOT_BASE


@pytest.mark.parametrize(
    "marker",
    [
        '{"txid":"t","target_generation":1.5}',
        '{"txid":"t","target_generation":0.5}',
        '{"txid":"t","target_generation":"1"}',
        '{"txid":1,"target_generation":1}',
        '{"txid":"t","target_generation":1,"operation":"x"}',
        '{"txid":"t","target_generation":1,"operation":{"command":1}}',
        '{"txid":"t","target_generation":1,"base":[]}',
        '{"txid":"t","target_generation":1,"base":{"generation":"1"}}',
        '{"txid":"t","target_generation":1,"baſe":{"generation":"1"}}',
        '{"txid":"","target_generation":1}',
        '{"txid":null,"target_generation":1}',
    ],
)
def test_load_service_refuses_a_marker_go_does_not_decode(temp: Path, marker: str) -> None:
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    save_credential_records(home, '{"generation":1,"projection":"P"}', marker)
    assert refusal(load_service, home, PILOT_TEAM).code == "credentials_unreadable"


@pytest.mark.parametrize(
    ("marker", "readable"),
    [
        ('{"txid":"t","target_generation":1}', True),
        ('{"TXID":"t","target_generation":1}', True),
        ('{"txid":"t","target_generation":null}', True),
        ('{"txid":"t","target_generation":1,"operation":null,"base":{"generation":1,"projection":"P"}}', True),
        ('{"txid":"t","target_generation":1,"operation":{"command":"c","intent":"i"}}', True),
        ('{"txid":"t","target_generation":1,"ba\u017fe":{"generation":1,"projection":"P"}}', True),
        ('{"txid":"t","target_generation":2}', False),
    ],
)
def test_load_service_reads_a_marker_as_go_decodes_it(temp: Path, marker: str, readable: bool) -> None:
    home = bound_home(temp, PILOT_BASE, PILOT_REGISTRY, PILOT_BASE, PILOT_REGISTRY)
    save_credential_records(home, '{"generation":1,"projection":"P"}', marker)
    if readable:
        assert load_service(home, PILOT_TEAM).base == PILOT_BASE
    else:
        assert refusal(load_service, home, PILOT_TEAM).code == "binding_mid_update"


@pytest.mark.parametrize(
    ("marker", "standing"),
    [
        ('{"type":"aweb-standing-home","version":1}', True),
        ('{"TYPE":"aweb-standing-home","Version":1}', True),
        ('{"type":"aweb-standing-home","vers\u0130on":1}', False),
        ('{"type":"aweb-standing-home","vers\u0131on":1}', False),
        ('{"type":"aweb-standing-home","version":1.0}', False),
        ('{"type":"aweb-standing-home","version":"1"}', False),
        ('﻿{"type":"aweb-standing-home","version":1}', False),
    ],
)
def test_resolve_reads_the_marker_as_go_decodes_it(temp: Path, marker: str, standing: bool) -> None:
    root = temp / "home"
    write_file(root / MARKER_FILE, marker)
    if standing:
        assert resolve(root).state == STATE_STANDING
    else:
        with pytest.raises(NotStandingError):
            resolve(root)


@pytest.mark.parametrize(
    "edit",
    [
        pytest.param(lambda text: "﻿" + text, id="byte order mark"),
        pytest.param(lambda text: text.replace('"version": 1', '"version": "1"'), id="text version"),
        pytest.param(lambda text: text.replace('"version": 1', '"version": 1.0'), id="fractional version"),
        pytest.param(lambda text: text.replace('"alias": "seat"', '"alias": 7'), id="numeric alias"),
        pytest.param(lambda text: text.replace('"team_did_key": ', '"team_did_\u212aey": 7, "team_did_key": '),
                     id="numeric key under the Kelvin sign"),
    ],
)
def test_load_signed_service_refuses_a_certificate_go_does_not_decode(temp: Path, edit: Any) -> None:
    home, _ = signed_home(temp, PILOT_TEAM)
    path = home.root / certificate_path(PILOT_TEAM)
    write_file(path, edit(path.read_text()))
    assert refusal(load_signed_service, home, "").code == "certificate_unreadable"


# -- The Tasks image ------------------------------------------------------------


def test_the_reader_imports_only_what_the_tasks_image_installs() -> None:
    """The witness mounts the reader beside its own code and runs it with the
    Tasks image's interpreter, which has PyYAML and awid but no test
    dependencies: it imports only those and the standard library."""
    tree = ast.parse(Path(member_home.__file__).read_text())
    imported = {
        (node.module if isinstance(node, ast.ImportFrom) else alias.name).split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.Import | ast.ImportFrom) and not (isinstance(node, ast.ImportFrom) and node.level)
        for alias in node.names
    }
    assert imported - sys.stdlib_module_names - {"__future__"} == {"yaml", "awid"}
