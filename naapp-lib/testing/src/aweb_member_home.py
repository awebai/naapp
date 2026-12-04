"""A team member's standing home, read without writing, as aw reads it.

Test code shared by test and witness tooling (the Tasks witness). It imports
only the standard library, PyYAML and awid, so it runs under an app image's own
interpreter, mounted beside the code that uses it.

It copies the read path of aw's standing-home reader at the pinned aweb
revision 81d110e4, cli/go/aweb/internal/standinghome: :func:`resolve` is
Resolve for an explicit home (resolve.go), :func:`load_service` and
:func:`load_signed_service` are LoadService and LoadSignedService
(service.go), and :func:`load_installed_chain` is LoadInstalledChain
(chain.go), with aw's file loaders they call (cli/go/aweb/awconfig, awid). The
checks run in the Go order and refuse what Go refuses; a refusal is
:class:`StandingHomeRefused`, whose ``code`` names the Go refusal and whose
message is Go's. Refusals name a field, never a value that may carry
credentials, and never key material.

Two differences from Go, both for a home mounted read-only:

- the home's lock is taken shared on the marker opened read-only, without
  blocking (Go opens it read-write, which a read-only mount refuses);
- a record field that holds anything but text is refused, where Go's decoder
  may convert a scalar.

:func:`verify_member_chain` then verifies an installed chain with
``verify_id_chain``, for the home's actual subject, with the registry's
current status and the namespace authority its domain's DNS names.
"""

from __future__ import annotations

import base64
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml
from awid.atomic_claim import canonical_registry_origin
from awid.did import did_key_from_signing_key, public_key_from_did
from awid.dns_verify import DEFAULT_AWID_REGISTRY_URL
from awid.external_authority import (
    SystemTXTOutcomeResolver,
    TXTOutcomeResolver,
    discover_registry_authority,
)
from awid.id_certificates import (
    IDCertificateError,
    IDChainEvidence,
    decode_id_chain_header,
    status_request,
    verify_id_chain,
)
from awid.registry import RegistryClient
from awid.signing import load_signing_key_pem
from awid.team_server_record import canonical_team_server_url

MARKER_FILE = "standing-home.json"
CREATE_ATTEMPT_FILE = "unaddressed-identity-create.json"
INSTALLED_CHAIN_FILE = "id-chain.json"
TEAM_KEYS_DIR = "team-keys"

_MARKER_TYPE = "aweb-standing-home"
_MARKER_VERSION = 1
_MAX_MARKER_BYTES = 1024
_MAX_WORKSPACE_BYTES = 64 * 1024
_MAX_CHAIN_BYTES = 64 * 1024
_CREDENTIAL_CAPTURE_WAIT = 2.0

# The files supported by the standing commands, after the marker (resolve.go).
_ENTRIES = frozenset(
    {
        MARKER_FILE,
        CREATE_ATTEMPT_FILE,
        CREATE_ATTEMPT_FILE + ".lock",
        "signing.key",
        "identity.yaml",
        "workspace.yaml",
        "teams.yaml",
        "team-certs",
        TEAM_KEYS_DIR,
        "credential-generation.json",
        "credential-update.json",
        "credential-update.lock",
        "credential-reader.lock",
        "encryption.yaml",
        "encryption-keys",
        INSTALLED_CHAIN_FILE,
        "requests",
        "invitations",
        "id-issuance",
        "retirements",
    }
)
_STAGING_NAME = re.compile(r"^\.tmp\.[0-9]+$")

STATE_FRESH = "fresh"
STATE_STANDING = "standing"


class StandingHomeRefused(Exception):
    """A refusal: ``code`` names it, the message is Go's."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class NotStandingError(StandingHomeRefused):
    """A selected home that aw's standing client did not write; ``reason``
    is Go's (linked, mixed, unrecognized)."""

    def __init__(self, root: Path, reason: str, detail: str) -> None:
        super().__init__(
            f"home_{reason}",
            f"identity home {root.as_posix()} is not a standing home ({reason}): {detail}",
        )
        self.reason = reason


@dataclass(frozen=True)
class Home:
    root: Path
    state: str


@dataclass(frozen=True)
class Service:
    """Where a standing home's signed requests go (service.go Service)."""

    base: str
    audience: str
    registry: str
    team: str
    recorded_identity_registry: str
    recorded_team_registry: str
    alias: str


@dataclass(frozen=True)
class SignedService:
    """A service binding with what a request to it is signed with, all read
    in the binding's one locked reading (service.go SignedService)."""

    service: Service
    certificate: dict[str, Any] | None = None
    signing_key: bytes | None = field(default=None, repr=False)
    identity: dict[str, str] | None = None
    membership: dict[str, Any] | None = None
    chain: dict[str, Any] | None = None
    workspace: dict[str, Any] | None = None


class CertificateKeyMismatch(StandingHomeRefused):
    """A team certificate issued to another key than the home's, refused with
    the complete reading (service.go CertificateKeyMismatchError)."""

    def __init__(self, team: str, member_did_key: str, signing_did_key: str) -> None:
        super().__init__(
            "certificate_key_mismatch",
            f"the certificate recorded for team {team} is for another key than this home's"
            f" (member_did_key {member_did_key}, signing key {signing_did_key})",
        )
        self.member_did_key = member_did_key
        self.signing_did_key = signing_did_key
        self.reading: SignedService | None = None


# -- Records ----------------------------------------------------------------


def read_record(path: Path, limit: int) -> bytes:
    """A home record, only as a regular file that is not a link, checked to be
    the file it inspected, and refused above ``limit`` bytes (resolve.go
    readRecord). A special file is never opened."""
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode):
        raise OSError(f"{path.as_posix()} is not a regular file")
    with open(path, "rb") as file:
        opened = os.fstat(file.fileno())
        if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
            raise OSError(f"{path.as_posix()} changed while it was read")
        data = file.read(limit + 1)
    if len(data) > limit:
        raise OSError(f"{path.as_posix()} is larger than {limit} bytes")
    return data


def _read_private_regular(path: Path) -> bytes | None:
    """``path``'s bytes, None when absent; anything there that is not a
    regular file is an error (awconfig readPrivateRegular)."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise OSError(f"{path.as_posix()} is not a regular file")
    return path.read_bytes()


def _allowed_ambient_symlink_prefix(path: Path) -> bool:
    if path in (Path("/tmp"), Path("/var")):
        return True
    return Path(tempfile.gettempdir()).is_relative_to(path)


def _reject_symlinked_existing_components(path: Path, label: str) -> None:
    """pathpreflight.RejectSymlinkedExistingComponents, with the ambient temp
    prefix allowed."""
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(info.st_mode):
            if _allowed_ambient_symlink_prefix(current):
                continue
            raise OSError(f"{label} parent {current.as_posix()} must not be a symlink")
        if not stat.S_ISDIR(info.st_mode):
            raise OSError(f"{label} parent {current.as_posix()} must be a directory")


def _preflight_file(path: Path, label: str) -> None:
    """pathpreflight.PreflightFile: no linked parent, and the file, when
    present, a regular file that is not a link."""
    _reject_symlinked_existing_components(path.parent, label)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        raise OSError(f"{label} {path.as_posix()} must not be a symlink")
    if not stat.S_ISREG(info.st_mode):
        raise OSError(f"{label} {path.as_posix()} must be a regular file")


def _home_path(root: Path, relative: str) -> Path:
    """awconfig.IdentityHomePath: a relative slash path inside the home."""
    relative = relative.strip()
    if not relative or relative.startswith("/") or "\\" in relative:
        raise OSError(f"identity path must be a relative forward-slash path: {relative!r}")
    clean = os.path.normpath(relative)
    if clean == ".." or clean.startswith("../"):
        raise OSError(f"identity path escapes identity home: {relative!r}")
    path = root / clean
    _preflight_file(path, "identity file")
    return path


def _stored_path(root: Path, stored: str) -> Path:
    """awconfig.IdentityHomeStoredPath."""
    stored = stored.strip()
    return _home_path(root, stored.removeprefix(".aw/"))


class _TextLoader(yaml.SafeLoader):
    """Plain scalars stay text, as aw's records hold them; only null is
    resolved. A mapping that repeats a key is refused, as yaml.v3 refuses it
    (decode.go mapping(): two keys of the same node kind and value)."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        keys = set()
        for key, _ in node.value:
            spelled = (key.id, key.value if isinstance(key, yaml.ScalarNode) else "")
            if spelled in keys:
                raise yaml.constructor.ConstructorError(None, None, "a mapping key is repeated", key.start_mark)
            keys.add(spelled)
        return super().construct_mapping(node, deep)


_TextLoader.yaml_implicit_resolvers = {
    first: [(tag, pattern) for tag, pattern in resolvers if tag == "tag:yaml.org,2002:null"]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def _yaml_document(data: bytes, name: str) -> dict[str, Any] | None:
    """The record's mapping, or None for an empty or null document, which
    aw's decoder leaves at its zero value without checking it. A record
    yaml.v3 does not decode is refused here, without the parser's excerpt of
    its contents."""
    try:
        value = yaml.load(data, Loader=_TextLoader)
    except yaml.YAMLError:
        raise ValueError(f"{name}: not a record aw decodes") from None
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ValueError(f"{name}: not a mapping")
    return value


def _yaml(data: bytes, name: str) -> dict[str, Any]:
    value = _yaml_document(data, name)
    return {} if value is None else value


class _Members(list[tuple[str, Any]]):
    """A JSON object's members, in order."""


class _Fraction(str):
    """A JSON number written with a fraction or an exponent."""


def _not_json(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _json_as_go_reads(data: bytes) -> Any:
    """``data`` as encoding/json reads it: objects as their members in order,
    numbers that are not integer literals as written. Invalid UTF-8 is
    replaced; a byte order mark, NaN or Infinity, or trailing data refuses."""
    return json.loads(
        data.decode("utf-8", errors="replace"),
        object_pairs_hook=_Members, parse_float=_Fraction, parse_constant=_not_json,
    )


# The non-ASCII runes that encoding/json matches to an ASCII field name, found
# by unmarshalling every non-ASCII rune as a key (Go 1.26.11): long s and the
# Kelvin sign.
_GO_FOLD = {"\u017f": "S", "\u212a": "K"}


def _go_fold(key: str) -> str:
    return "".join(c.upper() if c.isascii() else _GO_FOLD.get(c, c) for c in key)


def _go_struct(value: Any, fields: dict[str, Any]) -> dict[str, Any]:
    """encoding/json's decoding of ``value`` into a struct of ``fields``, each
    ``int`` (int64), ``str`` or a nested struct's fields: a member sets the
    field its name folds to, the last one wins, null sets nothing, other
    members are ignored, and a value of another type refuses (ValueError)."""
    decoded: dict[str, Any] = {
        name: 0 if kind is int else "" if kind is str else _go_struct(None, kind)
        for name, kind in fields.items()
    }
    if value is None:
        return decoded
    if not isinstance(value, _Members):
        raise ValueError("not an object")
    names = {name.upper(): name for name in fields}
    for key, member in value:
        name = names.get(_go_fold(key))
        if name is None or member is None:
            continue
        kind = fields[name]
        if kind is int:
            if type(member) is not int or not -(2**63) <= member < 2**63:
                raise ValueError(f"{name} is not an int64")
        elif kind is str:
            if type(member) is not str:
                raise ValueError(f"{name} is not a string")
        else:
            member = _go_struct(member, kind)
        decoded[name] = member
    return decoded


def _go_record(data: bytes, fields: dict[str, Any]) -> dict[str, Any]:
    """The record json.Unmarshal decodes from ``data`` into a struct of
    ``fields``; ValueError where it refuses."""
    try:
        return _go_struct(_json_as_go_reads(data), fields)
    except RecursionError:
        raise ValueError("nested too deeply") from None


def _text(record: dict[str, Any], key: str, name: str) -> str:
    value = record.get(key)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{name}: {key} is not text")
    return value


def _list(record: dict[str, Any], key: str, name: str) -> list[dict[str, Any]]:
    value = record.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError(f"{name}: {key} is not a list of records")
    return value


def _load_identity(path: Path) -> dict[str, str]:
    """awconfig.LoadWorktreeIdentityFrom: the identity record, its scope
    checked."""
    _preflight_file(path, "identity file")
    record = _yaml(path.read_bytes(), "identity.yaml")
    identity = {
        key: _text(record, key, "identity.yaml")
        for key in ("did", "stable_id", "address", "custody", "identity_scope", "registry_url")
    }
    raw_scope = identity["identity_scope"].strip()
    raw_lifetime = _text(record, "lifetime", "identity.yaml").strip()
    scope = ""
    if raw_scope:
        scope = raw_scope.lower()
        if scope not in ("local", "global"):
            raise ValueError('identity_scope must be "local" or "global"')
    if raw_lifetime:
        compat = {"ephemeral": "local", "persistent": "global"}.get(raw_lifetime.lower(), "")
        if not compat:
            raise ValueError('deprecated lifetime must be "ephemeral" or "persistent"')
        if scope and scope != compat:
            raise ValueError(
                f"identity_scope {raw_scope!r} conflicts with deprecated lifetime {raw_lifetime!r}"
            )
        scope = scope or compat
    identity["identity_scope"] = scope
    return identity


_MEMBERSHIP_FIELDS = ("team_id", "alias", "cert_path", "joined_at", "registry_url", "aweb_url")


def _team_state(data: bytes) -> dict[str, Any]:
    """teams.yaml decoded as aw's TeamState.UnmarshalYAML decodes it:
    normalized, then validated."""
    record = _yaml_document(data, "teams.yaml")
    if record is None:
        return {"active_team": "", "memberships": []}
    memberships = []
    for raw in _list(record, "memberships", "teams.yaml"):
        membership: dict[str, Any] = {
            key: _text(raw, key, "teams.yaml").strip() for key in _MEMBERSHIP_FIELDS
        }
        membership["cert_path"] = membership["cert_path"].replace(os.sep, "/")
        membership["team_key"] = raw.get("team_key")
        if not any(membership[key] for key in ("team_id", "cert_path", "alias", "joined_at")):
            continue
        memberships.append(membership)
    state = {"active_team": _text(record, "active_team", "teams.yaml").strip(), "memberships": memberships}
    if not memberships:
        raise ValueError("teams.yaml must contain at least one membership")
    if not state["active_team"]:
        raise ValueError("teams.yaml is missing active_team")
    seen: set[str] = set()
    for membership in memberships:
        if not membership["team_id"]:
            raise ValueError("teams.yaml membership is missing team_id")
        team_key = membership["team_key"]
        if team_key is not None:
            if not isinstance(team_key, dict) or team_key.get("state") not in ("confirmed", "unconfirmed"):
                raise ValueError(
                    f"teams.yaml membership {membership['team_id']!r}: invalid team-key"
                    " confirmation state; repair the membership evidence"
                )
            try:
                public_key_from_did(str(team_key.get("did_key") or ""))
            except ValueError as exc:
                raise ValueError(
                    f"teams.yaml membership {membership['team_id']!r}: invalid stored team key:"
                    f" {exc}; repair the membership evidence"
                ) from None
        if not membership["cert_path"]:
            raise ValueError(f"teams.yaml membership {membership['team_id']!r} is missing cert_path")
        key = membership["team_id"].lower()
        if key in seen:
            raise ValueError(f"teams.yaml contains duplicate membership for {membership['team_id']!r}")
        seen.add(key)
    if not any(m["team_id"].lower() == state["active_team"].lower() for m in memberships):
        raise ValueError(f"teams.yaml active_team {state['active_team']!r} is not present in memberships")
    return state


def _load_team_state(root: Path) -> dict[str, Any]:
    """awconfig.LoadTeamStateFromIdentityHome."""
    path = _home_path(root, "teams.yaml")
    _preflight_file(path, "team state file")
    return _team_state(path.read_bytes())


_WORKSPACE_MEMBERSHIP_FIELDS = ("team_id", "alias", "role_name", "workspace_id", "cert_path", "joined_at")
_WORKSPACE_FIELDS = (
    "aweb_url", "api_key", "active_team", "human_name", "agent_type", "repo_id", "canonical_origin",
    "aweb_tmux_tmpdir", "hostname", "workspace_path", "updated_at",
)
_REMOVED_WORKSPACE_FIELDS = frozenset(
    {
        "awid_url", "cloud_url", "custody", "did", "identity_handle", "identity_id", "lifetime",
        "namespace_slug", "project_id", "project_slug", "role", "signing_key", "stable_id",
    }
)


def _workspace_fields_refusal(record: dict[str, Any]) -> str | None:
    """awconfig inspectWorkspaceYAMLKeys: the refusal of a workspace.yaml that
    holds a legacy, removed or unsupported field, or None."""
    removed: list[str] = []
    unsupported: list[str] = []
    legacy = {"server_url": False, "team_address": False, "team_id": False}
    for raw_key, value in record.items():
        key = str(raw_key).strip()
        if not key:
            continue
        if key == "memberships":
            if not isinstance(value, list):
                continue
            for index, item in enumerate(value):
                if not isinstance(item, dict):
                    continue
                for raw_field in item:
                    name = str(raw_field).strip()
                    if not name or name in _WORKSPACE_MEMBERSHIP_FIELDS:
                        continue
                    label = f"memberships[{index}].{name}"
                    (removed if name in _REMOVED_WORKSPACE_FIELDS else unsupported).append(label)
            continue
        if key in _WORKSPACE_FIELDS:
            continue
        if key in legacy:
            legacy[key] = True
        else:
            (removed if key in _REMOVED_WORKSPACE_FIELDS else unsupported).append(key)
    if legacy["server_url"]:
        return "workspace.yaml uses removed server_url. Run `aw init` to reinitialize this worktree."
    if legacy["team_address"]:
        return (
            "workspace.yaml uses removed team_address. team_address was renamed to team_id with"
            " colon-form value; run `aw init` to regenerate this worktree."
        )
    if legacy["team_id"]:
        return "workspace.yaml uses single-team shape. Run `aw workspace migrate-multi-team`."
    if removed:
        return (
            f"workspace.yaml uses removed fields: {', '.join(sorted(removed))}."
            " Run `aw init` to reinitialize this worktree."
        )
    if unsupported:
        return (
            f"workspace.yaml contains unsupported fields: {', '.join(sorted(unsupported))}."
            " Remove them and keep only the canonical workspace binding keys."
        )
    return None


def _workspace(data: bytes) -> dict[str, Any]:
    """workspace.yaml decoded as aw's WorktreeWorkspace.UnmarshalYAML decodes
    it: its fields inspected, normalized, then validated."""
    record = _yaml_document(data, "workspace.yaml")
    if record is None:
        return {"aweb_url": "", "api_key": "", "memberships": []}
    fields = {key: _text(record, key, "workspace.yaml") for key in _WORKSPACE_FIELDS}
    raw_memberships = [
        {key: _text(raw, key, "workspace.yaml") for key in _WORKSPACE_MEMBERSHIP_FIELDS}
        for raw in _list(record, "memberships", "workspace.yaml")
    ]
    refused = _workspace_fields_refusal(record)
    if refused is not None:
        raise ValueError(refused)
    memberships = []
    for raw in raw_memberships:
        membership = {key: value.strip() for key, value in raw.items()}
        membership["cert_path"] = membership["cert_path"].replace(os.sep, "/")
        if any(membership.values()):
            memberships.append(membership)
    workspace = {"aweb_url": fields["aweb_url"].strip(), "api_key": fields["api_key"].strip(),
                 "memberships": memberships}
    if not workspace["aweb_url"]:
        raise ValueError("workspace.yaml is missing aweb_url")
    if not memberships:
        raise ValueError("workspace.yaml must contain at least one membership")
    seen: set[str] = set()
    for membership in memberships:
        if not membership["team_id"]:
            raise ValueError("workspace.yaml membership is missing team_id")
        if not membership["cert_path"]:
            raise ValueError(f"workspace.yaml membership {membership['team_id']!r} is missing cert_path")
        key = membership["team_id"].lower()
        if key in seen:
            raise ValueError(f"workspace.yaml contains duplicate membership for {membership['team_id']!r}")
        seen.add(key)
    return workspace


def _load_workspace(path: Path) -> dict[str, Any]:
    """awconfig.LoadWorktreeWorkspaceFrom."""
    _preflight_file(path, "workspace file")
    return _workspace(path.read_bytes())


# -- Credential capture -----------------------------------------------------


def _go_json(value: Any) -> bytes:
    """``value`` as Go's json.Marshal writes it: sorted keys, no spaces, and
    &, <, >, U+2028 and U+2029 escaped."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    for raw, escaped in (("&", "\\u0026"), ("<", "\\u003c"), (">", "\\u003e"),
                         (" ", "\\u2028"), (" ", "\\u2029")):
        text = text.replace(raw, escaped)
    return text.encode()


def _digest_or_absent(data: bytes | None) -> str | None:
    return None if data is None else hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class _CredentialState:
    generation: int
    projection: str
    marker: dict[str, Any] | None
    current: str

    def committed(self) -> bool:
        return (
            self.marker is not None
            and self.marker["target_generation"] <= self.generation
            and self.projection == self.current
        )


def _capture_credentials(root: Path) -> _CredentialState:
    """awconfig.CaptureCredentials: one reading of the home's credential
    inputs, their projection, and its manifest and marker."""
    files: dict[str, bytes] = {}

    def read(rel: str) -> None:
        data = _read_private_regular(root / rel)
        if data is not None:
            files[rel] = data

    for rel in ("identity.yaml", "signing.key", "teams.yaml", "workspace.yaml", INSTALLED_CHAIN_FILE):
        read(rel)
    teams = _team_state(files["teams.yaml"]) if files.get("teams.yaml") else {
        "active_team": "", "memberships": []
    }
    workspace = _workspace(files.get("workspace.yaml", b""))
    cert_paths = {m["cert_path"] for m in teams["memberships"]} | {
        m["cert_path"] for m in workspace["memberships"]
    }
    certs: dict[str, str | None] = {}
    for stored in cert_paths:
        if not stored.strip():
            continue
        rel = _stored_path(root, stored).relative_to(root).as_posix()
        read(rel)
        certs[rel] = _digest_or_absent(files.get(rel))
    team_memberships = sorted(
        (
            {"team_id": m["team_id"], "alias": m["alias"], "cert_path": m["cert_path"],
             "registry_url": m["registry_url"], "aweb_url": m["aweb_url"]}
            for m in teams["memberships"]
        ),
        key=lambda m: m["team_id"],
    )
    workspace_memberships = sorted(
        (
            {"team_id": m["team_id"], "alias": m["alias"], "cert_path": m["cert_path"],
             "workspace_id": m["workspace_id"]}
            for m in workspace["memberships"]
        ),
        key=lambda m: m["team_id"],
    )
    projection = hashlib.sha256(
        _go_json(
            {
                "identity": _digest_or_absent(files.get("identity.yaml")),
                "signing_key": _digest_or_absent(files.get("signing.key")),
                "chain": _digest_or_absent(files.get(INSTALLED_CHAIN_FILE)),
                "certificates": certs,
                "teams": {"active_team": teams["active_team"], "memberships": team_memberships},
                "workspace": {
                    "aweb_url": workspace["aweb_url"],
                    "api_key": workspace["api_key"],
                    "memberships": workspace_memberships,
                },
            }
        )
    ).hexdigest()

    generation, published = 0, ""
    data = _read_private_regular(root / "credential-generation.json")
    if data is not None:
        try:
            manifest = _go_record(data, {"generation": int, "projection": str})
            generation, published = manifest["generation"], manifest["projection"]
            if generation < 1 or not published:
                raise ValueError
        except ValueError:
            raise ValueError(
                f"{(root / 'credential-generation.json').as_posix()} is not a credential manifest"
            ) from None
    marker = None
    data = _read_private_regular(root / "credential-update.json")
    if data is not None:
        try:
            marker = _go_record(data, {
                "txid": str,
                "operation": {"command": str, "intent": str},
                "base": {"generation": int, "projection": str},
                "target_generation": int,
            })
            if not marker["txid"]:
                raise ValueError
        except ValueError:
            raise ValueError(
                f"{(root / 'credential-update.json').as_posix()} is not a credential update marker"
            ) from None
    return _CredentialState(generation, published, marker, projection)


def _published_credentials(home: Home) -> _CredentialState:
    """service.go publishedCredentials: the capture, refusing an update that
    has not completed."""
    try:
        state = _capture_credentials(home.root)
    except (OSError, ValueError) as exc:
        raise StandingHomeRefused(
            "credentials_unreadable", f"read the credentials of {home.root.as_posix()}: {exc}"
        ) from None
    if state.marker is not None and not state.committed():
        raise StandingHomeRefused(
            "binding_mid_update",
            f"the service binding of {home.root.as_posix()} is mid-update: an interrupted"
            " update has not completed; run the same command again to complete it",
        )
    return state


class _SharedLock:
    def __init__(self, fd: int) -> None:
        self._fd = fd

    def close(self) -> None:
        fcntl.flock(self._fd, fcntl.LOCK_UN)
        os.close(self._fd)


def _lock_home_shared(home: Home) -> _SharedLock:
    """service.go lockHomeShared: the shared side of the home's lock on its
    existing marker, waiting at most two seconds for a writer to finish. The
    marker is opened read-only (and non-blocking, so a special file swapped in
    never blocks the open); a moved home is refused, never recreated."""
    deadline = time.monotonic() + _CREDENTIAL_CAPTURE_WAIT
    while True:
        try:
            fd = os.open(home.root / MARKER_FILE, os.O_RDONLY | os.O_NONBLOCK)
        except OSError as exc:
            raise StandingHomeRefused(
                "credentials_being_updated",
                f"the credentials of {home.root.as_posix()} are being updated: {exc}",
            ) from None
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return _SharedLock(fd)
        except OSError as exc:
            os.close(fd)
            if exc.errno not in (errno.EWOULDBLOCK, errno.EAGAIN) or time.monotonic() > deadline:
                raise StandingHomeRefused(
                    "credentials_being_updated",
                    f"the credentials of {home.root.as_posix()} are being updated: lock unavailable",
                ) from None
        time.sleep(0.02)


# -- Resolve ----------------------------------------------------------------


def _has_valid_marker(root: Path) -> bool:
    try:
        marker = _go_record(read_record(root / MARKER_FILE, _MAX_MARKER_BYTES), {"type": str, "version": int})
    except (OSError, ValueError):
        return False
    return marker["type"] == _MARKER_TYPE and marker["version"] == _MARKER_VERSION


def _is_staging_file(path: Path) -> bool:
    if not _STAGING_NAME.match(path.name):
        return False
    return stat.S_ISREG(os.lstat(path).st_mode)


def _classify(root: Path) -> str:
    try:
        info = os.lstat(root)
    except FileNotFoundError:
        return STATE_FRESH
    if stat.S_ISLNK(info.st_mode):
        raise NotStandingError(root, "linked", "the home is a symbolic link")
    if not stat.S_ISDIR(info.st_mode):
        raise StandingHomeRefused(
            "home_not_directory", f"identity home {root.as_posix()} must be a directory"
        )
    names = os.listdir(root)
    if not names:
        return STATE_FRESH
    for name in names:
        if stat.S_ISLNK(os.lstat(root / name).st_mode):
            raise NotStandingError(root, "linked", f"its entry {name} is a symbolic link")
    if not _has_valid_marker(root):
        if all(_is_staging_file(root / name) for name in names):
            return STATE_FRESH
        raise NotStandingError(root, "unrecognized", "it has no valid standing marker")
    for name in names:
        if name in _ENTRIES or _is_staging_file(root / name):
            continue
        raise NotStandingError(root, "mixed", f"it also holds {name}")
    return STATE_STANDING


def resolve(root: str | Path) -> Home:
    """standinghome.Resolve for an explicit home: an absolute, clean path whose
    existing parents are not links, classified fresh or standing; anything
    else is refused. A caller passes the path as given, a str: a Path has
    already normalized away what Go refuses."""
    raw = str(root)
    if not raw.strip():
        raise StandingHomeRefused("home_selection_invalid", "--identity-home is empty")
    if not os.path.isabs(raw):
        raise StandingHomeRefused("home_selection_invalid", "--identity-home must be an absolute path")
    if raw.rstrip(os.sep):
        raw = raw.rstrip(os.sep)
    clean = os.path.normpath(raw)
    # POSIX normpath keeps an initial "//"; Go's filepath.Clean does not.
    if clean.startswith("//"):
        clean = clean[1:]
    if raw != clean:
        raise StandingHomeRefused(
            "home_selection_invalid",
            f"--identity-home {raw!r} must be a clean path, without . or .. components",
        )
    path = Path(raw)
    try:
        _reject_symlinked_existing_components(path.parent, "--identity-home")
    except OSError as exc:
        raise NotStandingError(path, "linked", str(exc)) from None
    try:
        state = _classify(path)
    except OSError as exc:
        raise StandingHomeRefused(
            "home_unreadable", f"read identity home {path.as_posix()}: {exc}"
        ) from None
    return Home(root=path, state=state)


# -- Service ----------------------------------------------------------------


def _registry_origin_key(raw: str) -> str:
    """awid registryOriginKey: the canonical origin, host without a trailing
    dot, as the trust set compares origins."""
    try:
        parts = urlsplit(canonical_registry_origin(raw))
        port = parts.port
    except ValueError:
        return ""
    host = (parts.hostname or "").rstrip(".")
    if not host:
        return ""
    host_out = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{host_out}" + (f":{port}" if port is not None else "")


def _same_registry_origin(a: str, b: str) -> bool:
    key = _registry_origin_key(a)
    return key != "" and key == _registry_origin_key(b)


def _pinned_registry(home: Home, team: str, *recorded: str) -> str:
    """service.go pinnedRegistry: the one registry origin the recorded values
    name for ``team``: each canonical, all agreeing, at least one, and not the
    frozen registry."""
    root = home.root.as_posix()
    registry = ""
    for raw in recorded:
        if not raw.strip():
            continue
        try:
            origin = canonical_registry_origin(raw)
        except ValueError:
            raise StandingHomeRefused(
                "registry_not_origin", f"the registry of {root} is not a registry origin"
            ) from None
        if not registry:
            registry = origin
        elif not _same_registry_origin(registry, origin):
            raise StandingHomeRefused(
                "registry_crossed",
                f"the registry of {root} is crossed: team {team} names {origin}, not {registry}",
            )
    if not registry:
        raise StandingHomeRefused(
            "registry_missing", f"{root} records no registry for its identity or team {team}"
        )
    if _same_registry_origin(registry, DEFAULT_AWID_REGISTRY_URL):
        raise StandingHomeRefused(
            "registry_frozen",
            f"{root} is pinned to the frozen registry {registry}, which a standing identity never uses",
        )
    return registry


def _selected_membership(teams: dict[str, Any], team: str) -> dict[str, Any] | None:
    selected = None
    for membership in teams["memberships"]:
        if membership["team_id"] == team:
            selected = membership
    return selected


def team_registry(home: Home, team: str) -> str:
    """service.go TeamRegistry: identity.yaml's registry_url when set, else
    the team membership's, under pinnedRegistry's checks."""
    root = home.root.as_posix()
    try:
        teams = _load_team_state(home.root)
    except (OSError, ValueError) as exc:
        raise StandingHomeRefused("teams_unreadable", f"read the teams of {root}: {exc}") from None
    team = team.strip() or teams["active_team"].strip()
    selected = _selected_membership(teams, team)
    if not team or selected is None:
        raise StandingHomeRefused("not_a_member", f"{root} is not a member of team {team!r}")
    try:
        identity = _load_identity(home.root / "identity.yaml")
    except (OSError, ValueError) as exc:
        raise StandingHomeRefused("identity_unreadable", f"read the identity of {root}: {exc}") from None
    return _pinned_registry(home, team, identity["registry_url"], selected["registry_url"])


def _stored_aweb_url(path: Path) -> str:
    """service.go storedAwebURL: workspace.yaml's aweb_url scalar as stored."""
    try:
        return _text(_yaml(read_record(path, _MAX_WORKSPACE_BYTES), "workspace.yaml"), "aweb_url", "workspace.yaml")
    except (OSError, ValueError) as exc:
        raise StandingHomeRefused("binding_unreadable", f"read {path.as_posix()}: {exc}") from None


# awid certificate.go TeamCertificate.UnmarshalJSON's wire record.
_CERTIFICATE_WIRE = {
    name: str
    for name in (
        "certificate_id", "team_id", "team_did_key", "member_did_key", "member_did_aw",
        "member_address", "alias", "identity_scope", "lifetime", "issued_at", "signature",
    )
} | {"version": int}


def _member_credentials(
    home: Home, team: str, membership: dict[str, Any]
) -> tuple[dict[str, Any], bytes, CertificateKeyMismatch | None]:
    """service.go memberCredentials: the certificate the membership names and
    the home's signing key, refusing a certificate that is not for ``team``.
    A certificate for another key comes back as the mismatch."""
    try:
        cert_file = _stored_path(home.root, membership["cert_path"])
    except OSError as exc:
        raise StandingHomeRefused("certificate_unreadable", str(exc)) from None
    try:
        data = cert_file.read_bytes()
        _go_record(data, _CERTIFICATE_WIRE)
        certificate = json.loads(data)
        if not isinstance(certificate, dict):
            raise ValueError("not a certificate object")
        cert_team = certificate.get("team_id") or ""
        member_did_key = certificate.get("member_did_key") or ""
        if not isinstance(cert_team, str) or not isinstance(member_did_key, str):
            raise ValueError("not a certificate object")
    except (OSError, ValueError) as exc:
        raise StandingHomeRefused(
            "certificate_unreadable", f"load team certificate for {team}: {exc}"
        ) from None
    if cert_team.strip() != team:
        raise StandingHomeRefused(
            "certificate_other_team",
            f"the certificate recorded for team {team} is for team {cert_team}",
        )
    key_path = home.root / "signing.key"
    try:
        _preflight_file(key_path, "signing key")
        signing_key = load_signing_key_pem(key_path.read_bytes())
    except (OSError, ValueError) as exc:
        raise StandingHomeRefused("signing_key_unreadable", f"load signing key: {exc}") from None
    did_key = did_key_from_signing_key(signing_key)
    if did_key != member_did_key:
        return certificate, signing_key, CertificateKeyMismatch(team, member_did_key, did_key)
    return certificate, signing_key, None


def load_installed_chain(root: Path) -> dict[str, Any] | None:
    """chain.go LoadInstalledChain: the home's installed chain bundle, or None
    when it has none. A file that is a link, special, oversized or fails the
    chain checks is refused, never an absent chain."""
    try:
        data = read_record(root / INSTALLED_CHAIN_FILE, _MAX_CHAIN_BYTES)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise StandingHomeRefused(
            "chain_invalid", f"read the installed chain of {root.as_posix()}: {exc}"
        ) from None
    try:
        return decode_id_chain_header(base64.urlsafe_b64encode(data).rstrip(b"=").decode())
    except IDCertificateError as exc:
        raise StandingHomeRefused(
            "chain_invalid", f"read the installed chain of {root.as_posix()}: {exc.code}"
        ) from None


# Runs between the reading's loads and its final check; a test sets it to
# change the home there.
_after_service_read: Any = None


def _read_service(home: Home, team: str, signed: bool) -> SignedService:
    """service.go readService: LoadService's and LoadSignedService's one
    locked reading."""
    root = home.root.as_posix()
    if home.state != STATE_STANDING:
        raise StandingHomeRefused("no_standing_identity", f"no standing identity at {root}")
    lock = _lock_home_shared(home)
    try:
        before = _published_credentials(home)
        workspace_path = home.root / "workspace.yaml"
        try:
            workspace = _load_workspace(workspace_path)
        except (OSError, ValueError) as exc:
            raise StandingHomeRefused(
                "binding_unreadable", f"read the service binding of {root}: {exc}"
            ) from None
        stored = _stored_aweb_url(workspace_path)
        try:
            base, audience = canonical_team_server_url(stored)
        except ValueError:
            raise StandingHomeRefused(
                "aweb_url_not_canonical",
                f"the service binding of {root}: workspace.yaml aweb_url is not a canonical base",
            ) from None
        if stored != workspace["aweb_url"]:
            raise StandingHomeRefused(
                "aweb_url_not_canonical",
                f"the service binding of {root}: workspace.yaml aweb_url is not stored exactly"
                " as its canonical base",
            )
        try:
            teams = _load_team_state(home.root)
        except (OSError, ValueError) as exc:
            raise StandingHomeRefused("teams_unreadable", f"read the teams of {root}: {exc}") from None
        team = team.strip() or teams["active_team"].strip()
        selected = _selected_membership(teams, team)
        if not team or selected is None:
            raise StandingHomeRefused("not_a_member", f"{root} is not a member of team {team!r}")
        if selected["aweb_url"] != base:
            raise StandingHomeRefused(
                "team_service_mismatch",
                f"the service binding of {root}: team {team} records another service than"
                " workspace.yaml, or none",
            )
        registry = team_registry(home, team)
        try:
            identity = _load_identity(home.root / "identity.yaml")
        except (OSError, ValueError) as exc:
            raise StandingHomeRefused("identity_unreadable", f"read the identity of {root}: {exc}") from None
        certificate = signing_key = chain = None
        mismatch = None
        if signed:
            certificate, signing_key, mismatch = _member_credentials(home, team, selected)
            if identity["did"].strip() != did_key_from_signing_key(signing_key):
                raise StandingHomeRefused(
                    "identity_other_key",
                    f"the identity recorded in {root} is for another key than this home's signing key",
                )
            try:
                chain = load_installed_chain(home.root)
            except StandingHomeRefused as exc:
                raise StandingHomeRefused(exc.code, f"load the ID chain of {root}: {exc}") from None
        if _after_service_read is not None:
            _after_service_read()
        after = _published_credentials(home)
        if after.current != before.current:
            raise StandingHomeRefused(
                "binding_changed",
                f"the service binding of {root} changed while it was read; run the command again",
            )
    finally:
        lock.close()
    reading = SignedService(
        service=Service(
            base=base,
            audience=audience,
            registry=registry,
            team=team,
            recorded_identity_registry=identity["registry_url"],
            recorded_team_registry=selected["registry_url"],
            alias=selected["alias"].strip(),
        ),
        certificate=certificate,
        signing_key=signing_key,
        identity=identity if signed else None,
        membership=selected if signed else None,
        chain=chain,
        workspace=workspace if signed else None,
    )
    if mismatch is not None:
        mismatch.reading = reading
        raise mismatch
    return reading


def load_service(home: Home, team: str = "") -> Service:
    """service.go LoadService: the binding a request of ``team`` (the active
    team when empty) is signed for, read from aw's own files."""
    return _read_service(home, team, False).service


def load_signed_service(home: Home, team: str = "") -> SignedService:
    """service.go LoadSignedService: LoadService with the checked team's
    certificate, the home's signing key and identity, that membership, the
    installed chain (None when the home has none) and the workspace record."""
    return _read_service(home, team, True)


# -- The member's creator chain ---------------------------------------------


async def verify_member_chain(
    signed: SignedService,
    *,
    domain: str,
    registry: RegistryClient,
    resolver: TXTOutcomeResolver | None = None,
) -> dict[str, Any]:
    """``verify_id_chain``'s result for the home's installed chain, for its
    actual subject under ``domain``, with the registry's current status and
    the namespace authority DNS names (Secrets' lab_publication chain
    evidence). A home with no chain is refused ``chain_required``; evidence
    that cannot be read is ``chain_unavailable``, a chain that does not hold
    ``chain_invalid``."""
    assert signed.identity is not None
    if signed.chain is None:
        raise StandingHomeRefused("chain_required", "the home has no installed creator chain")
    # The native subject (aweb 99217bb4 cmd/aweb/id_exchange.go
    # loadStandingIdentity): the stable ID, or the did:key of a home that has
    # none.
    subject = {"id": signed.identity["stable_id"] or signed.identity["did"], "did_key": signed.identity["did"]}
    started = time.monotonic()
    try:
        request = status_request(signed.chain, subject, domain=domain)
        authority = await discover_registry_authority(
            domain, resolver if resolver is not None else SystemTXTOutcomeResolver()
        )
        status = await registry.fetch_id_certificate_status(domain, request)
    except Exception:
        raise StandingHomeRefused("chain_unavailable", "the chain's evidence is unavailable") from None
    result = verify_id_chain(
        signed.chain,
        subject=subject,
        domain=domain,
        evidence=IDChainEvidence(
            status=status,
            namespace_authority={
                "domain": domain,
                "dns_name": authority.authority_name,
                "inherited": authority.inherited,
                "controller_key": authority.controller_did,
            },
            age_seconds=time.monotonic() - started,
        ),
    )
    if result.get("identity_valid") is not True:
        unavailable = result.get("outcome") == "unavailable"
        raise StandingHomeRefused(
            "chain_unavailable" if unavailable else "chain_invalid",
            f"the creator chain does not verify: {result.get('reason')}",
        )
    return result
