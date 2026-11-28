#!/usr/bin/env python3
"""Library's post-deploy member journey, run by an operator who is a member of
a team that installed Library, with that member's own aw.

It proves what a member does against the deployed Library, at the public URL
and, for member calls, straight at the Render origin as well: when a call fails
at the public URL and passes at the origin, the edge is the cause.

- before-repin: discovery is served, and the member is refused (403) until
  the team's installation is re-pinned;
- after-repin: discovery is served, the member reads the shelf, publishes a
  throwaway profile, reads it back and removes it (a failed removal fails the
  run), and materializes the pinned profile for each runtime kind, by raw
  request and through aw's own materialize.

The origin and URLs come from ops/render-production.json; nothing about the
deploy is a constant here. It prints only sanitized metadata.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

try:
    from scripts import library_prod_gate as gate
except ModuleNotFoundError:
    import library_prod_gate as gate  # type: ignore[no-redef]

CONFIG = Path(__file__).resolve().parents[1] / "ops" / "render-production.json"
APP_ID = "library"
RUNTIMES = gate.RUNTIMES

DISCOVERY_PREDICATES = (
    "journey.discovery.catalog",
    "journey.discovery.manifest-v2",
    "journey.discovery.legacy-absent",
)
BEFORE_REPIN_PREDICATES = ("journey.admission.refused-before-repin",)
AFTER_REPIN_PREDICATES = (
    "journey.admission.shelf-read",
    "journey.publish.round-trip",
    "journey.publish.cleanup",
)
# The materialize predicates the production gate's candidate mode proved; the
# journey proves them now, by the same functions, from the member's own aw. They
# are its AATK inventory (scripts/aatk.py, ops/aatk-manifest.json).
MATERIALIZE_PREDICATES = tuple(
    predicate
    for runtime in RUNTIMES
    for predicate in (
        f"materialize.public.{runtime}.http-200",
        f"materialize.response-contract.{runtime}",
        f"materialize.profile-pin.{runtime}",
        f"materialize.runtime-kind.{runtime}",
        f"materialize.managed-set.{runtime}",
        f"strict-client.{runtime}.materialize",
        f"strict-client.{runtime}.profile-pin",
        f"strict-client.{runtime}.runtime-kind",
        f"strict-client.{runtime}.managed-set",
        f"strict-client.{runtime}.managed-paths",
    )
)
POSTDEPLOY_PREDICATES = frozenset(MATERIALIZE_PREDICATES)
# The incumbent's materialize response predates these fields.
CANDIDATE_ONLY_POSTDEPLOY_PREDICATES = frozenset(
    predicate
    for predicate in MATERIALIZE_PREDICATES
    if predicate.startswith(("materialize.runtime-kind.", "materialize.managed-set.", "strict-client."))
)
# What the journey proves beyond AATK's materialize obligations: the port's
# discovery, admission and publishing, reported with each run.
JOURNEY_CHECKS = frozenset(DISCOVERY_PREDICATES + BEFORE_REPIN_PREDICATES + AFTER_REPIN_PREDICATES)
AATK_CAPABILITY_OBLIGATIONS = gate.AATK_CAPABILITY_OBLIGATIONS


def postdeploy_predicate_inventory() -> list[str]:
    """Return the AATK predicate IDs this postdeploy executor proves."""
    return sorted(POSTDEPLOY_PREDICATES)


def aatk_predicate_coverage() -> list[dict[str, object]]:
    """Return source-owned per-obligation capability coverage for this executor."""
    return [
        {
            "domain": "candidate-postdeploy",
            "id": predicate_id,
            "owner": "library-service",
            "candidate_mapping": {"state": "self"},
            "obligations": {obligation: "deferred" for obligation in AATK_CAPABILITY_OBLIGATIONS},
        }
        for predicate_id in postdeploy_predicate_inventory()
    ]


class JourneyError(RuntimeError):
    pass


@dataclass(frozen=True)
class Answer:
    status: int
    body: bytes

    def json(self, what: str) -> object:
        try:
            return json.loads(self.body)
        except ValueError as exc:
            raise JourneyError(f"{what} answered {self.status} with no JSON body") from exc


class Requests(Protocol):
    def public(self, url: str) -> Answer: ...

    def member(
        self, method: str, url: str, *, body: bytes | None = None, via_origin: bool = False
    ) -> Answer: ...


def answer_from_aw(returncode: int, stdout: bytes, stderr: str) -> Answer:
    """The answer ``aw id request --raw`` printed: the body on stdout, the status
    as the first line of stderr, for successes and refusals alike."""
    first = stderr.splitlines()[0] if stderr else ""
    match = re.fullmatch(r"HTTP (\d{3})", first)
    if match is None:
        raise JourneyError(f"aw request exited {returncode} with no HTTP status")
    return Answer(int(match[1]), stdout)


def check_discovery(requests: Requests, public_url: str) -> list[str]:
    catalog_answer = requests.public(f"{public_url}/.well-known/aweb-app-versions.json")
    if catalog_answer.status != 200:
        raise JourneyError(f"the version catalog answered {catalog_answer.status}")
    catalog = catalog_answer.json("the version catalog")
    variants = catalog.get("variants") if isinstance(catalog, dict) else None
    if not isinstance(catalog, dict) or catalog.get("app_id") != APP_ID or not isinstance(variants, list):
        raise JourneyError("the version catalog does not name Library's variants")
    v2 = [v for v in variants if isinstance(v, dict) and v.get("manifest_version") == 2]
    if len(v2) != 1 or v2[0].get("url") != "/manifests/v2.json":
        raise JourneyError("the version catalog does not list exactly one v2 manifest at /manifests/v2.json")
    manifest_answer = requests.public(f"{public_url}/manifests/v2.json")
    if manifest_answer.status != 200:
        raise JourneyError(f"the v2 manifest answered {manifest_answer.status}")
    digest = "sha256:" + hashlib.sha256(manifest_answer.body).hexdigest()
    if v2[0].get("digest") != digest:
        raise JourneyError("the v2 manifest's bytes do not match the catalog's digest")
    manifest = manifest_answer.json("the v2 manifest")
    if not isinstance(manifest, dict) or (manifest.get("app") or {}).get("id") != APP_ID:
        raise JourneyError("the v2 manifest is not Library's")
    legacy = requests.public(f"{public_url}/.well-known/aweb-app.json")
    if legacy.status != 404:
        raise JourneyError(f"/.well-known/aweb-app.json answered {legacy.status}, not 404")
    return list(DISCOVERY_PREDICATES)


def _shelf_statuses(requests: Requests, public_url: str) -> dict[str, Answer]:
    url = f"{public_url}/v1/shelf"
    return {
        "public": requests.member("GET", url),
        "origin": requests.member("GET", url, via_origin=True),
    }


def check_refused_before_repin(requests: Requests, public_url: str) -> list[str]:
    for route, answer in _shelf_statuses(requests, public_url).items():
        if answer.status != 403:
            raise JourneyError(
                f"a member's shelf read answered {answer.status} at the {route} route "
                "before the re-pin, not 403"
            )
    return list(BEFORE_REPIN_PREDICATES)


def check_shelf_read(requests: Requests, public_url: str) -> list[str]:
    for route, answer in _shelf_statuses(requests, public_url).items():
        if answer.status != 200:
            raise JourneyError(f"a member's shelf read answered {answer.status} at the {route} route")
        if not isinstance(answer.json(f"the {route} shelf read"), dict):
            raise JourneyError(f"the {route} shelf read is not a JSON object")
    return list(AFTER_REPIN_PREDICATES[:1])


THROWAWAY_VERSION = "0.0.1"
# After a publish with no definite answer, the create may still be in flight:
# the ref is looked up this many times, this far apart, before its absence is
# reported, and still reported as unconfirmed.
SETTLE_LOOKUPS = 3
SETTLE_INTERVAL_SECONDS = 2.0


def throwaway_profile(profile_ref: str) -> list[dict[str, str]]:
    content = (
        f"id: {profile_ref}\nversion: {THROWAWAY_VERSION}\nname: Post-deploy journey\n"
        "mission: A throwaway profile the post-deploy journey creates and removes.\n"
    )
    return [{"path": "profile.yaml", "content_utf8": content,
             "sha256": "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()}]


def throwaway_digest(profile_ref: str) -> str:
    """Library's own digest of the throwaway profile, as its shelf reports it."""
    from library.digest import PROFILE_PAYLOAD_SCHEMA, payload_digest

    return payload_digest(throwaway_profile(profile_ref), PROFILE_PAYLOAD_SCHEMA)


def _identity_problem(answer: Answer, profile_ref: str) -> str | None:
    """Why ``answer`` is not the journey's throwaway profile, or None if it is."""
    if answer.status != 200:
        return f"answered {answer.status}"
    try:
        found = json.loads(answer.body)
    except ValueError:
        return "answered 200 with no JSON body"
    expected = {"profile_ref": profile_ref, "version": THROWAWAY_VERSION,
                "digest": throwaway_digest(profile_ref)}
    if not isinstance(found, dict):
        return "answered 200 with no profile"
    wrong = sorted(field for field, value in expected.items() if found.get(field) != value)
    return f"answered another profile (its {', '.join(wrong)} differ)" if wrong else None


def _remove(requests: Requests, profile_url: str) -> tuple[bool, str]:
    """Deletes the throwaway profile and confirms it is gone: whether it is, and
    the sanitized statuses that say so."""
    try:
        removed = requests.member("DELETE", profile_url)
        gone = requests.member("GET", profile_url)
    except JourneyError as exc:
        return False, f"cleanup request failed ({exc})"
    return (removed.status == 200 and gone.status == 404,
            f"delete answered {removed.status} and a read after it answered {gone.status}")


def check_publish_round_trip(requests: Requests, public_url: str, *, profile_ref: str) -> list[str]:
    body = json.dumps({"files": throwaway_profile(profile_ref), "tags": []}).encode()
    profile_url = f"{public_url}/v1/profiles/{profile_ref}"
    try:
        created: Answer | None = requests.member("POST", f"{public_url}/v1/profiles", body=body)
    except JourneyError as exc:
        created, lost = None, str(exc)
    if created is not None and 400 <= created.status < 500:
        # A definite refusal, before anything was written.
        raise JourneyError(f"a member's publish of a throwaway profile was refused ({created.status})")
    if created is None or created.status != 200:
        # The create may have committed before its reply was lost: never retried,
        # the generated ref is looked up and anything it left is removed.
        failure = (f"a member's publish of {profile_ref} had no definite answer "
                   f"({lost if created is None else created.status})")
        for attempt in range(SETTLE_LOOKUPS):
            if attempt:
                time.sleep(SETTLE_INTERVAL_SECONDS)
            try:
                lookup = requests.member("GET", profile_url)
            except JourneyError as exc:
                raise JourneyError(
                    f"{failure}; cleanup uncertain for {profile_ref}: lookup failed ({exc})"
                ) from None
            if lookup.status == 404:
                continue
            problem = _identity_problem(lookup, profile_ref)
            if problem is not None:
                raise JourneyError(f"{failure}; cleanup uncertain for {profile_ref}: its lookup {problem}")
            gone, statuses = _remove(requests, profile_url)
            if not gone:
                raise JourneyError(f"{failure}; cleanup uncertain for {profile_ref}: {statuses}")
            raise JourneyError(f"{failure}; it had been created, and was removed ({statuses})")
        window = (SETTLE_LOOKUPS - 1) * SETTLE_INTERVAL_SECONDS
        raise JourneyError(
            f"{failure}; cleanup unconfirmed for {profile_ref}: it was absent at {SETTLE_LOOKUPS} "
            f"lookups over {window:g} s, and the publish may still commit"
        )
    failure_text: str | None = None
    try:
        problem = _identity_problem(requests.member("GET", profile_url), profile_ref)
        if problem is not None:
            failure_text = f"the published throwaway profile {profile_ref} read back: it {problem}"
    finally:
        gone, statuses = _remove(requests, profile_url)
        if not gone:
            raise JourneyError(
                f"cleanup of the throwaway profile {profile_ref} failed: {statuses}"
                + (f"; and {failure_text}" if failure_text else "")
            )
    if failure_text is not None:
        raise JourneyError(failure_text)
    return list(AFTER_REPIN_PREDICATES[1:])


class NoRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect is the answer itself, never followed: discovery must be
    served at the exact URL."""

    def redirect_request(self, *args, **kwargs):
        return None


@dataclass
class MemberRequests:
    """Requests sent by the member's own aw, from its workspace; public reads are
    plain, unauthenticated HTTPS."""

    aw: Path
    source_home: Path
    public_url: str
    origin_url: str
    work: Path
    timeout: float = 120.0

    def public(self, url: str) -> Answer:
        request = urllib.request.Request(url, headers={"User-Agent": "library-member-journey"})
        opener = urllib.request.build_opener(NoRedirects)
        try:
            with opener.open(request, timeout=20) as response:
                return Answer(response.status, response.read())
        except urllib.error.HTTPError as refused:
            return Answer(refused.code, refused.read())
        except OSError as exc:
            raise JourneyError(f"public GET failed: {type(exc).__name__}") from None

    def member(
        self, method: str, url: str, *, body: bytes | None = None, via_origin: bool = False
    ) -> Answer:
        command = [str(self.aw), "--identity-home", str(self.source_home / ".aw"),
                   "id", "request", method, url, "--team-auth", "--raw"]
        if body is not None:
            body_file = self.work / f"body-{uuid.uuid4().hex}.json"
            body_file.write_bytes(body)
            command.extend(["--body-file", str(body_file)])
        if not via_origin:
            return self._run(command, env=None)
        with gate.OriginConnectTunnel(canonical_url=self.public_url, origin_url=self.origin_url) as tunnel:
            answer = self._run(command, env=gate.origin_proxy_environment(tunnel.proxy_url))
            if tunnel.successful_connections != 1 or tunnel.peer_ip != tunnel.selected_origin_ip:
                raise JourneyError(f"{method} {url} did not traverse exactly one pinned origin socket")
            return answer

    def _run(self, command: list[str], *, env: dict[str, str] | None) -> Answer:
        try:
            completed = subprocess.run(
                command, cwd=self.source_home, capture_output=True, check=False, env=env,
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired:
            raise JourneyError(f"aw request timed out after {self.timeout:g} s") from None
        return answer_from_aw(
            completed.returncode, completed.stdout, completed.stderr.decode("utf-8", "replace")
        )


def check_materialize(args: argparse.Namespace, config: dict[str, str], root: Path) -> list[str]:
    """The pinned profile for each runtime kind, by raw request at the origin and
    the public URL, then through aw's own materialize into a throwaway home."""
    for runtime in RUNTIMES:
        for origin in (True, False):
            if origin:
                with gate.OriginConnectTunnel(
                    canonical_url=config["public_url"], origin_url=config["origin_url"]
                ) as tunnel:
                    payload = gate.raw_materialize(
                        args.aw, args.source_home, config["public_url"], runtime, root,
                        profile_ref=args.expected_profile_ref, origin_tunnel=tunnel,
                    )
            else:
                payload = gate.raw_materialize(
                    args.aw, args.source_home, config["public_url"], runtime, root,
                    profile_ref=args.expected_profile_ref,
                )
            gate.validate_candidate_payload(
                payload, runtime, expected_ref=args.expected_profile_ref,
                expected_version=args.expected_profile_version,
                expected_digest=args.expected_profile_digest,
            )
        home = root / f"home-{runtime}"
        home.mkdir()
        gate.clone_auth_home(args.source_home, home)
        gate.strict_materialize(
            args.aw, home, runtime, root, expected_ref=args.expected_profile_ref,
            expected_version=args.expected_profile_version,
            expected_digest=args.expected_profile_digest,
        )
    return list(MATERIALIZE_PREDICATES)


def load_config(path: Path = CONFIG) -> dict[str, str]:
    config = json.loads(path.read_text(encoding="utf-8"))
    for key in ("public_url", "origin_url"):
        if not isinstance(config.get(key), str) or not config[key].startswith("https://"):
            raise JourneyError(f"{path.name} has no https {key}")
    return config


def aw_version(aw: Path) -> str:
    try:
        completed = subprocess.run([str(aw), "version"], capture_output=True, text=True, check=False, timeout=30)
    except OSError:
        return "unknown"
    return completed.stdout.splitlines()[0] if completed.returncode == 0 and completed.stdout else "unknown"


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase", choices=("before-repin", "after-repin"))
    source_home = os.environ.get("AW_SOURCE_HOME")
    p.add_argument("--source-home", type=Path, default=Path(source_home) if source_home else None)
    aw = os.environ.get("AW_BINARY") or shutil.which("aw")
    p.add_argument("--aw", type=Path, default=Path(aw) if aw else None)
    p.add_argument("--expected-profile-ref", default=os.environ.get("EXPECTED_PROFILE_REF", ""))
    p.add_argument("--expected-profile-version", default=os.environ.get("EXPECTED_PROFILE_VERSION", ""))
    p.add_argument("--expected-profile-digest", default=os.environ.get("EXPECTED_PROFILE_DIGEST", ""))
    return p


def main() -> int:
    args = parser().parse_args()
    try:
        if args.source_home is None or not args.source_home.is_absolute():
            raise JourneyError("AW_SOURCE_HOME/--source-home must be the member workspace's absolute path")
        if not args.source_home.is_dir():
            raise JourneyError(f"the member workspace {args.source_home} does not exist")
        if not (args.source_home / ".aw").is_dir():
            raise JourneyError(f"the member workspace {args.source_home} has no .aw")
        if args.aw is None:
            raise JourneyError("no aw on PATH; set AW_BINARY or --aw")
        # Resolved once, from the invoking directory: every use, the version check,
        # the member requests and materialize, runs this exact file.
        args.aw = args.aw.resolve()
        if not args.aw.is_file():
            raise JourneyError("no aw on PATH; set AW_BINARY or --aw")
        if not os.access(args.aw, os.X_OK) or aw_version(args.aw) == "unknown":
            raise JourneyError(f"the member's aw {args.aw} cannot execute")
        if args.phase == "after-repin":
            if not args.expected_profile_ref or not args.expected_profile_version:
                raise JourneyError("EXPECTED_PROFILE_REF and EXPECTED_PROFILE_VERSION are required")
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", args.expected_profile_digest):
                raise JourneyError("EXPECTED_PROFILE_DIGEST must be sha256-pinned")
        config = load_config()
        for key in ("public_url", "origin_url"):
            gate._https_authority(config[key], label=f"ops/render-production.json {key}")
        with tempfile.TemporaryDirectory(prefix="library-member-journey-") as temporary:
            root = Path(temporary)
            requests = MemberRequests(
                aw=args.aw, source_home=args.source_home, public_url=config["public_url"],
                origin_url=config["origin_url"], work=root,
            )
            proven = check_discovery(requests, config["public_url"])
            if args.phase == "before-repin":
                proven += check_refused_before_repin(requests, config["public_url"])
            else:
                proven += check_shelf_read(requests, config["public_url"])
                proven += check_publish_round_trip(
                    requests, config["public_url"], profile_ref=f"journey-{uuid.uuid4().hex[:12]}"
                )
                proven += check_materialize(args, config, root)
        print(json.dumps({"gate": f"member-journey-{args.phase}", "aw": aw_version(args.aw),
                          "predicate_ids": sorted(proven)}, sort_keys=True))
        print(f"PASS: Library member journey {args.phase}")
        return 0
    except (JourneyError, gate.GateError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
