"""Digests of the aweb conformance vectors that naapp copies, at the aweb pin.

aweb is the authority for most of docs/vectors. naapp keeps byte-identical
copies, and naapp-lib/tests/vectors/aweb-vector-pin.json records, for the
AWID release source pinned in the Compose lane, the SHA-256 of each
aweb-class file at that rev. The offline test (naapp-lib/tests/
test_aweb_vector_pin.py) checks naapp's copies against those digests and
the fixture's rev against the pin. This script is the one link the test
cannot see: it fetches that single aweb rev and computes the digests.

    python scripts/aweb_vector_pin.py --check   # fixture equals aweb at the pin
    python scripts/aweb_vector_pin.py --write   # refresh it after a pin bump

Run --check at every pin bump and quote its output in the review request.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LANE = ROOT / "naapp-lib/testing/src/aweb_naapp_testing/lane.compose.yaml"
FIXTURE = ROOT / "naapp-lib" / "tests" / "vectors" / "aweb-vector-pin.json"
AWEB = "https://github.com/awebai/aweb.git"
_PIN = re.compile(
    r'https://github\.com/awebai/aweb\.git#([0-9a-f]{40})", dockerfile: awid/Dockerfile\.release'
)


def pinned_rev(lane: Path = LANE) -> str:
    """The immutable AWID release source in the shared Compose lane."""
    found = _PIN.findall(lane.read_text())
    if len(found) != 1:
        raise SystemExit(f"expected one AWID release source in {lane}, found {len(found)}")
    return found[0]


def aweb_digests(rev: str, names: list[str]) -> dict[str, str]:
    with tempfile.TemporaryDirectory() as work:

        def git(*args: str) -> bytes:
            return subprocess.run(
                ["git", "-C", work, *args], check=True, capture_output=True
            ).stdout

        git("init", "-q")
        git("fetch", "-q", "--depth", "1", AWEB, rev)
        return {
            name: hashlib.sha256(git("show", f"{rev}:docs/vectors/{name}")).hexdigest()
            for name in sorted(names)
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Check or refresh the aweb vector digests.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()
    fixture = json.loads(FIXTURE.read_text())
    rev = pinned_rev()
    digests = aweb_digests(rev, list(fixture["aweb"]))
    if args.write:
        fixture["rev"], fixture["aweb"] = rev, digests
        FIXTURE.write_text(json.dumps(fixture, indent=2, sort_keys=True) + "\n")
        print(f"wrote {len(digests)} aweb digests at {rev}")
        return 0
    problems = []
    if fixture["rev"] != rev:
        problems.append(f"fixture rev {fixture['rev']} is not the pin {rev}")
    problems += [
        f"{name}: fixture {fixture['aweb'][name]} != aweb {digest}"
        for name, digest in digests.items()
        if fixture["aweb"][name] != digest
    ]
    for line in problems:
        print(line, file=sys.stderr)
    if not problems:
        print(f"ok: {len(digests)} aweb digests match aweb at {rev}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
