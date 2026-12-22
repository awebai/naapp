"""naapp's copies of aweb's conformance vectors equal aweb's at the pin.

Offline: aweb's digests at the pinned rev are recorded in
tests/vectors/aweb-vector-pin.json, and scripts/aweb_vector_pin.py --check
verifies that fixture against aweb itself at each pin bump.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "docs" / "vectors"
FIXTURE = json.loads((Path(__file__).parent / "vectors" / "aweb-vector-pin.json").read_text())

# Files whose authority is not yet ruled (aweb and naapp copies drifted both
# ways). This list may only shrink: a file leaves it when it is classified.
UNRULED = frozenset(
    {
        "egress-address-v1.json",
        "egress-url-v2.json",
        "human-role-holding-v1.json",
        "page-format-v1.json",
        "secrets-runner-http-v1.json",
    }
)


def _script():
    spec = importlib.util.spec_from_file_location(
        "aweb_vector_pin", ROOT / "scripts" / "aweb_vector_pin.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_fixture_is_for_the_pinned_aweb_rev():
    assert FIXTURE["rev"] == _script().pinned_rev()


def test_every_vector_file_has_exactly_one_class():
    aweb, naapp, unruled = set(FIXTURE["aweb"]), set(FIXTURE["naapp"]), set(FIXTURE["unruled"])
    assert not (aweb & naapp or aweb & unruled or naapp & unruled)
    assert {path.name for path in VECTORS.iterdir()} == aweb | naapp | unruled
    assert unruled <= UNRULED


def test_naapp_copies_of_aweb_vectors_equal_aweb_at_the_pin():
    drifted = {
        name
        for name, digest in FIXTURE["aweb"].items()
        if hashlib.sha256((VECTORS / name).read_bytes()).hexdigest() != digest
    }
    assert drifted == set()
