"""Secrets' manifest template changes only on purpose.

The pin is the sha256 of the template's exact bytes. A change to the template
fails here until the pin moves in the same commit, so a reviewer sees every
template change.
"""

import hashlib

from aweb_secrets.manifest import MANIFEST_PATH

TEMPLATE_SHA256 = "274613ae87c3d607b1964262a2ca57c61135a7dbfd866891a1e72947b5e88f40"


def test_the_template_has_the_pinned_bytes():
    digest = hashlib.sha256(MANIFEST_PATH.read_bytes()).hexdigest()
    assert digest == TEMPLATE_SHA256, (
        f"Secrets' manifest template now has sha256 {digest}. If the change is "
        "intended, move TEMPLATE_SHA256 here to it in the same commit."
    )
