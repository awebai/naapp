"""The shared identity-auth version boundary and compatible catalog choices."""

import copy
import hashlib
import json
from pathlib import Path

import pytest

from aweb_naapp.chrome import SiteConfig
from aweb_naapp.llms import auth_section
from aweb_naapp.manifest import (
    CATALOG_PATH,
    ManifestError,
    canonical_bytes,
    load_manifest,
    select_variant,
    v3_compatible_document,
)
from aweb_naapp.reference import render_reference
from tests.test_manifest_v3 import CASES, document

VECTORS = json.loads(
    (Path(__file__).resolve().parents[2] / "test-vectors/app-manifests/app-manifest-v4-v1.json").read_bytes()
)


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda case: case["name"])
def test_manifest_identity_auth_version(case):
    document = copy.deepcopy(VECTORS["base_manifest"])
    document["manifest_version"] = case["version"]
    document["tools"][1].update({field: case[field] for field in ("method", "mutation", "auth")})
    if case["error"]:
        with pytest.raises(ManifestError) as refused:
            load_manifest(canonical_bytes(document))
        assert refused.value.code == case["error"]
    else:
        manifest = load_manifest(canonical_bytes(document))
        assert manifest.tools_by_name()["invite"]["auth"] == "identity"
        assert manifest.install_scopes == ("team.read",)


@pytest.mark.parametrize("case", VECTORS["discovery_cases"])
def test_discovery_leaves_identity_tools_out_of_older_variants(case):
    base = VECTORS["base_manifest"]
    responses = {}
    variants = []
    for version in (2, 3, 4):
        path = f"/manifests/v{version}.json"
        tools = base["tools"] if version == 4 else base["tools"][:1]
        body = canonical_bytes({**base, "manifest_version": version, "tools": tools})
        responses[path] = body
        variants.append({
            "manifest_version": version,
            "url": path,
            "digest": "sha256:" + hashlib.sha256(body).hexdigest(),
        })
    responses[CATALOG_PATH] = canonical_bytes({
        "catalog_version": 1, "app_id": base["app"]["id"], "variants": variants,
    })

    def fetch(path, limit):
        body = responses[path]
        assert len(body) <= limit
        return 200, body

    chosen = select_variant(base["app"]["origin"], case["supported"], fetch)
    assert chosen.manifest_version == case["selected"]
    assert list(load_manifest(chosen.data).tools_by_name()) == case["tools"]


def test_v4_preserves_v3_ownership_and_omits_identity_scopes_from_team_installation():
    owner_case = next(case for case in CASES if case["error"] is None and case["owner_acts"])
    v3 = document(owner_case)
    team, invite = copy.deepcopy(VECTORS["base_manifest"]["tools"])
    invite["scopes"] = ["identity.resource"]
    v3["tools"] = [team]
    v4 = {**v3, "manifest_version": 4, "tools": [team, invite]}
    manifest = load_manifest(canonical_bytes(v4))
    assert manifest.owner_acts == owner_case["owner_acts"]
    assert manifest.install_scopes == ("team.read",)
    assert v3_compatible_document(manifest) == v3


def test_generated_docs_distinguish_identity_and_team_headers():
    manifest = copy.deepcopy(VECTORS["base_manifest"])
    for tool in manifest["tools"]:
        tool["description"] = tool["name"]
    origin = manifest["app"]["origin"]
    site = SiteConfig(origin, "Fixture", "Fixture", "Fixture", (), "", (), "")
    rendered = render_reference(manifest, site, verb="fixture")
    invite = rendered.split('id="op-invite"', 1)[1].split("</article>", 1)[0]
    team = rendered.split('id="op-team-list"', 1)[1].split("</article>", 1)[0]
    assert "X-AWEB-DID-AW" in invite
    assert "X-AWID-Team-Certificate" not in invite and "--team-auth" not in invite
    assert "X-AWID-Team-Certificate" in team
    assert "Identity tools (invite) sign the identity-only v2 envelope" in auth_section(manifest, origin)
