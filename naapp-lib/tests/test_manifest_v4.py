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
)
from aweb_naapp.reference import render_reference
from tests.runtime.test_served_manifest import _runtime
from tests.test_manifest_v2_vectors import _manifest_bytes

VECTORS = json.loads(
    (Path(__file__).resolve().parents[2] / "test-vectors/app-manifests/app-manifest-v4-v1.json").read_bytes()
)


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda case: case["name"])
def test_manifest_identity_auth_version(case):
    data = canonical_bytes(json.loads(_manifest_bytes(case, VECTORS["base_manifests"])))
    expected = case["expected"]
    if not expected["accepted"]:
        with pytest.raises(ManifestError) as refused:
            load_manifest(data)
        assert refused.value.code == expected["error"]
    else:
        manifest = load_manifest(data)
        assert manifest.tools_by_name()["invite"]["auth"].strip() == "identity"
        assert manifest.install_scopes == ("team.read",)
        for tool, contexts in expected["invocation_contexts"].items():
            assert manifest.tool_contexts(tool) == frozenset(contexts)


@pytest.mark.parametrize("case", VECTORS["discovery_cases"])
def test_discovery_leaves_identity_tools_out_of_older_variants(case):
    base = VECTORS["base_manifests"]["v4"]
    projected = next(case["expected"] for case in VECTORS["projection_cases"] if case["base"] == "v4")
    responses = {}
    variants = []
    for version in (2, 3, 4):
        path = f"/manifests/v{version}.json"
        body = projected[path].encode("utf-8")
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


@pytest.mark.parametrize("case", VECTORS["projection_cases"], ids=lambda case: case["base"])
def test_runtime_publishes_the_exact_shared_variant_bytes(tmp_path, case):
    document = VECTORS["base_manifests"][case["base"]]
    runtime = _runtime(
        tmp_path, document, app_id=document["app"]["id"], public_origin=document["app"]["origin"]
    )
    catalog = json.loads(runtime.catalog_bytes)
    assert [variant["manifest_version"] for variant in catalog["variants"]] == [2, 3, 4]
    for variant in catalog["variants"]:
        expected = case["expected"][variant["url"]].encode("utf-8")
        assert runtime.manifest_variant_bytes(variant["manifest_version"]) == expected
        assert variant["digest"] == "sha256:" + hashlib.sha256(expected).hexdigest()


def test_generated_docs_distinguish_identity_and_team_headers():
    manifest = copy.deepcopy(VECTORS["base_manifests"]["v4"])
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
