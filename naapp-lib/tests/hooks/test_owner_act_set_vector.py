"""The hook-binding.activate-set subject against aweb's owner-act-set-v1 vector.

The vector is aweb's docs/vectors/owner-act-set-v1.json at aweb 5ca1a834,
copied byte for byte. It is newer than the AWID release naapp's docs/vectors
copies are pinned to (aweb-vector-pin.json), so it lives here with its digest
until that pin passes it.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from aweb_naapp.hooks.owner_act import (
    CORE_ACTS,
    CORE_SET_ACTS,
    Refused,
    hook_binding_set_subject,
    hook_binding_subject,
    owner_act_signing_bytes,
)
from aweb_naapp.hooks.owner_act import _verify_owner_act as verify_owner_act

RAW = (Path(__file__).resolve().parents[1] / "vectors" / "owner-act-set-v1.json").read_bytes()
AWEB_DIGEST = "dd1a896f41f53bddf9942d611de27a16776d60a33dced6d59b1630ffa59070e8"
VECTOR = json.loads(RAW)


def _b64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _verify(case: dict, expected_subject: dict):
    options = case["verify"]
    return verify_owner_act(
        _b64url(case["signing_bytes_b64url"]),
        case["signature_b64"],
        team_id=options["team_id"],
        current_team_key_did=options["current_team_key_did"],
        audience=options["audience"],
        acts=options["acts"],
        now=datetime.strptime(options["now"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC),
        expected_subject=expected_subject,
        nonce_used=lambda nonce: options["nonce_used"],
    )


def test_the_copy_is_aweb_s_vector_byte_for_byte() -> None:
    assert hashlib.sha256(RAW).hexdigest() == AWEB_DIGEST


def test_a_server_serving_the_set_act_accepts_the_vector_s_vocabulary() -> None:
    for case in VECTOR["positive_cases"]:
        assert list(CORE_ACTS + CORE_SET_ACTS) == case["verify"]["acts"]


@pytest.mark.parametrize("case", VECTOR["positive_cases"], ids=lambda c: c["name"])
def test_the_builder_gives_the_signed_subject(case) -> None:
    assert hook_binding_set_subject(case["bindings"]) == case["act"]["subject"]
    assert case["verify"]["expected_subject"] == case["act"]["subject"]


@pytest.mark.parametrize("case", VECTOR["positive_cases"], ids=lambda c: c["name"])
def test_a_built_subject_signs_and_verifies_like_the_vector(case) -> None:
    subject = hook_binding_set_subject(case["bindings"])
    act = {**case["act"], "subject": subject}
    assert owner_act_signing_bytes(act) == _b64url(case["signing_bytes_b64url"])
    verified = _verify(case, subject)
    assert verified.act == "hook-binding.activate-set"
    assert verified.subject == subject


@pytest.mark.parametrize("case", VECTOR["positive_cases"], ids=lambda c: c["name"])
def test_bindings_built_one_by_one_give_the_same_subject(case) -> None:
    built = [hook_binding_subject(**binding) for binding in case["bindings"]]
    assert hook_binding_set_subject(built) == case["act"]["subject"]


@pytest.mark.parametrize("case", VECTOR["negative_cases"], ids=lambda c: c["name"])
def test_a_verifier_building_from_its_stored_rows_refuses(case) -> None:
    expected = hook_binding_set_subject(case["stored_bindings"])
    with pytest.raises(Refused) as refused:
        _verify(case, expected)
    assert refused.value.code == case["error"]


@pytest.mark.parametrize("case", VECTOR["set_refusals"], ids=lambda c: c["name"])
def test_a_set_the_builder_refuses(case) -> None:
    with pytest.raises(Refused) as refused:
        hook_binding_set_subject(case["bindings"])
    assert refused.value.code == case["error"]


@pytest.mark.parametrize("case", VECTOR["subject_refusals"], ids=lambda c: c["name"])
def test_a_subject_signing_refuses(case) -> None:
    with pytest.raises(Refused) as refused:
        owner_act_signing_bytes(case["act"])
    assert refused.value.code == case["error"]


def _binding(index: int, installation: int) -> dict:
    base = VECTOR["positive_cases"][0]["bindings"][0]
    return {
        **base,
        "binding_id": f"00000000-0000-4000-8000-{index:012x}",
        "installation_id": f"00000000-0000-4000-9000-{installation:012x}",
    }


def test_the_builder_holds_at_most_256_bindings() -> None:
    assert hook_binding_set_subject([_binding(i, 0) for i in range(256)])["binding_count"] == 256
    with pytest.raises(Refused) as refused:
        hook_binding_set_subject([_binding(i, 0) for i in range(257)])
    assert refused.value.code == "invalid_value"


def test_the_builder_spans_at_most_64_installations() -> None:
    assert len(hook_binding_set_subject([_binding(i, i) for i in range(64)])["installation_ids"]) == 64
    with pytest.raises(Refused) as refused:
        hook_binding_set_subject([_binding(i, i) for i in range(65)])
    assert refused.value.code == "invalid_value"
