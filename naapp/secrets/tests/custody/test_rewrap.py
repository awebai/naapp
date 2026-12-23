"""Rewrapping moves a sealed value's data key to another key-encryption key.

The value's ciphertext and nonce stay as they are; only the wrapped data key
and its key id change. KMS round trips need a real KMS key (heavy evidence);
here the KMS target is a real local port that refuses connections.
"""

from __future__ import annotations

import os
import socket

import boto3
import pytest
from botocore import UNSIGNED
from botocore.config import Config

from aweb_secrets.custody import (
    AwsKmsProvider,
    CustodyUnavailable,
    LocalKeyFileProvider,
    SealContext,
    rewrap,
    seal,
    unseal,
)
from tests.custody.conftest import write_key_file

CONTEXT = SealContext("installation-1", "team-1", "sec_rewrap01", 3)


@pytest.fixture
def target(tmp_path) -> LocalKeyFileProvider:
    return LocalKeyFileProvider(write_key_file(tmp_path / "new-kek", os.urandom(32)))


def test_a_rewrapped_value_opens_under_the_new_key_only(provider, target, canary):
    sealed = seal(provider, CONTEXT, canary)

    moved = rewrap(provider, target, CONTEXT, sealed)

    assert unseal(target, CONTEXT, moved).reveal() == canary
    assert moved.key_id == target.key_id != provider.key_id
    assert (moved.nonce, moved.ciphertext) == (sealed.nonce, sealed.ciphertext)
    with pytest.raises(CustodyUnavailable):
        unseal(provider, CONTEXT, moved)


def test_a_rewrapped_value_keeps_its_bound_context(provider, target, canary):
    moved = rewrap(provider, target, CONTEXT, seal(provider, CONTEXT, canary))
    for other in (
        SealContext("installation-1", "team-1", "sec_rewrap01", 4),
        SealContext("installation-1", "team-1", "sec_other001", 3),
        SealContext("installation-1", "team-2", "sec_rewrap01", 3),
    ):
        with pytest.raises(CustodyUnavailable):
            unseal(target, other, moved)


def test_rewrap_refuses_a_value_the_source_key_did_not_seal(provider, target, canary):
    sealed = seal(target, CONTEXT, canary)
    with pytest.raises(CustodyUnavailable) as refused:
        rewrap(provider, target, CONTEXT, sealed)
    assert canary.decode() not in str(refused.value)


def test_rewrap_refuses_under_another_context(provider, target, canary):
    sealed = seal(provider, CONTEXT, canary)
    with pytest.raises(CustodyUnavailable):
        rewrap(provider, target, SealContext("installation-1", "team-1", "sec_rewrap01", 4), sealed)


def test_rewrap_fails_closed_when_the_target_kms_is_unreachable(provider, canary):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    client = boto3.client(
        "kms",
        region_name="eu-west-1",
        endpoint_url=f"http://127.0.0.1:{port}",
        config=Config(
            signature_version=UNSIGNED,
            retries={"max_attempts": 1},
            connect_timeout=1,
            read_timeout=1,
        ),
    )
    unreachable = AwsKmsProvider(key_id="alias/secrets-test", client=client)
    with pytest.raises(CustodyUnavailable) as refused:
        rewrap(provider, unreachable, CONTEXT, seal(provider, CONTEXT, canary))
    assert canary.decode() not in str(refused.value)
