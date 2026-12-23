"""Custody-key rotation (aweb-acyp): every retained value moves to the new key.

While the previous key is configured, the service seals under the new key,
opens values under either key and rewraps every carrier. After rotating, a
restart with only the old key is not ready and the new key opens everything.
"""

from __future__ import annotations

import logging
import os
import socket
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import boto3
from botocore import UNSIGNED
from botocore.config import Config

from aweb_secrets import run_pin_store
from aweb_secrets.custody import (
    AwsKmsProvider,
    Custody,
    LocalKeyFileProvider,
    Plaintext,
    SealContext,
)
from tests.custody.conftest import initial_record, value_bytes, write_key_file

INSTALLATION = "installation-1"
TEAM = "team-1"
SECRET = SealContext(INSTALLATION, TEAM, "sec_rotate01", 1)


async def _retain_everything(custody: Custody, db, canary: bytes):
    async with db.transaction() as tx:
        await custody.sealer.ingest(
            tx,
            installation_id=INSTALLATION,
            team_id=TEAM,
            secret_id=SECRET.secret_id,
            value=value_bytes(canary),
            initial=initial_record(SECRET.secret_id),
        )
        token = await custody.stage_backend_credential(
            tx, installation_id=INSTALLATION, team_id=TEAM, value=value_bytes(canary)
        )
    released = Plaintext(os.urandom(48))
    pin = await custody.run_pins.prepare(
        SECRET, uuid4(), released, observation=None, grant_id="grt_rotate001"
    )
    async with db.transaction() as tx:
        await run_pin_store.retain(tx, [pin], deadline=datetime.now(UTC) + timedelta(hours=1))
    return token, released


async def _pin(db):
    from aweb_secrets.custody.run_pins import PreparedRunPin

    async with db.transaction() as tx:
        [row] = await tx.fetch_all("SELECT * FROM {{tables.run_redaction_pins}}")
    return PreparedRunPin.from_row(row)


async def _key_ids(db) -> set[str]:
    rows = await db.fetch_all(
        "SELECT key_id FROM {{tables.sealed_versions}}"
        " UNION ALL SELECT key_id FROM {{tables.run_redaction_pins}}"
    )
    return {row["key_id"] for row in rows}


async def test_a_rotation_moves_every_value_to_the_new_key(db, provider, tmp_path, canary):
    token, released = await _retain_everything(Custody(provider, db), db, canary)
    new = LocalKeyFileProvider(write_key_file(tmp_path / "new-kek", os.urandom(32)))
    rotating = Custody(new, db, previous=provider)

    # While rotating, the old key's values are retained and still open.
    assert (await rotating.health()).ok
    assert (await rotating.opener.open(SECRET)).reveal() == value_bytes(canary)

    assert await rotating.rotate() == 3
    assert await rotating.rotate() == 0
    assert await _key_ids(db) == {new.key_id}

    after = Custody(new, db)
    assert (await after.health()).ok
    assert (await after.opener.open(SECRET)).reveal() == value_bytes(canary)
    assert (await after.backend_credential_preview.open(token)) is not None
    assert await after.run_pins.matches(await _pin(db), released)
    # A restart with only the old key is not ready.
    assert not (await Custody(provider, db).health()).ok


async def test_a_value_sealed_while_rotating_is_under_the_new_key(db, provider, tmp_path, canary):
    new = LocalKeyFileProvider(write_key_file(tmp_path / "new-kek", os.urandom(32)))
    await _retain_everything(Custody(new, db, previous=provider), db, canary)
    assert await _key_ids(db) == {new.key_id}


async def test_a_rotation_without_the_previous_key_is_not_ready(db, provider, tmp_path, canary):
    await _retain_everything(Custody(provider, db), db, canary)
    new = LocalKeyFileProvider(write_key_file(tmp_path / "new-kek", os.urandom(32)))
    other = LocalKeyFileProvider(write_key_file(tmp_path / "other-kek", os.urandom(32)))
    # The configured previous key is not the one that sealed the values.
    assert not (await Custody(new, db, previous=other).health()).ok


async def test_a_rotation_says_when_it_is_pending_and_when_it_is_complete(
    db, provider, tmp_path, canary, caplog
):
    await _retain_everything(Custody(provider, db), db, canary)
    new = LocalKeyFileProvider(write_key_file(tmp_path / "new-kek", os.urandom(32)))
    rotating = Custody(new, db, previous=provider)
    with caplog.at_level(logging.INFO, logger="aweb_secrets.custody.store"):
        await rotating.rotate()
        await rotating.rotate()
    lines = [r.getMessage() for r in caplog.records if r.name == "aweb_secrets.custody.store"]
    assert lines == [
        "custody rotation pending: 3 rows (sealed_versions 2, run_redaction_pins 1)",
        "custody rotation complete: no stored row names the previous key",
    ]


async def test_the_previous_key_only_has_to_open(db, provider, canary):
    """The service never seals under the previous key, so readiness asks it for
    nothing: a previous KMS key that cannot be reached for sealing is no reason
    to be unready while no row needs it."""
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
    previous = AwsKmsProvider(key_id="alias/secrets-previous", client=client)
    assert (await Custody(provider, db, previous=previous).health()).ok
