"""The real runner worker against the production root, over TLS.

The worker is the operator command's own ``run``: its identity store, journal,
local job pins and child process are real, and it reaches the service through
the listener the root serves on. A job file that changes on the runner's disk
is an ordinary refusal: nothing runs, the member is told, and the worker goes
on to serve the next run.
"""

import asyncio
import hashlib
import json
import os
import sys
from pathlib import Path
from uuid import uuid4

import pytest
from aweb_naapp.egress import DnsResolver
from aweb_naapp.signing_key import read_signing_key_file
from aweb_secrets_runner.jobs import job_digest
from aweb_secrets_runner.protocol import canonical
from aweb_secrets_runner.state import Identity, IdentityStore
from aweb_secrets_runner.worker import run
from awid.did import did_from_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aweb_secrets.runners import mint_runner_id
from tests.test_graph_mailbox_rehearsal import listening
from tests.test_production_bootstrap import root as root
from tests.test_production_dispatch import decide_run, member_replay
from tests.test_production_settlement import grant_without_approval, member_post, member_status
from tests.test_use_approvals import SECRET

WAIT = 30
JOB = "nightly-backup"
SCRIPT = 'import sys\nprint("backed up", sys.argv[-1])\n'


@pytest.fixture
def root_broker_network(console_listener, console_tls):
    return console_listener.origin, console_tls.ca_file, DnsResolver()


def pinned_job(directory: Path) -> tuple[dict, Path]:
    program = Path(sys.executable).resolve()
    script = directory / "backup.py"
    script.write_text(SCRIPT)
    return {
        "v": 1,
        "job_id": JOB,
        "runner_ids": [mint_runner_id()],
        "kind": "exec",
        "exec": {
            "path": str(program),
            "sha256": hashlib.sha256(program.read_bytes()).hexdigest(),
            "files": [
                {"path": str(script), "sha256": hashlib.sha256(script.read_bytes()).hexdigest()}
            ],
        },
        "oci": None,
        "argv": [str(script), "--", {"$param": "database", "slot": "positional"}],
        "env": {"DB_ADMIN": {"$credential": SECRET["ref"], "field": "value"}},
        "cwd": str(directory),
        "timeout_s": 20,
        "output": {"max_bytes": 4096, "projection": ["/exit_code", "/stdout"]},
        "params": {"database": {"schema": {"type": "string", "maxLength": 32}, "charset": None}},
        "credentials": [{"secret_ref": SECRET["ref"], "delivery": "durable", "mint": None}],
        "allow_durable": True,
    }, script


def runner_home(directory: Path, configured, pending, job: dict) -> tuple[Path, Path]:
    """What an operator has after ``register``: local pins and a pinned service."""
    config = directory / "runner.json"
    config.write_bytes(
        canonical(
            {
                "v": 1,
                "agent_uids": [os.geteuid() + 1],
                "jobs": {JOB: {"digest": job_digest(job), "definition": job}},
            }
        )
    )
    config.chmod(0o600)
    state = directory / "runner-state"
    state.mkdir(mode=0o700)
    service_key = read_signing_key_file(configured.runner_service_key_file).verify_key
    IdentityStore(state).save(
        Identity(
            origin=configured.public_origin,
            signing_key=Ed25519PrivateKey.from_private_bytes(bytes(pending.runner_signing_key)),
            encryption_key=pending.runner_encryption_key,
            runner_id=pending.runner_id,
            service_kid=did_from_public_key(bytes(service_key)),
        )
    )
    return config, state


async def until(worker: asyncio.Task, reached) -> None:
    """Wait for the service to show ``reached``; a worker that stopped is the failure."""
    async with asyncio.timeout(WAIT):
        while not await reached():
            if worker.done():
                raise AssertionError(
                    "the runner worker stopped serving"
                ) from worker.exception()
            await asyncio.sleep(0.05)


async def test_a_refused_job_is_settled_and_the_worker_serves_the_next_run(
    root, tmp_path, console_listener, console_tls
):
    service, _, configured, *_ = root
    db = service.runtime.db()
    directory = tmp_path / "runner"
    directory.mkdir(mode=0o700)
    job, script = pinned_job(directory)
    pending = await decide_run(root, decision="approve", job_body=job)
    ref = pending.reply["request_ref"]
    config, state = runner_home(directory, configured, pending, job)

    async def state_of(request_ref):
        return (await member_status(root, request_ref)).json()

    async with listening(service, console_listener, console_tls):
        claims = await db.fetch_value("SELECT count(*) FROM scoped_nonces")
        worker = asyncio.create_task(run(config, state, ca_file=console_tls.ca_file))
        try:

            async def claimed():
                return await db.fetch_value("SELECT count(*) FROM scoped_nonces") > claims

            await until(worker, claimed)
            # The job's file changes on the runner after its preflight passed.
            script.write_text(SCRIPT + "# edited\n")
            admitted = await member_replay(root, pending)
            assert admitted.status_code == 202 and admitted.json()["state"] == "admitted"

            async def settled():
                return (await state_of(ref))["state"] not in {"admitted", "dispatching"}

            await until(worker, settled)
            refused = await state_of(ref)
            assert refused["state"] == "refused" and refused["code"] == "runner_unavailable"

            script.write_text(SCRIPT)
            await grant_without_approval(
                root, capability="run", jobs=[{"job_id": JOB, "digest": job_digest(job)}]
            )
            following = await member_post(
                root,
                pending.path,
                {
                    "request_id": uuid4().hex,
                    "runner": pending.runner_id,
                    "params": {"database": "orders"},
                },
            )
            assert following.status_code == 202 and following.json()["state"] == "admitted"
            next_ref = following.json()["request_ref"]

            async def ran():
                return (await state_of(next_ref))["state"] == "completed"

            await until(worker, ran)
            result = (await state_of(next_ref))["result"]
            assert result["exit_code"] == 0
            assert "backed up orders" in json.dumps(result["body"])
            assert not worker.done()
        finally:
            worker.cancel()
            await asyncio.gather(worker, return_exceptions=True)
    assert await db.fetch_value(
        "SELECT count(*) FROM dispatches WHERE state IN ('dispatching','outcome_unknown')"
    ) == 0
