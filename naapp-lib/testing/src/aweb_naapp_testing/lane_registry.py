"""A team founded on a lane's AWID through the SDK's signed registration.

The lane's AWID is built from the aweb commit the naapp projects pin. It
verifies a create_team act over ``{name, team_did_key}`` and records that act as
the team's key act in the same write. The lane's pinned aw release signs
create_team over ``{name}`` alone, so the registry refuses its create with
:data:`PINNED_AW_CREATE_REFUSAL`.

:func:`found_registered_team` keeps the real aw command and the keys aw holds.
aw's own ``id team create`` registers the namespace and saves the team key at
its final path in aw's home (``CreateTeamKey``) before the registry refuses the
team; a create that succeeds writes nothing more locally. The SDK's
``RegistryClient.register_team`` then registers that team, signed by that
namespace's controller key, with the exact team key aw saved, and the key act
is read back and checked against that controller and that key. aw's create
cannot be repeated to completion: the registry checks the envelope before the
team's existence, so it refuses again rather than answer the conflict aw's
create would accept.
"""

from __future__ import annotations

import asyncio
import subprocess
from collections.abc import Callable
from pathlib import Path

import httpx
from awid.did import did_from_public_key
from awid.registry import RegistryClient
from awid.signing import load_signing_key_pem
from awid.team_key_acts import verify_team_key_act
from nacl.signing import SigningKey

from aweb_naapp_testing.compose_lane import ComposeLane

PINNED_AW_CREATE_REFUSAL = "AWID controller envelope does not match request"

# Headers the lane's request script sets for itself.
_LANE_SET_HEADERS = frozenset({"host", "content-length", "accept-encoding", "connection"})


class LaneTransport(httpx.AsyncBaseTransport):
    """httpx requests sent from a lane machine, through the lane's DNS."""

    def __init__(self, lane: ComposeLane, machine: str) -> None:
        self._lane = lane
        self._machine = machine

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        answered = await asyncio.to_thread(
            self._lane.http,
            self._machine,
            request.method,
            str(request.url),
            body=body or None,
            headers=[
                (name, value)
                for name, value in request.headers.items()
                if name.lower() not in _LANE_SET_HEADERS
            ],
        )
        return httpx.Response(
            answered.status_code, headers=answered.headers, content=answered.content
        )


def _held_key(home: Path, relative: str) -> SigningKey:
    found = sorted(home.rglob(relative))
    assert len(found) == 1, f"expected one {relative} under {home}, found {found}"
    return SigningKey(load_signing_key_pem(found[0].read_bytes()))


def _did_key(key: SigningKey) -> str:
    return did_from_public_key(bytes(key.verify_key))


def found_registered_team(
    lane: ComposeLane,
    machine: str,
    *,
    home: Path,
    domain: str,
    name: str,
    registry: str,
    create: Callable[[], subprocess.CompletedProcess[str]],
    display_name: str = "",
) -> str:
    """Founds team ``name`` in ``domain`` at ``registry`` and returns its key.

    ``create`` runs the real ``aw id team create`` for this team on ``machine``,
    whose identity home is ``home`` on the host; the namespace controller key
    and the team key are the ones it holds there."""
    refused = create()
    output = refused.stdout + refused.stderr
    assert refused.returncode != 0 and PINNED_AW_CREATE_REFUSAL in output, (
        f"the pinned aw's create of {name}:{domain} did not meet the known refusal: {output}"
    )
    team_key = _held_key(home, f"team-keys/{domain}/{name}.key")
    controller = _held_key(home, f"controllers/{domain}.key")
    team_did_key = _did_key(team_key)

    async def register() -> None:
        client = RegistryClient(registry_url=registry, transport=LaneTransport(lane, machine))
        try:
            await client.register_team(
                domain=domain,
                name=name,
                display_name=display_name,
                team_did_key=team_did_key,
                visibility="private",
                namespace_controller_signing_key=bytes(controller),
            )
        finally:
            await client.aclose()

    asyncio.run(register())

    read = lane.http(machine, "GET", f"{registry}/v1/namespaces/{domain}/teams/{name}/key-act")
    assert read.status_code == 200, f"key act of {name}:{domain}: {read.status_code} {read.text}"
    act = verify_team_key_act(read.json(), domain=domain, name=name, team_did_key=team_did_key)
    assert act.signer_did_key == _did_key(controller), (act.signer_did_key, _did_key(controller))
    return team_did_key
