"""Tasks' witness: one prepared private team, checked cold through Tasks' own path.

Test code, not part of the product package: it runs with the Tasks image's
own interpreter and dependencies, from the Tasks ref's checkout mounted into
the image, and imports nothing the image does not install.

    /app/.venv/bin/python witness/witness.py --registry-url URL --pilot-origin ORIGIN \\
        --team-domain DOMAIN --team-name NAME \\
        (--member-home DIR | --member-certificate FILE --member-key FILE)

``--member-home`` is the member's standing home, mounted read-only, with
naapp-lib/testing/src on the path for its reader (aweb_member_home, a copy of
aw's standing-home read path). It is read before any remote work, through the
reader's shared lock: the named team's exact membership, its certificate, the
home's signing key and its installed creator chain. Its registry pin must be
``--registry-url`` and its service binding's origin ``--pilot-origin``. A home
that is refused, or holds no chain, is refused as the certificate check,
``refused certificate <code>``. The chain is verified in that check, after the
certificate, for the home's own identity under ``--team-domain``. The team
server check then requires the team's published server to be the home's
exact service base.

It uses no registry credential: the Tasks service token must be unset. Tasks'
other settings (app id, public origin, app key files, egress) come from its
environment as for the service. Team keys are pinned in memory only, so every
run verifies the team's key cold, from DNS, with pin enforcement on.

Each check prints one line, ``ok <check> ...`` or ``refused <check> <code>``,
and the first refusal ends the run with exit status 1:

1. key_act: the team's anonymous key act, signed by the namespace controller
   its domain's DNS names;
2. certificate: the member's anonymous certificate status, active and signed
   by that key;
3. team_server: the team's controller-signed server record, naming the pilot;
4. grant: Tasks' own signed grant read at the pilot, through the operator
   egress guard: an active installation;
5. standing: the member's registry-signed standing statement, admitted by the
   registry's applied feed;
6. egress: one ambient ``task.status`` app event, delivered to the team's
   server through the app-event path to each team's own server (aweb-adyx.2):
   pinned to the verified route, signed with the app-event key, posted through
   the operator egress guard, and accepted by the server. It needs Tasks'
   database for its outbox and the app-event key, and it is the run's only
   effect, after every other check has passed.

Exit status 2 is a setup error, printed as ``error: ...``.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import sys
from collections.abc import Callable, Sequence
from contextlib import aclosing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO
from uuid import UUID

import httpx
from aweb_naapp.outbox import drain
from aweb_naapp.runtime.app import NaappRuntime
from aweb_naapp.runtime.authorization import GrantUnavailable
from aweb_naapp.runtime.db import NaappDatabase
from aweb_naapp.runtime.installation import apply_installation_migrations
from aweb_naapp.runtime.member_standing import MemberStanding
from aweb_naapp.runtime.operator_egress import OperatorEgress
from aweb_naapp.runtime.team_auth import check_team_certificate
from aweb_naapp.runtime.team_server import TeamServerUnavailable
from awid.did import did_key_from_signing_key
from awid.external_authority import TXTOutcomeResolver, canonical_registry_origin
from awid.id_tree_requests import CONTROLLER_REQUEST_TYPE
from awid.log import canonical_server_origin
from awid.registry import RegistryClient
from awid.signing import canonical_json_bytes, load_signing_key_pem, sign_message
from awid.standing_clock import QualifiedClock, TimeInterval
from awid.team_certificate import TeamCertificateError
from awid.team_ids import build_team_id
from awid.team_key_acts import MemoryTeamKeyPins
from fastapi import HTTPException

from aweb_tasks import MANIFEST_PATH
from aweb_tasks.app import MIGRATIONS_PATH
from aweb_tasks.config import TasksSettings


class Refused(Exception):
    def __init__(self, check: str, code: str) -> None:
        super().__init__(f"{check}: {code}")
        self.check = check
        self.code = code


def _code(exc: HTTPException) -> str:
    detail = exc.detail
    return str(detail.get("code")) if isinstance(detail, dict) else str(detail)


async def standing_statement(
    registry_url: str,
    *,
    team_id: str,
    certificate_id: str,
    member_key: bytes,
    transport: httpx.AsyncBaseTransport | None = None,
) -> Any:
    """The member's standing statement, from its own signed certificate fetch
    (docs/awid-sot.md, "Member standing statements"); None when the registry
    issues none."""
    name, domain = team_id.split(":", 1)
    path = f"/v1/namespaces/{domain}/teams/{name}/certificates/{certificate_id}"
    timestamp = datetime.now(UTC).isoformat()
    payload = canonical_json_bytes(
        {
            "domain": domain,
            "operation": "read_team",
            "name": name,
            "timestamp": timestamp,
            "v": 2,
            "type": CONTROLLER_REQUEST_TYPE,
            "aud": canonical_registry_origin(registry_url),
            "method": "GET",
            "path": path,
            "body_sha256": hashlib.sha256(b"").hexdigest(),
        }
    )
    signer = did_key_from_signing_key(member_key)
    async with httpx.AsyncClient(
        base_url=registry_url, timeout=10.0, transport=transport
    ) as client:
        response = await client.get(
            path,
            headers={
                "Authorization": f"DIDKey {signer} {sign_message(member_key, payload)}",
                "X-AWEB-Timestamp": timestamp,
                "X-AWEB-Signed-Payload": base64.urlsafe_b64encode(payload).rstrip(b"=").decode(),
            },
        )
    if response.status_code != 200:
        return None
    return response.json().get("standing")


async def _deliver_event(
    runtime: NaappRuntime, settings: TasksSettings, team_id: str
) -> tuple[UUID, str]:
    """One ambient app event for ``team_id``, delivered by one drain pass of
    the app-event channel; the event id and the server's receipt."""
    events = runtime.app_events
    if not await events.prefetch(team_id):
        raise Refused("egress", "route_unverified")
    database = NaappDatabase(
        settings,
        module_name="tasks",
        migrations_path=MIGRATIONS_PATH,
        stores=(apply_installation_migrations,),
    )
    await database.connect()
    try:
        async with database.db.transaction() as tx:
            event_id = await events.emit(
                tx,
                team_id=team_id,
                event_type=f"{settings.app_id}/task.status",
                resource_ref="witness",
                delivery_intent="ambient",
                payload={"status": "witness"},
            )
        assert event_id is not None
        async with httpx.AsyncClient(timeout=settings.app_emit_timeout_seconds) as client:
            options = events.drain_options(client)
            await drain(
                database.db,
                channel=options["channel"],
                resolver=options["resolver"],
                transport=options["transport"],
                policy=options["policy"],
            )
        row = await database.db.fetch_one(
            "SELECT state, receipt, last_error_class FROM {{tables.outbox_deliveries}}"
            " WHERE event_id = $1",
            event_id,
        )
    finally:
        await database.disconnect()
    if row is None:
        raise Refused("egress", "not_routed")
    if row["state"] != "delivered":
        raise Refused("egress", f"{row['state']}:{row['last_error_class']}")
    receipt = bytes(row["receipt"] or b"").decode("utf-8", "replace")
    return event_id, " ".join(receipt.split())


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="witness.py")
    p.add_argument("--registry-url", required=True)
    p.add_argument("--pilot-origin", required=True)
    p.add_argument("--team-domain", required=True)
    p.add_argument("--team-name", required=True)
    # Kept as typed: the reader refuses a spelling that Path would normalize.
    p.add_argument("--member-home")
    p.add_argument("--member-certificate", type=Path)
    p.add_argument("--member-key", type=Path)
    return p


def read_member_home(args: argparse.Namespace, team_id: str) -> Any:
    """The member's signed service binding for ``team_id``, read from its home
    and pinned to the witness's registry and pilot; refused as the
    certificate check."""
    from aweb_member_home import StandingHomeRefused, load_signed_service, resolve

    try:
        signed = load_signed_service(resolve(args.member_home), team_id)
    except StandingHomeRefused as refused:
        raise Refused("certificate", refused.code) from None
    if signed.service.registry != canonical_registry_origin(args.registry_url):
        raise Refused("certificate", "registry_pin_mismatch")
    if signed.service.audience != canonical_server_origin(args.pilot_origin):
        raise Refused("certificate", "service_binding_mismatch")
    if signed.chain is None:
        raise Refused("certificate", "chain_required")
    return signed


async def verify_home_chain(
    signed: Any,
    *,
    domain: str,
    registry_url: str,
    transport: httpx.AsyncBaseTransport | None,
    resolver: TXTOutcomeResolver | None,
) -> None:
    from aweb_member_home import StandingHomeRefused, verify_member_chain

    async with aclosing(RegistryClient(registry_url, transport=transport)) as registry:
        try:
            await verify_member_chain(signed, domain=domain, registry=registry, resolver=resolver)
        except StandingHomeRefused as refused:
            raise Refused("certificate", refused.code) from None


async def run(
    argv: Sequence[str],
    *,
    settings: TasksSettings,
    out: TextIO,
    awid_transport: httpx.AsyncBaseTransport | None = None,
    awid_txt_resolver: TXTOutcomeResolver | None = None,
    resolver: Any = None,
    standing_clock: Callable[[], TimeInterval | None] | None = None,
) -> int:
    args = parser().parse_args(argv)
    files = {args.member_certificate is not None, args.member_key is not None}
    if files != ({False} if args.member_home is not None else {True}):
        print("error: give --member-home, or both --member-certificate and --member-key", file=out)
        return 2
    if settings.awid_service_token is not None:
        print("error: the Tasks AWID service token must be unset", file=out)
        return 2
    team_id = build_team_id(args.team_domain, args.team_name)
    home = None
    if args.member_home is not None:
        try:
            home = read_member_home(args, team_id)
        except Refused as refused:
            print(f"refused {refused.check} {refused.code}", file=out)
            return 1
        certificate, member_key = home.certificate, home.signing_key
    else:
        try:
            certificate = json.loads(args.member_certificate.read_text(encoding="utf-8"))
            member_key = load_signing_key_pem(args.member_key.read_bytes())
        except (OSError, ValueError) as exc:
            print(f"error: the member certificate or key cannot be read: {exc}", file=out)
            return 2
    certificate_id = str(certificate.get("certificate_id") or "")
    member_did_key = did_key_from_signing_key(member_key)
    cert_header = base64.b64encode(json.dumps(certificate).encode()).decode("ascii")
    settings = settings.model_copy(
        update={
            "awid_registry_url": args.registry_url,
            "enforce_team_key_pins": True,
            "app_events_routing": "team-server",
        }
    )
    runtime = NaappRuntime(
        settings,
        module_name="tasks",
        migrations_path=MIGRATIONS_PATH,
        manifest_path=MANIFEST_PATH,
        stores=(apply_installation_migrations,),
        awid_transport=awid_transport,
        awid_txt_resolver=awid_txt_resolver,
        egress=OperatorEgress.from_settings(settings, resolver=resolver),
        team_key_pins=MemoryTeamKeyPins(),
    )
    if runtime.app_events.key is None:
        print("error: the Tasks app-event key is not configured", file=out)
        return 2
    cache = runtime.team_cache()
    try:
        try:
            team_did_key = await cache.current_team_did_key(team_id)
        except HTTPException as exc:
            raise Refused("key_act", _code(exc)) from None
        if team_did_key is None:
            raise Refused("key_act", "no_act")
        print(f"ok key_act team={team_id} key={team_did_key}", file=out)

        try:
            facts = await cache.get(team_id, certificate_id)
            check_team_certificate(
                cert_header,
                subject_did_key=member_did_key,
                team_did_key=team_did_key,
                revoked_certificate_ids=facts.revoked_certificate_ids,
                registered_certificate_ids=facts.published_certificate_ids,
            )
        except HTTPException as exc:
            raise Refused("certificate", _code(exc)) from None
        except TeamCertificateError as exc:
            raise Refused("certificate", exc.reason) from None
        if home is not None:
            await verify_home_chain(
                home, domain=team_id.split(":", 1)[1], registry_url=args.registry_url,
                transport=awid_transport, resolver=awid_txt_resolver,
            )
        print(f"ok certificate id={certificate_id} member={member_did_key}", file=out)

        try:
            server = await runtime.team_server_directory().resolve(team_id, certificate_id)
        except TeamServerUnavailable as exc:
            raise Refused("team_server", exc.code) from None
        # The record's audience is its server's origin; its URL keeps the
        # path the server is mounted under, as the pilot's /api is.
        if server.audience != canonical_server_origin(args.pilot_origin):
            raise Refused("team_server", "other_server")
        if home is not None and server.server_url != home.service.base:
            raise Refused("team_server", "home_other_server")
        print(f"ok team_server server={server.server_url}", file=out)

        try:
            status = await runtime.installation_grants().status_for(team_id, certificate_id)
        except GrantUnavailable as exc:
            raise Refused("grant", str(exc)) from None
        except TeamServerUnavailable as exc:
            raise Refused("grant", exc.code) from None
        if status is None:
            raise Refused("grant", "no_grant")
        if status.state != "active":
            raise Refused("grant", status.state)
        print(
            f"ok grant installation={status.installation_id} generation={status.generation}"
            f" scopes={','.join(sorted(status.granted_scopes))}",
            file=out,
        )

        issued = await standing_statement(
            args.registry_url,
            team_id=team_id,
            certificate_id=certificate_id,
            member_key=member_key,
            transport=awid_transport,
        )
        if issued is None:
            raise Refused("standing", "standing_not_issued")
        standing = MemberStanding(
            issuer=canonical_registry_origin(args.registry_url),
            clock=standing_clock if standing_clock is not None else QualifiedClock(),
            key_pins=settings.standing_key_pins,
        )
        async with aclosing(
            RegistryClient(args.registry_url, transport=awid_transport)
        ) as registry_client:
            try:
                await standing.start(registry_client)
                admit = {
                    "payload": {"standing": [issued]},
                    "cert_header": cert_header,
                    "did_key": member_did_key,
                    "team_did_key": team_did_key,
                }
                try:
                    standing.admit(**admit)
                except HTTPException as exc:
                    if _code(exc) != "standing_unavailable":
                        raise Refused("standing", _code(exc)) from None
                    # A cold view anchors at the statement; read the feed to its head.
                    await standing.sync_once()
                    try:
                        standing.admit(**admit)
                    except HTTPException as again:
                        raise Refused("standing", _code(again)) from None
            finally:
                await standing.aclose()
        print(f"ok standing issuer={standing.issuer}", file=out)

        event_id, receipt = await _deliver_event(runtime, settings, team_id)
        print(f"ok egress event={event_id} receipt={receipt}", file=out)
    except Refused as refused:
        print(f"refused {refused.check} {refused.code}", file=out)
        return 1
    return 0


def main() -> int:
    return asyncio.run(run(sys.argv[1:], settings=TasksSettings(), out=sys.stdout))


if __name__ == "__main__":
    raise SystemExit(main())
