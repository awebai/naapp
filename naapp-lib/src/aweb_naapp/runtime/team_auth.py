"""Team-auth v2 request authentication for naapps.

Verifies that a member holding a valid team certificate signed one concrete
HTTP request (aweb's docs/team-auth-envelope-v2.md): the DIDKey header, the timestamp
window, the canonical v2 payload bound to audience, method, raw path and query,
team and body, the member's signature, and the certificate against AWID's
current team key and revocation state. A certificate's ``member_did_aw`` is
checked under the relying app's :class:`DidAwProfile`.

A did:aw resolution, current key or unregistered, is reused for at most 60
seconds, so a key just rotated in, or a DID just registered, can be refused for
up to that long. Legacy authentication also checks ID status for an enrolled
DID, with complete status evidence reused for at most 60 seconds.
Authentication proves who
signed the request, not that the signer may perform it; see
:mod:`aweb_naapp.runtime.authorization`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
from awid.did import did_key_from_signing_key, public_key_from_did, validate_stable_id
from awid.dns_auth import DIDKeyHeaderProfile, parse_didkey_auth
from awid.external_authority import SystemTXTOutcomeResolver, TXTOutcomeResolver
from awid.id_certificates import key_response_id_tree, verify_id_chain
from awid.log import canonical_server_origin
from awid.registry import MalformedIDStatusError, RegistryClient
from awid.registry_auth import RegistryRequestAuth
from awid.registry_types import RegistryError
from awid.request_auth import (
    RequestAuthProfile,
    decode_signed_payload_header,
    identity_auth_signature_payload,
    team_auth_signature_payload,
)
from awid.request_auth import (
    raw_request_target as _raw_request_target,
)
from awid.signing import (
    verify_did_key_signature,
)
from awid.team_certificate import (
    TeamCertificateError,
    TeamCertificateReason,
    check_team_certificate,
    decode_team_certificate,
    refusal_answer,
)
from awid.team_ids import parse_team_id
from awid.team_key_acts import (
    TEAM_KEY_UNVERIFIED_DETAIL,
    MemoryTeamKeyPins,
    TeamKeyActError,
    TeamKeyMemo,
    TeamKeyPinStore,
    TeamKeyUnverified,
    pinned_team_key,
    verify_team_key_change,
)
from awid.utc_timestamps import parse_zoned_timestamp
from fastapi import HTTPException, Request
from pgdbm import AsyncDatabaseManager

from aweb_naapp.runtime.clock import seconds_to_ns
from aweb_naapp.runtime.member_standing import MemberStanding

logger = logging.getLogger(__name__)

TEAM_AUTH_ENVELOPE_V2 = 2
# The envelope contract allows at most five minutes; a larger configured window is clamped.
MAX_TIMESTAMP_SKEW_SECONDS = 300
# A signed tool request body is read up to this bound before its signature
# is checked (NaappSettings.team_auth_max_request_bytes).
DEFAULT_MAX_BODY_BYTES = 8 << 20
# AWID team facts are reused for at most a minute; a longer configured TTL is clamped.
MAX_TEAM_FACTS_TTL_SECONDS = 60
_ID_STATUS_TTL_SECONDS = 60
_ID_STATUS_MAX_ENTRIES = 4096
_B64URL_NO_PADDING = re.compile(r"^[A-Za-z0-9_-]+$")
_IDENTITY_FORBIDDEN_HEADERS = (
    "X-AWID-Team-Certificate",
    "X-AWEB-Grant-ID",
    "X-AWID-ID-Chain",
    "X-AWEB-Principal-Attestation",
    "X-AWEB-Parent-Authorization",
    "X-AWEB-Parent-Signed-Payload",
    "X-AWEB-App-Key-ID",
    "X-AWEB-Team-ID",
)


class DidAwProfile(StrEnum):
    """How a relying app treats the ``member_did_aw`` a certificate carries.

    The team controller's signature makes that binding team-asserted. Under
    either profile the DID's current key is resolved at the configured registry
    and compared with the signer. ``REQUIRE`` refuses a request whose DID is
    unregistered or has another current key, and refuses with 503 when the
    registry cannot answer. ``OBSERVE`` logs key mismatches and unregistered
    DIDs without refusing them. Legacy ID status must still be available and
    active under either profile. Members without a ``member_did_aw`` are never
    looked up.
    """

    OBSERVE = "observe"
    REQUIRE = "require"


@dataclass(frozen=True)
class Principal:
    team_id: str
    did_key: str
    did_aw: str | None
    address: str | None
    alias: str
    certificate_id: str
    team_did_key: str
    # True only when the registry named did_aw's current key as this signer.
    # Policies relying on the did:aw check this flag, not did_aw's presence.
    did_aw_registry_verified: bool = False


@dataclass(frozen=True)
class IdentityPrincipal:
    """An identity-only signer. The principal carries no team authority."""

    did_key: str
    did_aw: str | None


@dataclass(frozen=True)
class MembershipProof:
    """Checked mint evidence and its original AWID facts' freshness window.

    Both times use time.monotonic_ns(): checked_at is the facts' fetch-start,
    fresh_until their expiry, never renewed by issuing a proof on a cache hit.
    This object is in-process only: never serialize, persist, accept it from a
    request or compare it across processes. Under the link lock, the consumer
    must match all three identity fields to immutable mint evidence and read
    its monotonic clock again to reject an expired proof.
    """

    team_id: str
    certificate_id: str
    team_did_key: str
    checked_at: int
    fresh_until: int

    def is_fresh_at(self, now: int) -> bool:
        """Check the original bounded window without extending its deadline."""
        return (
            all(type(value) is int for value in (self.checked_at, self.fresh_until, now))
            and 0 <= self.fresh_until - self.checked_at <= seconds_to_ns(MAX_TEAM_FACTS_TTL_SECONDS)
            and self.checked_at <= now <= self.fresh_until
        )


@dataclass(frozen=True)
class CachedTeamFacts:
    team_did_key: str
    published_certificate_ids: frozenset[str]
    revoked_certificate_ids: frozenset[str]
    fetched_at: int
    expires_at: int

    def membership_proof(self, team_id: str, certificate_id: str) -> MembershipProof:
        """Carry these exact facts' original window after validation."""
        return MembershipProof(
            team_id=team_id,
            certificate_id=certificate_id,
            team_did_key=self.team_did_key,
            checked_at=self.fetched_at,
            fresh_until=self.expires_at,
        )


@dataclass(frozen=True)
class CachedDidKey:
    # None when the registry answered that it has no such DID.
    current_did_key: str | None
    expires_at: int
    identity_enrollment: str
    identity_domain: str | None


@dataclass(frozen=True)
class CachedIdentityStatus:
    read_started_at: int
    fresh_until: int
    refusal_reason: str | None


# awid's detail is "<code>: <message>"; the refusal carries the two apart.
_TEAM_KEY_UNVERIFIED_CODE, _, _TEAM_KEY_UNVERIFIED_MESSAGE = TEAM_KEY_UNVERIFIED_DETAIL.partition(
    ": "
)


def refusal(status_code: int, code: str, message: str) -> HTTPException:
    """A team-auth refusal: a stable ``code`` callers branch on, and a safe
    ``message`` for people. The status carries the class of failure."""
    return HTTPException(status_code=status_code, detail={"code": code, "message": message})


def refusal_code(exc: HTTPException) -> str | None:
    """The code of a coded refusal, or None for any other detail (including the
    released bare-string refusals, which stay as they are)."""
    detail = exc.detail
    if isinstance(detail, dict) and isinstance(detail.get("code"), str):
        return detail["code"]
    return None


def _require_active_certificate(facts: CachedTeamFacts, certificate_id: str) -> None:
    if certificate_id not in facts.published_certificate_ids:
        raise refusal(401, "certificate_unknown", "The team certificate is not published in AWID")
    if certificate_id in facts.revoked_certificate_ids:
        raise refusal(401, "certificate_revoked", "The team certificate has been revoked")


def _current_member_refusal(status_code: int) -> HTTPException:
    if status_code == 403:
        return refusal(
            403, "current_member_required", "The caller is not a current member of the team"
        )
    return refusal(
        status_code,
        "current_membership_unavailable",
        "Current team membership could not be checked; retry later",
    )


@dataclass(frozen=True)
class AWIDMemberCredential:
    """An ordinary member certificate the app holds for one team, and its
    signing key: the app path-signs that team's gated AWID reads with it, as
    the CLI does. The certificate must be the key's own."""

    signing_key: bytes = dataclass_field(repr=False)
    certificate: Mapping[str, Any]

    def __post_init__(self) -> None:
        did_key = did_key_from_signing_key(self.signing_key)
        if self.certificate.get("member_did_key") != did_key:
            raise ValueError("an AWID member credential's certificate is not its signing key's")

    @property
    def team_id(self) -> str:
        return str(self.certificate.get("team_id") or "")

    @property
    def certificate_id(self) -> str:
        return str(self.certificate.get("certificate_id") or "")


class AWIDTeamCache:
    """Small in-memory cache of AWID team authentication facts."""

    def __init__(
        self,
        *,
        registry_url: str,
        ttl_seconds: int,
        service_token: str | None = None,
        member_credentials: Mapping[str, AWIDMemberCredential] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        team_key_pins: TeamKeyPinStore | None = None,
        txt_resolver: TXTOutcomeResolver | None = None,
        enforce_team_key_pins: bool = False,
    ) -> None:
        """Every read carries the service token when there is one (a hosted
        deployment) and is plain otherwise: the cache reads only a team's key
        act, a certificate's status and a DID's key, which AWID answers to
        anyone, a private team's too. Member credentials serve the startup
        check alone.

        A team's key is held to its pin (``team_key_pins``; pins held for the
        process when none is given): the registry alone cannot change it, only
        the namespace controller's act, checked against the controller
        ``txt_resolver`` (system DNS by default) names. Enforcement is
        staged: until ``enforce_team_key_pins``, a mismatch is logged as
        ``team_key_pin_mismatch`` and the registry's key is served."""
        self.registry_url = registry_url.rstrip("/")
        self.registry_origin = canonical_server_origin(self.registry_url)
        if ttl_seconds > MAX_TEAM_FACTS_TTL_SECONDS:
            raise ValueError(
                f"ttl_seconds is {ttl_seconds}: AWID team facts are cached for at most "
                f"{MAX_TEAM_FACTS_TTL_SECONDS} seconds"
            )
        self.ttl_seconds = ttl_seconds
        self._member_credentials = dict(member_credentials or {})
        for team_id, credential in self._member_credentials.items():
            if credential.team_id != team_id:
                raise ValueError(f"the AWID member credential for {team_id} certifies another team")
        self._request_auth = RegistryRequestAuth(service_token=service_token)
        self._cache: dict[str, CachedTeamFacts] = {}
        self._certificate_cache: dict[tuple[str, str], CachedTeamFacts] = {}
        self._did_keys: dict[tuple[str, str], CachedDidKey] = {}
        self._identity_status: OrderedDict[
            tuple[str, str, str, str], CachedIdentityStatus
        ] = OrderedDict()
        self._transport = transport
        self._team_key_pins = team_key_pins if team_key_pins is not None else MemoryTeamKeyPins()
        self._team_key_memo = TeamKeyMemo()
        self._txt_resolver = (
            txt_resolver if txt_resolver is not None else SystemTXTOutcomeResolver()
        )
        self._enforce_team_key_pins = enforce_team_key_pins

    async def _fetch_key_act(self, team_id: str) -> Any:
        """The namespace controller's latest act naming the team's current key,
        read anonymously; None when the registry names no such act. 503 when
        the registry cannot answer."""
        domain, team_name = parse_team_id(team_id)
        url = f"{self.registry_url}/v1/namespaces/{domain}/teams/{team_name}/key-act"
        try:
            async with self._client() as client:
                response = await client.get(url, headers=self._read_headers(url))
        except httpx.HTTPError as exc:
            raise refusal(503, "registry_unavailable", "The AWID registry is unavailable") from exc
        if response.status_code == 404:
            return None
        if response.status_code >= 400:
            logger.warning(
                "AWID team key act read for %s answered %s", team_id, response.status_code
            )
            raise refusal(503, "registry_unavailable", "The AWID registry is unavailable")
        try:
            return response.json()
        except ValueError:
            return None

    async def _verify_first_sight(self, team_id: str, served_key: str, record: Any) -> None:
        """A team this app has never pinned is pinned only under the key the
        namespace controller that DNS names signed: ``record``, its latest key
        act, must name ``served_key`` and verify against that controller. While
        enforcing, 401 team_key_unverified; before, the failure is logged as
        ``team_key_first_sight_unverified`` and the served key is pinned."""
        domain, team_name = parse_team_id(team_id)
        try:
            if record is None:
                raise TeamKeyActError("no_act")
            await verify_team_key_change(
                record,
                domain=domain,
                name=team_name,
                team_did_key=served_key,
                pinned_at=None,
                resolver=self._txt_resolver,
            )
        except TeamKeyActError as exc:
            logger.warning(
                "team_key_first_sight_unverified team=%s served=%s reason=%s enforced=%s",
                team_id,
                served_key,
                exc.reason,
                "true" if self._enforce_team_key_pins else "false",
            )
            if self._enforce_team_key_pins:
                raise refusal(
                    401, _TEAM_KEY_UNVERIFIED_CODE, _TEAM_KEY_UNVERIFIED_MESSAGE
                ) from None

    async def _pinned_team_key(self, team_id: str, served_key: str, *, key_act: Any = None) -> str:
        """``served_key`` held to the team's pin (awid.team_key_acts); while
        enforcing, 401 team_key_unverified when no namespace-controller act
        establishes it, including at the team's first sight. A served key
        answered within the memo window (awid TeamKeyMemo) reads nothing.
        ``key_act`` is the team's key act when the caller has just read it."""
        remembered = self._team_key_memo.get(team_id, served_key)
        if remembered is not None:
            return remembered
        if await self._team_key_pins.pin(team_id) is None:
            record = key_act if key_act is not None else await self._fetch_key_act(team_id)
            await self._verify_first_sight(team_id, served_key, record)

        async def fetch_act() -> Any:
            return await self._fetch_key_act(team_id)

        try:
            key = await pinned_team_key(
                team_id,
                served_key,
                pins=self._team_key_pins,
                fetch_act=fetch_act,
                resolver=self._txt_resolver,
                enforce=self._enforce_team_key_pins,
            )
        except TeamKeyUnverified:
            raise refusal(401, _TEAM_KEY_UNVERIFIED_CODE, _TEAM_KEY_UNVERIFIED_MESSAGE) from None
        self._team_key_memo.put(team_id, served_key, key)
        return key

    def _read_headers(self, url: str) -> dict[str, str]:
        """The authentication of one AWID read."""
        return self._request_auth.headers("GET", urlsplit(url).path)

    def _client(self) -> httpx.AsyncClient:
        if self._transport is None:
            return httpx.AsyncClient(timeout=10.0)
        return httpx.AsyncClient(timeout=10.0, transport=self._transport)

    async def require_current_member(
        self, team_id: str, *, certificate_id: str, team_did_key: str
    ) -> None:
        """Check membership without retaining a proof. May perform network I/O;
        call before opening any transaction. See :meth:`check_current_member`."""
        await self.check_current_member(
            team_id, certificate_id=certificate_id, team_did_key=team_did_key
        )

    async def check_current_member(
        self, team_id: str, *, certificate_id: str, team_did_key: str
    ) -> MembershipProof:
        """Check mint-time Principal evidence before any transaction or lock.

        The caller supplies its verified team scope and the recorded certificate
        id and signing team key, never an observed-principal row. AWID must still
        publish that certificate as active under the same current team key.
        Facts share request authentication's cache, bounded to 60 seconds.

        Incomplete evidence or authority loss raises 403/current_member_required;
        unreadable or unavailable registry facts raise 503/current_membership_unavailable.
        This checks membership only, not the creator's page or installation ACLs.
        The returned proof retains the facts' original monotonic freshness
        window; facts already past their expiry cannot issue a fresh proof.
        """
        if (
            not isinstance(certificate_id, str)
            or not certificate_id.strip()
            or not isinstance(team_did_key, str)
            or not team_did_key.strip()
        ):
            raise _current_member_refusal(403)
        try:
            parse_team_id(team_id)
            public_key_from_did(team_did_key)
        except ValueError as exc:
            raise _current_member_refusal(403) from exc
        try:
            facts = await self.get(team_id, certificate_id)
            public_key_from_did(facts.team_did_key)
            _require_active_certificate(facts, certificate_id)
        except HTTPException as exc:
            # A private registry that we cannot read is unavailable evidence,
            # not proof that the recorded member lost their authority.
            raise _current_member_refusal(403 if exc.status_code == 401 else 503) from exc
        except ValueError as exc:
            raise _current_member_refusal(503) from exc
        if team_did_key != facts.team_did_key:
            raise _current_member_refusal(403)
        proof = facts.membership_proof(team_id, certificate_id)
        if not proof.is_fresh_at(time.monotonic_ns()):
            raise _current_member_refusal(503)
        return proof

    async def get(self, team_id: str, certificate_id: str | None = None) -> CachedTeamFacts:
        """The team's facts for one certificate, from that certificate's own
        status; with no certificate, the team's key alone."""
        if certificate_id:
            return await self._get_certificate_status(team_id, certificate_id)
        return await self._get_team_key(team_id)

    async def _get_team_key(self, team_id: str) -> CachedTeamFacts:
        """The team's key with no certificate history, for a cache that reads
        none: from the team's key act (``current_team_did_key``). 401
        unknown_team when no controller act names a current key."""
        now = time.monotonic_ns()
        cached = self._cache.get(team_id)
        if cached is not None and cached.expires_at > now:
            return cached
        team_did_key = await self.current_team_did_key(team_id)
        if team_did_key is None:
            raise refusal(401, "unknown_team", "The team is not registered in AWID")
        facts = CachedTeamFacts(
            team_did_key=team_did_key,
            published_certificate_ids=frozenset(),
            revoked_certificate_ids=frozenset(),
            fetched_at=now,
            expires_at=now + seconds_to_ns(self.ttl_seconds),
        )
        self._cache[team_id] = facts
        return facts

    async def current_team_did_key(self, team_id: str) -> str | None:
        """The team's current key, read fresh (never cached) from its anonymous
        key act and held to its pin, with no registry credential; None for a
        team AWID does not know. While enforcing, 401 team_key_unverified for a
        pinned team whose current key no controller act names. 503 when AWID
        cannot answer."""
        record = await self._fetch_key_act(team_id)
        if record is None:
            # The registry answers one 404 for an unknown team and for a key no
            # controller act names. A team this app has pinned is not unknown:
            # its key was replaced without its controller.
            if self._enforce_team_key_pins and await self._team_key_pins.pin(team_id) is not None:
                raise refusal(401, _TEAM_KEY_UNVERIFIED_CODE, _TEAM_KEY_UNVERIFIED_MESSAGE)
            return None
        team_did_key = record.get("team_did_key") if isinstance(record, dict) else None
        if not isinstance(team_did_key, str) or not team_did_key.strip():
            raise refusal(
                503, "registry_response_incomplete", "The AWID team key act has no team key"
            )
        return await self._pinned_team_key(team_id, team_did_key.strip(), key_act=record)

    async def check_member_credentials(self) -> None:
        """Require each configured member credential's certificate to be
        published, unrevoked and signed by the team's current key, from that
        certificate's own status: the app's startup check. RuntimeError names
        the team and the certificate."""
        for team_id, credential in self._member_credentials.items():
            certificate_id = credential.certificate_id
            try:
                # A check, not a load: requests read their own facts.
                facts = await self._get_certificate_status(team_id, certificate_id, store=False)
                check_team_certificate(
                    base64.b64encode(json.dumps(dict(credential.certificate)).encode()).decode(
                        "ascii"
                    ),
                    subject_did_key=did_key_from_signing_key(credential.signing_key),
                    team_did_key=facts.team_did_key,
                    revoked_certificate_ids=facts.revoked_certificate_ids,
                    registered_certificate_ids=facts.published_certificate_ids,
                )
            except (HTTPException, TeamCertificateError) as exc:
                if isinstance(exc, TeamCertificateError):
                    detail: Any = str(exc)
                elif refusal_code(exc) == "certificate_unregistered":
                    detail = TeamCertificateReason.UNREGISTERED.value
                else:
                    detail = exc.detail
                raise RuntimeError(
                    f"awid_member_credentials[{team_id}]: certificate {certificate_id} "
                    f"cannot read the team's AWID facts ({detail})"
                ) from None

    async def _get_certificate_status(
        self, team_id: str, certificate_id: str, *, store: bool = True
    ) -> CachedTeamFacts:
        """One certificate's facts from its own status. ``store`` holds the
        served key to the team's pin and caches the facts; a check
        (``store=False``) reads fresh and changes neither, so it runs before
        the app's database exists."""
        now = time.monotonic_ns()
        cache_key = (team_id, certificate_id)
        cached = self._certificate_cache.get(cache_key) if store else None
        if cached and cached.expires_at > now:
            return cached
        domain, team_name = parse_team_id(team_id)
        try:
            async with self._client() as client:
                response = await client.get(
                    f"{self.registry_url}/v1/namespaces/{quote(domain, safe='')}/teams/"
                    f"{quote(team_name, safe='')}/certificates/{quote(certificate_id, safe='')}/status"
                )
                if response.status_code == 404:
                    # The registry answers one 404 for an unknown team and for a
                    # certificate it never published.
                    raise refusal(
                        401,
                        "certificate_unregistered",
                        "The team certificate is not registered in AWID",
                    )
                response.raise_for_status()
                payload = response.json()
            if (
                not isinstance(payload, dict)
                or set(payload) != {"team_id", "team_did_key", "status", "revoked_at"}
                or payload["team_id"] != team_id
                or payload["status"] not in ("active", "revoked")
                or not isinstance(payload["team_did_key"], str)
            ):
                raise ValueError("Malformed AWID certificate status")
            public_key_from_did(payload["team_did_key"])
            revoked_at = payload["revoked_at"]
            if payload["status"] == "active":
                if revoked_at is not None:
                    raise ValueError("Active certificate has revocation timestamp")
                revoked: frozenset[str] = frozenset()
            else:
                if not isinstance(revoked_at, str):
                    raise ValueError("Revoked certificate missing timestamp")
                timestamp = datetime.fromisoformat(revoked_at.replace("Z", "+00:00"))
                if timestamp.tzinfo is None:
                    raise ValueError("Revocation timestamp missing timezone")
                revoked = frozenset({certificate_id})
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning("AWID certificate status lookup failed", exc_info=True)
            raise refusal(
                503, "certificate_status_unavailable", "AWID certificate status is unavailable"
            ) from exc
        served_key = payload["team_did_key"]
        facts = CachedTeamFacts(
            team_did_key=(
                await self._pinned_team_key(team_id, served_key) if store else served_key
            ),
            published_certificate_ids=frozenset({certificate_id}),
            revoked_certificate_ids=revoked,
            fetched_at=now,
            expires_at=now + seconds_to_ns(self.ttl_seconds),
        )
        if store:
            self._certificate_cache[cache_key] = facts
        return facts

    async def current_did_key(
        self,
        did_aw: str,
        *,
        require_unrevoked: bool = False,
        registry: RegistryClient | None = None,
    ) -> str | None:
        """The did:aw's current did:key at this registry, or None when the
        registry has no such DID.

        A resolution is reused for at most the cache TTL and never after it
        expires: a failed refresh raises 503.
        """
        facts = await self._did_key_facts(did_aw, require_enrollment=require_unrevoked)
        if facts is None:
            return None
        if require_unrevoked and facts.identity_enrollment != "not_enrolled":
            await self._require_unrevoked_identity(did_aw, facts, registry=registry)
        return facts.current_did_key

    async def _did_key_facts(
        self, did_aw: str, *, require_enrollment: bool
    ) -> CachedDidKey | None:
        try:
            did_aw = validate_stable_id(did_aw)
        except ValueError:
            return None
        now = time.monotonic_ns()
        cache_key = (self.registry_origin, did_aw)
        cached = self._did_keys.get(cache_key)
        if (
            cached is not None
            and cached.expires_at > now
            and (not require_enrollment or cached.identity_enrollment in ("enrolled", "not_enrolled"))
        ):
            return cached
        key_url = f"{self.registry_url}/v1/did/{quote(did_aw, safe=':')}/key"
        try:
            async with self._client() as client:
                response = await client.get(key_url, headers=self._read_headers(key_url))
            current_did_key: str | None
            if response.status_code == 404:
                current_did_key = None
                enrollment = key_response_id_tree(response.json())
            else:
                response.raise_for_status()
                payload = response.json()
                if not isinstance(payload, dict) or payload.get("did_aw") != did_aw:
                    raise ValueError("AWID key resolution names another did:aw")
                current_did_key = payload.get("current_did_key")
                if not isinstance(current_did_key, str):
                    raise ValueError("AWID key resolution missing current_did_key")
                public_key_from_did(current_did_key)
                enrollment = key_response_id_tree(payload)
        except Exception as exc:
            logger.warning("AWID did:aw resolution failed for %s", did_aw, exc_info=True)
            raise refusal(
                503, "did_aw_resolution_unavailable", "AWID did:aw resolution is unavailable"
            ) from exc
        facts = CachedDidKey(
            current_did_key=current_did_key,
            expires_at=now + seconds_to_ns(self.ttl_seconds),
            identity_enrollment=enrollment["state"],
            identity_domain=enrollment["domain"],
        )
        self._did_keys[cache_key] = facts
        return facts

    async def _require_unrevoked_identity(
        self, did_aw: str, facts: CachedDidKey, *, registry: RegistryClient | None
    ) -> None:
        """Require fresh ID status for an enrolled identity in legacy mode."""
        domain = facts.identity_domain
        if domain is None:
            raise _identity_status_unavailable()
        current_key = facts.current_did_key
        if current_key is None:
            raise refusal(401, "did_aw_unregistered", "The did:aw is not registered in AWID")
        if registry is None:
            raise _identity_status_unavailable()
        cache_key = (self.registry_origin, did_aw, current_key, domain)
        started_at = time.monotonic_ns()
        status = self._identity_status.get(cache_key)
        if status is None or started_at > status.fresh_until:
            subject = {"id": did_aw, "did_key": current_key}
            try:
                evidence = await registry.id_chain_evidence(None, subject, domain=domain)
            except MalformedIDStatusError as exc:
                raise _identity_status_unavailable() from exc
            received_at = time.monotonic_ns()
            result = verify_id_chain(None, subject=subject, evidence=evidence, domain=domain)
            age = evidence.age_seconds
            if age is None or result["outcome"] == "unavailable":
                raise _identity_status_unavailable()
            status = CachedIdentityStatus(
                read_started_at=started_at,
                fresh_until=received_at + seconds_to_ns(_ID_STATUS_TTL_SECONDS - age),
                refusal_reason=None if result["identity_valid"] is True else result["reason"],
            )
            # An earlier overlapping read cannot replace a later cached observation.
            cached = self._identity_status.get(cache_key)
            if cached is None or cached.read_started_at <= started_at:
                self._identity_status[cache_key] = status
                self._identity_status.move_to_end(cache_key)
                if len(self._identity_status) > _ID_STATUS_MAX_ENTRIES:
                    self._identity_status.popitem(last=False)
        else:
            self._identity_status.move_to_end(cache_key)
        reason = status.refusal_reason
        if reason == "revoked":
            raise refusal(401, "identity_revoked", "The member's identity is revoked")
        if reason is not None:
            logger.warning("Legacy member identity refused by AWID verifier: %s", reason)
            raise refusal(401, "identity_invalid", "The member's identity is no longer valid")


def _identity_status_unavailable() -> HTTPException:
    return refusal(503, "identity_status_unavailable", "AWID identity status is unavailable")


async def _did_aw_registry_verified(
    team_cache: AWIDTeamCache,
    *,
    did_aw: str,
    did_key: str,
    profile: DidAwProfile,
    require_unrevoked: bool,
    identity_registry: RegistryClient | None,
) -> bool:
    try:
        current_did_key = await team_cache.current_did_key(
            did_aw, require_unrevoked=require_unrevoked, registry=identity_registry
        )
    except HTTPException:
        outcome = "unavailable"
        if require_unrevoked or profile is DidAwProfile.REQUIRE:
            raise
    else:
        if current_did_key == did_key:
            outcome = "match"
        elif current_did_key is None:
            outcome = "unregistered"
        else:
            outcome = "key_mismatch"
        if outcome != "match" and profile is DidAwProfile.REQUIRE:
            raise refusal(
                401,
                f"did_aw_{outcome}",
                "The did:aw is not registered in AWID"
                if outcome == "unregistered"
                else "The did:aw current key does not match the signer",
            )
    if profile is DidAwProfile.OBSERVE:
        # The measurement before an app requires the check: a stable outcome
        # and the DID, nothing from the request.
        logger.log(
            logging.INFO if outcome == "match" else logging.WARNING,
            "did:aw current-key check %s for %s",
            outcome,
            did_aw,
            extra={"did_aw_outcome": outcome, "did_aw": did_aw},
        )
    return outcome == "match"


def _parse_didkey_auth(header: str) -> tuple[str, str]:
    try:
        did_key, signature = parse_didkey_auth(
            header, profile=DIDKeyHeaderProfile.WHITESPACE_SEPARATED
        )
    except HTTPException as exc:
        raise refusal(
            401, "authorization_invalid", "The Authorization header is not DIDKey"
        ) from exc
    if not did_key.startswith("did:key:") or not signature:
        raise refusal(401, "authorization_invalid", "The DIDKey Authorization header is invalid")
    return did_key, signature


def _parse_rfc3339_utc(value: str) -> datetime:
    try:
        return parse_zoned_timestamp(value)
    except ValueError as exc:
        raise refusal(
            401, "timestamp_invalid", "X-AWEB-Timestamp must be an RFC 3339 time with a zone"
        ) from exc


def _certificate_refusal(error: TeamCertificateError) -> HTTPException:
    """The answer for a certificate the shared check refuses (awid's one table)."""
    status_code, diagnostic = refusal_answer(error)
    if diagnostic == "authority_unavailable":
        # The registry's key does not decode: the authority's fault, not the caller's.
        return refusal(status_code, diagnostic, "The team's AWID key is unusable")
    return refusal(
        status_code, f"certificate_{error.reason.value}", f"Team certificate refused: {diagnostic}"
    )


def _certificate_locator(header: str) -> tuple[str, str]:
    """The team and certificate ids a certificate names, to read that team's
    facts at the registry before the certificate is checked against them."""
    try:
        certificate = decode_team_certificate(header)
        for name in ("team_id", "certificate_id"):
            value = certificate.get(name)
            if not isinstance(value, str) or not value.strip():
                raise TeamCertificateError("invalid_field", name)
    except TeamCertificateError as exc:
        raise _certificate_refusal(exc) from exc
    return certificate["team_id"], certificate["certificate_id"]


def _decode_signed_payload_header(value: str) -> bytes:
    text = value.strip()
    if not text:
        raise refusal(401, "signed_payload_missing", "X-AWEB-Signed-Payload is required")
    try:
        return decode_signed_payload_header(text, profile=RequestAuthProfile.NAAPP_V2)
    except ValueError as exc:
        raise refusal(401, "signed_payload_invalid", "X-AWEB-Signed-Payload is invalid") from exc


def signed_payload_bytes(request: Request) -> bytes:
    """Decode the unpadded v2 signed-payload header."""
    signed_payload_header = request.headers.get("X-AWEB-Signed-Payload") or ""
    return _decode_signed_payload_header(signed_payload_header)


def raw_request_target(request: Request) -> str:
    try:
        return _raw_request_target(request)
    except UnicodeDecodeError as exc:
        raise refusal(400, "request_target_not_ascii", "The request target is not ASCII") from exc


def _verified_signed_payload(
    request: Request,
    *,
    public_origin: str,
    did_key: str,
    signature: str,
    header_timestamp: str,
    team_id: str,
    body: bytes,
) -> dict[str, Any]:
    # The decoder retains this consumer's strict v2-only wire policy. Request
    # binding and purpose separation are owned by awid, as on the server.
    try:
        envelope = team_auth_signature_payload(
            request,
            team_id=team_id,
            timestamp=header_timestamp.strip(),
            body_sha256=hashlib.sha256(body).hexdigest(),
            allowed_audiences=[public_origin],
            profile=RequestAuthProfile.NAAPP_V2,
        )
    except UnicodeDecodeError as exc:
        raise refusal(400, "request_target_not_ascii", "The request target is not ASCII") from exc
    except (ValueError, TypeError, RecursionError) as exc:
        # awid's verifier raises untyped errors, so every one is
        # signed_payload_invalid and its text is only the message.
        message = str(exc)
        raise refusal(401, "signed_payload_invalid", message[:1].upper() + message[1:]) from exc
    _verify_request_signature(did_key, signature, envelope.canonical_payload)
    return envelope.payload


def _verify_request_signature(did_key: str, signature: str, canonical: bytes) -> None:
    try:
        verify_did_key_signature(did_key=did_key, payload=canonical, signature_b64=signature)
    except ValueError as exc:
        raise refusal(401, "signature_invalid", "The DIDKey signature is invalid") from exc


async def require_active_certificate(
    team_cache: AWIDTeamCache,
    *,
    team_id: str,
    certificate_id: str,
) -> CachedTeamFacts:
    """Require controller-published, unrevoked membership through the shared cache.

    This checks current publication, not the certificate signature or the
    caller's request signature. Consumers (including event ingestion) must
    verify those signed artifacts as well. Unknown/revoked membership is 401;
    unavailable authority retains the cache's 503 failure.
    """
    try:
        facts = await team_cache.get(team_id, certificate_id)
    except ValueError as exc:
        raise _certificate_refusal(TeamCertificateError("invalid_field", "team_id")) from exc
    _require_active_certificate(facts, certificate_id)
    return facts


async def bounded_body(request: Request, maximum: int) -> None:
    """Consume at most the configured bound, leaving Starlette's body cache.

    An early/oversize/disconnected request has no complete body and therefore
    no attributable event. Never drain it to make it attributable.
    """
    declared = request.headers.get("content-length", "").strip()
    if declared.isascii() and declared.isdecimal():
        # Decimal lengths can exceed Python's limit for converting to int.
        digits = declared.lstrip("0")
        limit = str(maximum)
        if (len(digits), digits) > (len(limit), limit):
            raise HTTPException(status_code=413, detail={"code": "request_too_large"})
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > maximum:
            raise HTTPException(status_code=413, detail={"code": "request_too_large"})
        body.extend(chunk)
    # Request.body() and later parameter parsing use this same immutable body.
    request._body = bytes(body)


def _signed_request_headers(
    request: Request, timestamp_skew_seconds: int, now: Callable[[], datetime]
) -> tuple[str, str, str]:
    auth_header = request.headers.get("Authorization") or request.headers.get("authorization") or ""
    if not auth_header:
        raise refusal(401, "authorization_missing", "The Authorization header is required")
    did_key, signature = _parse_didkey_auth(auth_header)

    timestamp = (
        request.headers.get("X-AWEB-Timestamp") or request.headers.get("x-aweb-timestamp") or ""
    )
    if not timestamp:
        raise refusal(401, "timestamp_missing", "X-AWEB-Timestamp is required")
    parsed_timestamp = _parse_rfc3339_utc(timestamp)
    skew = abs((now() - parsed_timestamp).total_seconds())
    if skew > min(timestamp_skew_seconds, MAX_TIMESTAMP_SKEW_SECONDS):
        raise refusal(401, "timestamp_skew", "X-AWEB-Timestamp is outside the allowed clock skew")
    return did_key, signature, timestamp


async def authenticate_identity_request(
    request: Request,
    *,
    public_origin: str,
    identity_registry: RegistryClient,
    timestamp_skew_seconds: int = MAX_TIMESTAMP_SKEW_SECONDS,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> IdentityPrincipal:
    """Verify an identity-only v2 request against the app's origin and AWID.

    A local signer has no stable ID. A nonempty claim must resolve to this
    signer in the registry. The caller still authorizes the app operation.
    """
    if any(name in request.headers for name in _IDENTITY_FORBIDDEN_HEADERS):
        raise refusal(
            401, "identity_credential_mixed",
            "Send only identity authentication headers, without additional credentials",
        )
    did_key, signature, timestamp = _signed_request_headers(request, timestamp_skew_seconds, now)
    # The SDK identity parser also supports the server's v1 compatibility form.
    # The NAapp identity lane requires the same strict v2 transport as team requests.
    signed_payload_bytes(request)
    await bounded_body(request, max_body_bytes)
    body = await request.body()
    digest = hashlib.sha256(body).hexdigest()
    did_aw = (request.headers.get("X-AWEB-DID-AW") or "").strip()
    try:
        envelope = identity_auth_signature_payload(
            request,
            did_aw=did_aw,
            timestamp=timestamp.strip(),
            body_sha256=digest,
            allowed_audiences=[public_origin],
        )
        if envelope.payload.get("did_aw") != did_aw or {"team_id", "standing"} & envelope.payload.keys():
            raise ValueError("Use a v2 identity claim without team or standing claims")
    except UnicodeDecodeError as exc:
        raise refusal(400, "request_target_not_ascii", "The request target is not ASCII") from exc
    except (ValueError, TypeError, RecursionError) as exc:
        raise refusal(401, "signed_payload_invalid", str(exc)) from exc
    _verify_request_signature(did_key, signature, envelope.canonical_payload)

    if did_aw:
        try:
            validate_stable_id(did_aw)
        except ValueError:
            raise refusal(401, "did_aw_invalid", "The signed did:aw is invalid") from None
        try:
            resolved = await identity_registry.resolve_key_fresh(did_aw)
        except RegistryError as exc:
            if exc.status_code == 404:
                raise refusal(401, "did_aw_unregistered", "The signed did:aw is not registered in AWID") from None
            raise refusal(503, "did_aw_resolution_unavailable", "AWID did:aw resolution is unavailable") from None
        except (ValueError, httpx.HTTPError):
            raise refusal(503, "did_aw_resolution_unavailable", "AWID did:aw resolution is unavailable") from None
        if resolved.did_aw != did_aw or resolved.current_did_key != did_key:
            raise refusal(401, "did_aw_key_mismatch", "The signing key is not current for the signed did:aw")
    request.state.cached_body = body
    request.state.body_sha256 = digest
    return IdentityPrincipal(did_key=did_key, did_aw=did_aw or None)


async def authenticate_request(
    request: Request,
    *,
    public_origin: str,
    team_cache: AWIDTeamCache,
    timestamp_skew_seconds: int = MAX_TIMESTAMP_SKEW_SECONDS,
    did_aw_profile: DidAwProfile = DidAwProfile.REQUIRE,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    identity_registry: RegistryClient | None,
    standing: MemberStanding | None = None,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> Principal:
    """The member who signed ``request``. Past the standing cutover
    (``standing``), only a member whose registry statement its applied feed
    admits. The body is read only up to ``max_body_bytes``, before any
    signature is checked: a larger one is refused with 413.

    ``identity_registry`` has no default: a caller names its client. With
    standing off, None makes every enrolled member's call answer 503
    identity_status_unavailable."""
    did_key, signature, timestamp = _signed_request_headers(request, timestamp_skew_seconds, now)
    cert_header = (
        request.headers.get("X-AWID-Team-Certificate")
        or request.headers.get("x-awid-team-certificate")
        or ""
    )
    if not cert_header:
        raise refusal(401, "certificate_missing", "X-AWID-Team-Certificate is required")
    team_id, certificate_id = _certificate_locator(cert_header)

    if not (request.headers.get("X-AWEB-Signed-Payload") or "").strip():
        # Checked here, like the other required headers, so the verifier's
        # untyped error never has to be read for it.
        raise refusal(401, "signed_payload_missing", "X-AWEB-Signed-Payload is required")
    await bounded_body(request, max_body_bytes)
    body = await request.body()
    request.state.cached_body = body
    request.state.body_sha256 = hashlib.sha256(body).hexdigest()
    payload = _verified_signed_payload(
        request,
        public_origin=public_origin,
        did_key=did_key,
        signature=signature,
        header_timestamp=timestamp,
        team_id=team_id,
        body=body,
    )

    try:
        facts = await team_cache.get(team_id, certificate_id)
    except ValueError as exc:
        raise _certificate_refusal(TeamCertificateError("invalid_field", "team_id")) from exc
    try:
        # The team's key and certificates were read for the certificate's own team_id.
        cert = check_team_certificate(
            cert_header,
            subject_did_key=did_key,
            team_did_key=facts.team_did_key,
            revoked_certificate_ids=facts.revoked_certificate_ids,
            registered_certificate_ids=facts.published_certificate_ids,
        )
    except TeamCertificateError as exc:
        raise _certificate_refusal(exc) from exc
    if standing is not None:
        # The receipt a write re-decides after its lock waits
        # (NaappRuntime.standing_guard).
        request.state.admitted_standing = standing.admit(
            payload=payload,
            cert_header=cert_header,
            did_key=did_key,
            team_did_key=facts.team_did_key,
        )
    alias = cert["alias"]

    did_aw = str(cert.get("member_did_aw") or "").strip() or None
    did_aw_registry_verified = did_aw is not None and await _did_aw_registry_verified(
        team_cache,
        did_aw=did_aw,
        did_key=did_key,
        profile=did_aw_profile,
        require_unrevoked=standing is None,
        identity_registry=identity_registry,
    )

    return Principal(
        team_id=team_id,
        did_key=did_key,
        did_aw=did_aw,
        address=(str(cert.get("member_address") or "").strip() or None),
        alias=alias,
        certificate_id=certificate_id,
        team_did_key=facts.team_did_key,
        did_aw_registry_verified=did_aw_registry_verified,
    )


async def record_observed_principal(db: AsyncDatabaseManager, principal: Principal) -> None:
    await db.execute(
        """
        INSERT INTO {{tables.teams}} (team_id, team_did_key)
        VALUES ($1, $2)
        ON CONFLICT (team_id) DO UPDATE
        SET team_did_key = EXCLUDED.team_did_key,
            last_seen_at = NOW()
        """,
        principal.team_id,
        principal.team_did_key,
    )
    await db.execute(
        """
        INSERT INTO {{tables.agents}}
          (team_id, did_key, did_aw, address, alias, latest_certificate_id)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (team_id, did_key, alias) DO UPDATE
        SET did_aw = EXCLUDED.did_aw,
            address = EXCLUDED.address,
            latest_certificate_id = EXCLUDED.latest_certificate_id,
            last_seen_at = NOW()
        """,
        principal.team_id,
        principal.did_key,
        principal.did_aw,
        principal.address,
        principal.alias,
        principal.certificate_id,
    )
