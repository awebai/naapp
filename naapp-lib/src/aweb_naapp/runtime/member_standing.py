"""Admit an ordinary member request by its registry standing statement.

Past the cutover (``AWEB_MEMBER_STANDING``) every ordinary member request
carries the registry-signed statement in its v2 payload
(docs/team-auth-envelope-v2.md, "Ordinary member standing"). The statement is
verified with awid.member_standing against this app's registry, the one the
team's certificate is checked at, and admitted by that registry's applied
feed, which one background follower keeps fresh. Admission makes no registry
call.

Admission at ingress is preliminary for a write that then waits on a lock:
:meth:`MemberStanding.admit` returns the request's :class:`AdmittedStanding`,
and the write re-decides it with :meth:`MemberStanding.recheck` after its last
wait and before it commits: in aweb's docs/awid-sot.md, already admitted
work may finish only once its effect is admitted.

The refusals are the aweb server's, in the existing error shape:
- 401 standing_required: the payload carries no statement;
- 401 standing_invalid: the statement does not prove standing; fetch a new one;
- 403 standing_denied: the credential's standing ended;
- 503 standing_unavailable: the clock, registry key or feed evidence is not
  available yet; retry.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass

from awid.did import public_key_from_did
from awid.member_standing import (
    FeedFollower,
    FeedView,
    RegistryFeedReader,
    StandingRefusal,
    StandingRefusalReason,
    Statement,
    verify_statement,
)
from awid.registry import RegistryClient
from awid.standing_clock import TimeInterval
from awid.team_certificate import TeamCertificateError, verify_team_certificate_claims
from fastapi import HTTPException
from pgdbm import AsyncDatabaseManager
from pgdbm.core import TransactionManager

logger = logging.getLogger(__name__)

RETRY_AFTER_SECONDS = "5"

_UNAVAILABLE = frozenset(
    {
        StandingRefusalReason.STALE,
        StandingRefusalReason.INCOMPLETE,
        StandingRefusalReason.AHEAD,
        StandingRefusalReason.CLOCK_UNQUALIFIED,
        StandingRefusalReason.BAD_RANGE,
    }
)


@asynccontextmanager
async def member_write(
    db: AsyncDatabaseManager, standing_guard: Callable[[], None] | None
) -> AsyncIterator[TransactionManager]:
    """Recheck admitted standing after the write's last wait and before commit."""
    async with db.transaction() as tx:
        yield tx
        if standing_guard is not None:
            standing_guard()


@dataclass(frozen=True)
class AdmittedStanding:
    """The statement that admitted a request at ingress, the view that admitted
    it and the registry key generation it was verified under. In-process only."""

    statement: Statement
    view: FeedView
    generation: int


def standing_required() -> HTTPException:
    return HTTPException(
        status_code=401,
        detail={
            "code": "standing_required",
            "message": "This request needs a member standing statement. Fetch your team certificate from the registry to obtain one, then retry.",
        },
    )


def _invalid(detail: str) -> HTTPException:
    return HTTPException(
        status_code=401,
        detail={
            "code": "standing_invalid",
            "message": f"The member standing statement was not accepted ({detail}). Fetch a new one with your team certificate, then retry.",
        },
    )


def _denied(detail: str) -> HTTPException:
    return HTTPException(
        status_code=403,
        detail={
            "code": "standing_denied",
            "message": f"Member standing has ended ({detail}).",
        },
    )


def _unavailable(detail: str) -> HTTPException:
    return HTTPException(
        status_code=503,
        detail={
            "code": "standing_unavailable",
            "message": f"Member standing cannot be checked right now ({detail}). Retry shortly.",
        },
        headers={"Retry-After": RETRY_AFTER_SECONDS},
    )


def _statement_refusal(refusal: StandingRefusal) -> HTTPException:
    if refusal.reason is StandingRefusalReason.DENIED:
        return _denied(refusal.detail)
    if refusal.reason in _UNAVAILABLE:
        return _unavailable(refusal.detail)
    return _invalid(refusal.detail)


class MemberStanding:
    """This app's registry feed, followed in the background, and the
    admission of each ordinary member request against it."""

    def __init__(
        self,
        *,
        issuer: str,
        clock: Callable[[], TimeInterval | None],
        key_pins: Mapping[str, str],
        poll_interval: float = 5.0,
    ) -> None:
        self.issuer = issuer
        self.clock = clock
        pinned = key_pins.get(issuer)
        self._pinned_key = public_key_from_did(pinned) if pinned is not None else None
        self._poll_interval = poll_interval
        self._follower: FeedFollower | None = None
        self._task: asyncio.Task | None = None

    def start(self, registry_client: RegistryClient) -> None:
        """Follow the registry's feed through ``registry_client`` until :meth:`aclose`."""
        self._follower = FeedFollower(
            issuer=self.issuer,
            reader=RegistryFeedReader(registry_client, self.issuer),
            clock=self.clock,
            pinned_key=self._pinned_key,
        )
        self._task = asyncio.get_running_loop().create_task(
            self._follower.run(poll_interval=self._poll_interval)
        )

    async def sync_once(self) -> None:
        """Read and apply the registry's feed through its head now, as the
        background loop does on each poll."""
        if self._follower is not None:
            await self._follower.sync_once()

    async def aclose(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        self._task = None
        self._follower = None

    def admit(
        self, *, payload: Mapping, cert_header: str, did_key: str, team_did_key: str
    ) -> AdmittedStanding:
        """Admit the request's member, whose certificate the caller has checked
        under ``team_did_key``, or raise its refusal."""
        try:
            checked = verify_team_certificate_claims(
                cert_header, subject_did_key=did_key, team_did_key=team_did_key
            )
        except TeamCertificateError as exc:
            raise _invalid(f"the certificate does not verify: {exc}") from None
        standing = payload.get("standing")
        if standing is None:
            raise standing_required()
        # The cohort carries exactly [team_statement]
        # (docs/team-auth-envelope-v2.md, "Ordinary member standing").
        if not isinstance(standing, list) or len(standing) != 1:
            raise _invalid("standing must be an array of one team statement")
        follower = self._follower
        if follower is None or follower.registry_key is None or follower.view is None:
            raise _unavailable("the registry key is not known yet")
        view = follower.view
        registry_key, generation = view.key_generation()
        try:
            statement = verify_statement(
                standing[0],
                issuer=self.issuer,
                registry_key=registry_key,
                certificate_fingerprint=checked.fingerprint,
                member_did_key=did_key,
            )
            now = self.clock()
            if view.resume_after() is None and now is not None and now.latest < statement.expires_at:
                follower.anchor(statement)
            view.admit(statement, now=now, generation=generation)
        except StandingRefusal as refusal:
            if refusal.reason is StandingRefusalReason.BAD_SIGNATURE and not follower.pinned:
                # The registry key may have changed: the background loop
                # re-reads it at its bounded rate. This request reads nothing.
                follower.request_key_refresh()
                raise _unavailable("the registry key is being re-read") from None
            raise _statement_refusal(refusal) from None
        return AdmittedStanding(statement=statement, view=view, generation=generation)

    def recheck(self, admitted: AdmittedStanding) -> None:
        """Re-decide an admitted request at fresh qualified time against the
        view's applied feed, e.g. after a lock wait, or raise its refusal.
        It reads nothing, so it is safe under a lock."""
        try:
            admitted.view.admit(
                admitted.statement, now=self.clock(), generation=admitted.generation
            )
        except StandingRefusal as refusal:
            raise _statement_refusal(refusal) from None
