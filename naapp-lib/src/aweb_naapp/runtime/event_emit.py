"""App-event emits, delivered through the shared outbox.

An app emits its events through :meth:`AppEvents.emit`, so an owning agent wakes
when something it cares about changes instead of polling. The emit is enqueued
in the caller's transaction, so the event commits with the change it reports or
not at all; the runtime's drain then delivers it, retrying until the server
accepts or finally refuses it. Each attempt is signed afresh with the app-event
key over the stored body, through ``app_emit.sign_app_emit_credential``.

Where an event goes is the deployment's routing:

- ``fixed``: every team's events go to the one configured app-events origin.
- ``team-server``: each team's events go to the server its controller-signed
  ``aweb.team-server/1`` record names (docs/app-events.md). The route is pinned
  when the event is enqueued, from what the app's directory last verified for
  that team, with no I/O in the caller's transaction; a team whose route is not
  verified then is recorded as blocked, and that event is never sent. Before
  each send the pin is compared with the directory's still-fresh verification,
  which the drain refreshes ahead of each pass outside its locks: a changed
  route stalls the delivery, an unverified one waits, and nothing is ever sent
  to a route the event was not pinned to. Events enqueued under the fixed
  origin carry no route and keep draining to that origin while it is set.

An app without an app-events origin or team-server routing emits nothing. One
that emits must hold the app-event key its manifest declares, or it does not
start. Event bodies carry metadata only, never secrets.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, NotRequired, TypedDict
from uuid import UUID

import httpx
from awid.signing import canonical_json_bytes
from pgdbm.core import TransactionManager

from aweb_naapp.egress import EgressRefused, operator_base_url
from aweb_naapp.manifest import Manifest
from aweb_naapp.outbox import (
    Acked,
    Cancelled,
    OutboxEvent,
    Outcome,
    Permanent,
    Resolver,
    Retryable,
    RetryPolicy,
    StoredEvent,
    Target,
    Transport,
    enqueue,
    mint_event_id,
)
from aweb_naapp.runtime.app_emit import sign_app_emit_credential
from aweb_naapp.runtime.app_keys import APP_EVENT, AppKey, AppKeyError, load_app_key
from aweb_naapp.runtime.settings import NaappSettings
from aweb_naapp.runtime.team_server import (
    TeamServer,
    TeamServerDirectory,
    TeamServerReach,
    TeamServerRefused,
    TeamServerUnavailable,
    TeamServerUnreachable,
)

logger = logging.getLogger(__name__)

APP_EVENTS_CHANNEL = "app-events"
# The fixed origin's target, which events enqueued under it keep.
_TARGET = Target("app-events")
_TEAM_SERVER_TARGET = "app-events:team-server"
_BLOCKED_TARGET = "app-events:blocked"
_REFUSED_TARGET = "app-events:refused"
_EMIT_PATH = "/v1/events/app"
_ROUTE_VERSION = 1
_ROUTE_FIELDS = ("registry", "team_id", "team_did_key", "server_url")
# Teams whose routes one pass refreshes at most.
_REFRESH_BATCH = 100


def app_event_body(
    *, event_type: str, resource_ref: str, delivery_intent: str, payload: dict[str, Any]
) -> bytes:
    """Canonical app-event body (metadata only — never secrets)."""
    return canonical_json_bytes(
        {
            "type": event_type,
            "resource_ref": resource_ref,
            "delivery_intent": delivery_intent,
            "payload": payload,
        }
    )


def _utc_timestamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_emit_request(
    *, origin: str, app_id: str, key: AppKey, team_id: str, body: bytes, timestamp: str
) -> tuple[str, dict[str, str]]:
    """The URL and signed headers that post ``body`` as the app's event for ``team_id``."""
    target = f"{origin.rstrip('/')}{_EMIT_PATH}"
    credential = sign_app_emit_credential(
        private_key=bytes(key.signing_key),
        method="POST",
        target=target,
        team_id=team_id,
        app_id=app_id,
        key_id=key.kid,
        body=body,
        timestamp=timestamp,
    )
    return target, {**credential.headers, "Content-Type": "application/json"}


class AppEventTransport:
    """Posts each app-event delivery and classifies the server's answer.

    A fixed-origin delivery goes to ``origin`` through ``client``. A
    team-server delivery goes to the server it was pinned to, through the
    egress guard, once the directory's still-fresh verification matches the
    pin exactly; a blocked or refused delivery is cancelled, sent nowhere."""

    def __init__(
        self,
        *,
        origin: str | None,
        app_id: str,
        key: AppKey,
        client: httpx.AsyncClient,
        directory: TeamServerDirectory | None = None,
        reach: TeamServerReach | None = None,
        timeout: float = 3.0,
    ) -> None:
        self._origin = origin
        self._app_id = app_id
        self._key = key
        self._client = client
        self._directory = directory
        self._reach = reach
        self._timeout = timeout

    async def deliver(self, event: StoredEvent, target: Target) -> Outcome:
        if target.id == _TARGET.id:
            return await self._deliver_fixed(event)
        if target.id == _TEAM_SERVER_TARGET:
            return await self._deliver_pinned(event, target.meta)
        return Cancelled(str(target.meta.get("reason", "route_refused")))

    async def _deliver_fixed(self, event: StoredEvent) -> Outcome:
        if self._origin is None:
            # Never sent to another route: it waits for its origin.
            return Retryable("fixed_origin_unset")
        url, headers = build_emit_request(
            origin=self._origin,
            app_id=self._app_id,
            key=self._key,
            team_id=event.team_id,
            body=event.payload,
            timestamp=_utc_timestamp(),
        )
        try:
            response = await self._client.post(url, content=event.payload, headers=headers)
        except httpx.HTTPError as exc:
            return Retryable(type(exc).__name__)
        return _classified(response.status_code, response.content)

    async def _deliver_pinned(self, event: StoredEvent, pin: Mapping[str, Any]) -> Outcome:
        if self._directory is None or self._reach is None:
            return Retryable("team_server_routing_unset")
        # The directory's verification, read under the delivery's lock
        # without I/O: only one still fresh counts.
        current = self._directory.cached(event.team_id)
        if current is None:
            return Retryable("route_unverified")
        if _route_of(current, self._directory) != dict(pin):
            # Never re-signed for the new route: it stalls for reconciliation.
            return Retryable("route_changed")

        def sign(target: str) -> dict[str, str]:
            return _signed_headers(
                target=target, app_id=self._app_id, key=self._key, team_id=event.team_id,
                body=event.payload,
            )

        try:
            answer = await self._reach.post(
                current, _EMIT_PATH, body=event.payload, sign=sign, max_bytes=1 << 16,
                timeout=self._timeout,
            )
        except TeamServerRefused:
            return Retryable("team_server_not_allowed")
        except TeamServerUnreachable:
            return Retryable("team_server_unreachable")
        return _classified(answer.status, answer.body)


def _classified(status: int, body: bytes) -> Outcome:
    if 200 <= status < 300:
        return Acked("delivered", receipt=body or None)
    if status == 429 or status >= 500:
        return Retryable(f"http_{status}")
    return Permanent(f"http_{status}")


def _signed_headers(
    *, target: str, app_id: str, key: AppKey, team_id: str, body: bytes
) -> dict[str, str]:
    credential = sign_app_emit_credential(
        private_key=bytes(key.signing_key),
        method="POST",
        target=target,
        team_id=team_id,
        app_id=app_id,
        key_id=key.kid,
        body=body,
        timestamp=_utc_timestamp(),
    )
    return {**credential.headers, "Content-Type": "application/json"}


def _route_of(server: TeamServer, directory: TeamServerDirectory) -> dict[str, Any]:
    """The route an event is pinned to: the issuer and the team's verified
    record, as the directory verified it."""
    return {
        "v": _ROUTE_VERSION,
        "mode": "team-server",
        "registry": directory.registry_origin,
        "team_id": server.team_id,
        "team_did_key": server.team_did_key,
        "server_url": server.server_url,
    }


def _blocked(reason: str) -> dict[str, Any]:
    return {"v": _ROUTE_VERSION, "mode": "blocked", "reason": reason}


def _target_for(event: StoredEvent, directory: TeamServerDirectory | None) -> Target | None:
    """The event's target, from its stored route alone: no I/O."""
    if "route" not in event.producer:
        # Enqueued by a fixed-origin writer.
        return _TARGET
    route = event.producer["route"]
    if not isinstance(route, Mapping) or route.get("v") != _ROUTE_VERSION:
        return Target(_REFUSED_TARGET, {"reason": "route_malformed"})
    if route.get("mode") == "blocked":
        return Target(_BLOCKED_TARGET, {"reason": str(route.get("reason", "route_blocked"))})
    if (
        route.get("mode") != "team-server"
        or set(route) != {"v", "mode", *_ROUTE_FIELDS}
        or not all(isinstance(route[name], str) and route[name] for name in _ROUTE_FIELDS)
    ):
        return Target(_REFUSED_TARGET, {"reason": "route_malformed"})
    if route["team_id"] != event.team_id:
        return Target(_REFUSED_TARGET, {"reason": "route_other_team"})
    if directory is not None and route["registry"] != directory.registry_origin:
        return Target(_REFUSED_TARGET, {"reason": "route_other_registry"})
    return Target(_TEAM_SERVER_TARGET, dict(route))


class DrainOptions(TypedDict):
    channel: str
    resolver: Resolver
    transport: Transport
    policy: RetryPolicy
    before_pass: NotRequired[Callable[[], Awaitable[None]]]


class AppEvents:
    """The app's app-event emits. ``key`` is None when the app emits nothing."""

    def __init__(
        self,
        *,
        app_id: str,
        origin: str | None,
        key: AppKey | None,
        policy: RetryPolicy,
        routing: str = "fixed",
        directory: TeamServerDirectory | None = None,
        reach: TeamServerReach | None = None,
        timeout: float = 3.0,
    ) -> None:
        self.app_id = app_id
        self.origin = origin
        self.key = key
        self.policy = policy
        self.routing = routing
        self._directory = directory
        self._reach = reach
        self._timeout = timeout

    @classmethod
    def from_settings(
        cls,
        settings: NaappSettings,
        manifest: Manifest,
        *,
        directory: TeamServerDirectory | None = None,
        reach: TeamServerReach | None = None,
    ) -> AppEvents:
        """The app's emits as configured, or an error that stops the app starting."""
        prefix = settings.model_config.get("env_prefix", "")
        policy = RetryPolicy(
            stalled_after=timedelta(seconds=settings.app_events_stalled_after_seconds)
        )
        origin = settings.app_events_origin
        if origin is not None:
            try:
                operator_base_url(origin)
            except EgressRefused:
                raise ValueError(
                    f"{prefix}APP_EVENTS_ORIGIN must be an https base URL, or an http one on "
                    "127.0.0.1, [::1] or localhost, with no query, fragment or userinfo"
                ) from None
        if settings.app_events_routing == "team-server":
            if directory is None or reach is None:
                raise ValueError("team-server app-event routing needs the team-server directory")
            return cls(
                app_id=settings.app_id, origin=origin,
                key=load_app_key(settings, manifest, APP_EVENT), policy=policy,
                routing="team-server", directory=directory, reach=reach,
                timeout=settings.app_emit_timeout_seconds,
            )
        if origin is None:
            if settings.app_emit_kid is not None or settings.app_emit_key_seed_hex is not None:
                raise AppKeyError(
                    f"an app-event key is configured without {prefix}APP_EVENTS_ORIGIN"
                )
            return cls(app_id=settings.app_id, origin=None, key=None, policy=policy)
        key = load_app_key(settings, manifest, APP_EVENT)
        # The directory stays in fixed routing too: events pinned before a
        # switch back keep their routes, and are verified before each send.
        return cls(
            app_id=settings.app_id, origin=origin, key=key, policy=policy,
            directory=directory, reach=reach, timeout=settings.app_emit_timeout_seconds,
        )

    async def prefetch(self, team_id: str) -> bool:
        """Verify the team's route ahead of a transaction that emits for it,
        for a producer whose team the request has not already resolved.
        Whether the route is verified; when it is not, the emit is blocked."""
        if self._directory is None:
            return False
        try:
            await self._directory.resolve(team_id)
        except TeamServerUnavailable as unavailable:
            logger.warning("App-event route for team %s unavailable: %s", team_id, unavailable.code)
            return False
        return True

    async def emit(
        self,
        tx: TransactionManager,
        *,
        team_id: str,
        event_type: str,
        resource_ref: str,
        delivery_intent: str,
        payload: dict[str, Any],
    ) -> UUID | None:
        """Enqueue the event in ``tx`` and return its id, or None when the app
        emits nothing. In team-server routing the event is pinned to the
        route the directory last verified, with no I/O, or blocked."""
        if self.key is None:
            return None
        producer: dict[str, Any] = {}
        if self.routing == "team-server" and self._directory is not None:
            server = self._directory.cached(team_id)
            if server is None:
                logger.warning("App event for team %s blocked: its route is not verified", team_id)
                producer = {"route": _blocked("route_unresolved")}
            else:
                producer = {"route": _route_of(server, self._directory)}
        event_id = mint_event_id()
        await enqueue(
            tx,
            OutboxEvent(
                event_id=event_id,
                team_id=team_id,
                kind=event_type,
                occurred_at=datetime.now(UTC),
                payload=app_event_body(
                    event_type=event_type,
                    resource_ref=resource_ref,
                    delivery_intent=delivery_intent,
                    payload=payload,
                ),
                producer=producer,
                channel=APP_EVENTS_CHANNEL,
            ),
        )
        return event_id

    async def fixed_origin_backlog(self, db: Any) -> int:
        """Events enqueued under the fixed origin that have not yet drained,
        materialized or not: the fixed origin stays set until this is 0."""
        return int(
            await db.fetch_value(
                """
                SELECT count(*) FROM {{tables.outbox_events}} e
                WHERE e.channel = $1 AND NOT (e.producer ? 'route')
                  AND (e.materialized_at IS NULL OR EXISTS (
                        SELECT 1 FROM {{tables.outbox_deliveries}} d
                        WHERE d.event_id = e.event_id AND d.state IN ('pending', 'stalled')))
                """,
                APP_EVENTS_CHANNEL,
            )
        )

    @staticmethod
    async def pinned_backlog(db: Any) -> int:
        """Events pinned to a team's server that have not yet drained,
        materialized or not."""
        return int(
            await db.fetch_value(
                """
                SELECT count(*) FROM {{tables.outbox_events}} e
                WHERE e.channel = $1 AND e.producer -> 'route' ->> 'mode' = 'team-server'
                  AND (e.materialized_at IS NULL OR EXISTS (
                        SELECT 1 FROM {{tables.outbox_deliveries}} d
                        WHERE d.event_id = e.event_id AND d.state IN ('pending', 'stalled')))
                """,
                APP_EVENTS_CHANNEL,
            )
        )

    def drain_options(self, client: httpx.AsyncClient, db: Any = None) -> DrainOptions:
        """The outbox drain arguments that deliver these events through ``client``."""
        if self.key is None:
            raise RuntimeError("this app emits no app events")
        directory = self._directory

        async def resolve(event: StoredEvent) -> Sequence[Target] | None:
            target = _target_for(event, directory)
            if target is _TARGET and self.origin is None:
                # A fixed-origin event waits, unrouted, for its origin.
                return None
            return [target] if target is not None else None

        options = DrainOptions(
            channel=APP_EVENTS_CHANNEL,
            resolver=resolve,
            transport=AppEventTransport(
                origin=self.origin, app_id=self.app_id, key=self.key, client=client,
                directory=directory, reach=self._reach, timeout=self._timeout,
            ),
            policy=self.policy,
        )
        if directory is not None and db is not None:
            # In either routing: pinned events keep their routes.
            options["before_pass"] = lambda: self._refresh_pending(db)
        return options

    async def _refresh_pending(self, db: Any) -> None:
        """Verify again, outside the drain's locks, the routes of the teams
        whose pinned deliveries are due; coalesced, at most one batch."""
        assert self._directory is not None
        rows = await db.fetch_all(
            """
            SELECT DISTINCT e.team_id FROM {{tables.outbox_deliveries}} d
            JOIN {{tables.outbox_events}} e ON e.event_id = d.event_id
            WHERE d.target_id = $1 AND d.state IN ('pending', 'stalled')
              AND d.next_attempt_at <= NOW()
            UNION
            SELECT DISTINCT e.team_id FROM {{tables.outbox_events}} e
            WHERE e.channel = $2 AND e.materialized_at IS NULL
              AND e.producer -> 'route' ->> 'mode' = 'team-server'
            LIMIT $3
            """,
            _TEAM_SERVER_TARGET,
            APP_EVENTS_CHANNEL,
            _REFRESH_BATCH,
        )
        for row in rows:
            try:
                await self._directory.resolve(row["team_id"])
            except TeamServerUnavailable as unavailable:
                logger.warning(
                    "App-event route refresh for team %s failed: %s",
                    row["team_id"],
                    unavailable.code,
                )
