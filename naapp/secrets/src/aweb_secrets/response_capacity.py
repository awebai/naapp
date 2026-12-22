"""Non-blocking byte reservations for the production broker's response lifetime."""

from __future__ import annotations

from asyncio import Future
from collections.abc import Iterator
from contextlib import contextmanager
from threading import Lock
from typing import Any

from aweb_secrets.response_limits import MAX_RESPONSE_BYTES

DEFAULT_RESPONSE_BUDGET_BYTES = 256 * 1024 * 1024
# One team's share of the process budget: the transport's response ceiling, so
# any one team can always reserve a permitted response but never the rest.
DEFAULT_TEAM_RESPONSE_BUDGET_BYTES = MAX_RESPONSE_BYTES


class ResponseCapacityUnavailable(Exception):
    """No upstream request may follow a failed reservation."""


class ResponseReservation:
    """Charge until both the dispatch scope and its response worker release."""

    def __init__(self, budget: ResponseBudget, team_id: str) -> None:
        self._budget = budget
        self._team_id = team_id
        self._charged = 0
        self._worker: Future[Any] | None = None

    def charge(self, maximum: int) -> None:
        if self._charged or type(maximum) is not int or maximum <= 0:
            raise ValueError("reserve a positive response bound exactly once")
        self._budget._charge(self._team_id, maximum)
        self._charged = maximum

    def retain_until(self, worker: Future[Any]) -> None:
        assert self._charged and self._worker is None
        self._worker = worker

    def _release(self) -> None:
        worker, self._worker = self._worker, None
        if worker is not None and not worker.done():
            worker.add_done_callback(self._refund)
        else:
            self._refund()

    def _refund(self, _worker: Future[Any] | None = None) -> None:
        if self._charged:
            self._budget._refund(self._team_id, self._charged)
            self._charged = 0


class ResponseBudget:
    """The process budget, of which one team holds at most ``team_maximum``."""

    def __init__(
        self, maximum: int, team_maximum: int = DEFAULT_TEAM_RESPONSE_BUDGET_BYTES
    ) -> None:
        for value in (maximum, team_maximum):
            if type(value) is not int or value <= 0:
                raise ValueError("the broker response budget must be positive whole bytes")
        self._available = maximum
        self._team_maximum = team_maximum
        # Only teams holding a reservation have an entry.
        self._team_charged: dict[str, int] = {}
        self._lock = Lock()

    def _charge(self, team_id: str, maximum: int) -> None:
        # Never wait for capacity or the counter lock under DB authority locks.
        if not self._lock.acquire(blocking=False):
            raise ResponseCapacityUnavailable()
        try:
            charged = self._team_charged.get(team_id, 0)
            if maximum > self._available or charged + maximum > self._team_maximum:
                raise ResponseCapacityUnavailable()
            self._available -= maximum
            self._team_charged[team_id] = charged + maximum
        finally:
            self._lock.release()

    def _refund(self, team_id: str, maximum: int) -> None:
        with self._lock:
            self._available += maximum
            remaining = self._team_charged[team_id] - maximum
            if remaining:
                self._team_charged[team_id] = remaining
            else:
                del self._team_charged[team_id]

    @contextmanager
    def reservation(self, team_id: str) -> Iterator[ResponseReservation]:
        reservation = ResponseReservation(self, team_id)
        try:
            yield reservation
        finally:
            reservation._release()
