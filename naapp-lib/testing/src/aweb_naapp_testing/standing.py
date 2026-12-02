"""Member standing before the cutover, for the compositions tests build
without a runtime: a write has no standing to re-decide.

A runtime's ``standing_guard`` is the same before its cutover; past it, it
re-decides the request's admitted standing (see
:meth:`aweb_naapp.runtime.app.NaappRuntime.standing_guard`).
"""

from __future__ import annotations

from collections.abc import Callable

from fastapi import Request


def no_standing_decision() -> None:
    """A write's standing decision before the cutover: there is none."""


def no_standing_guard(request: Request) -> Callable[[], None]:
    """Every request's standing decision before the cutover."""
    return no_standing_decision
