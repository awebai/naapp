"""The sealed request of an operation that opted in to the one automatic repeat.

The repeat (design/secrets.md §11.4) must send the original effect, and the
broker keeps no raw request otherwise. This seals the canonical request bytes
under their own context, so they can never be opened as a secret version.
Provider work runs outside transactions, as for run pins; SQL storage and
erasure belong to broker_repeat and the caller's transaction.
"""

from __future__ import annotations

import asyncio
from uuid import UUID

from .sealing import KeyProvider, Plaintext, SealContext, SealedValue, seal, unseal


def request_context(installation_id: str, team_id: str, dispatch_id: UUID) -> SealContext:
    return SealContext(installation_id, team_id, f"broker_repeat_request:{dispatch_id}", 1)


class RepeatRequests:
    """Native sealing capability composed only into the broker service."""

    def __init__(self, provider: KeyProvider) -> None:
        self._provider = provider

    async def seal(
        self, installation_id: str, team_id: str, dispatch_id: UUID, request: bytes
    ) -> SealedValue:
        return await asyncio.to_thread(
            seal, self._provider, request_context(installation_id, team_id, dispatch_id), request
        )

    async def open(
        self, installation_id: str, team_id: str, dispatch_id: UUID, sealed: SealedValue
    ) -> Plaintext:
        return await asyncio.to_thread(
            unseal, self._provider, request_context(installation_id, team_id, dispatch_id), sealed
        )
