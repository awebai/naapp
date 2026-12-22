"""Storage of the one automatic repeat's sealed request (design/secrets.md §11.4).

BrokerInput keeps no raw request. The single exception is an operation whose
frozen terms carry ``outcome_unknown_retry``: its canonical request is sealed
at admission, because the repeat is automatic and no resubmission supplies
the inputs again. The sealed row lives only while a repeat can still follow
and is deleted, never updated, at the first of:

- the original ends in any state but ``outcome_unknown`` (it completed, was
  refused, closed, not sent, or was settled, by the owner or by its repeat);
- its repeat ends, whatever the outcome;
- the repeat became impossible (a final refusal before it was claimed);
- the ceiling: past it, no automatic repeat is attempted.

The plaintext is opened only by the repeat worker, inside its pre-checks,
and never logged, recorded or hooked.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any
from uuid import UUID

from aweb_naapp.dispatch import State, Transition
from pgdbm.core import TransactionManager

from aweb_secrets.custody.sealing import SealedValue

# The canonical request of an opted-in operation, sealed, is at most this
# long; a longer one is refused at admission (params_invalid).
MAX_REPEAT_REQUEST_BYTES = 16 * 1024

# States in which an original may still be repeated later.
_KEEP = frozenset(
    {
        State.RECEIVED,
        State.AWAITING_APPROVAL,
        State.ADMITTED,
        State.DISPATCHING,
        State.OUTCOME_UNKNOWN,
    }
)
# A continuation's states before its outcome.
_RUNNING = frozenset({State.RECEIVED, State.ADMITTED, State.DISPATCHING})


def retry_terms(after: Any) -> dict[str, Any] | None:
    """The frozen operation's opt-in terms, or None for manual settlement only."""
    terms = after.get("outcome_unknown_retry")
    return dict(terms) if terms else None


async def store(
    tx: TransactionManager,
    dispatch_id: UUID,
    *,
    team_did_key: str,
    delay_s: int,
    sealed: SealedValue,
) -> None:
    await tx.execute(
        "INSERT INTO {{tables.broker_repeat_requests}}"
        " (dispatch_id,team_did_key,delay_s,key_id,wrapped_key,nonce,ciphertext)"
        " VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (dispatch_id) DO NOTHING",
        dispatch_id,
        team_did_key,
        delay_s,
        sealed.key_id,
        sealed.wrapped_key,
        sealed.nonce,
        sealed.ciphertext,
    )


def sealed_value(row: Any) -> SealedValue:
    return SealedValue(
        row["key_id"], bytes(row["wrapped_key"]), bytes(row["nonce"]), bytes(row["ciphertext"])
    )


async def erase(tx: TransactionManager, dispatch_id: UUID) -> None:
    await tx.execute(
        "DELETE FROM {{tables.broker_repeat_requests}} WHERE dispatch_id=$1", dispatch_id
    )


async def original_of(tx: TransactionManager, dispatch_id: UUID) -> UUID | None:
    """The original a continuation repeats; None for an original."""
    return await tx.fetch_value(
        "SELECT original_dispatch_id FROM {{tables.broker_continuations}} WHERE dispatch_id=$1",
        dispatch_id,
    )


async def erase_after(tx: TransactionManager, event: Transition) -> None:
    """In every broker transition's transaction: erase once no repeat can follow."""
    original = await original_of(tx, event.dispatch_id)
    if original is not None:
        if event.to_state not in _RUNNING:
            await erase(tx, original)
    elif event.to_state not in _KEEP:
        await erase(tx, event.dispatch_id)


async def erase_expired(tx: TransactionManager, *, ceiling: timedelta) -> int:
    """Past the ceiling no automatic repeat is attempted, so the request goes.

    The request is sealed in the transaction that commits the original's
    dispatch, so the ceiling runs from the moment it was sent.
    """
    erased = await tx.fetch_all(
        "DELETE FROM {{tables.broker_repeat_requests}}"
        " WHERE sealed_at + $1 <= clock_timestamp() RETURNING dispatch_id",
        ceiling,
    )
    return len(erased)
