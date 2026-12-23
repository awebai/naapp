"""Approval storage: the interface the primitive needs, and its pgdbm implementation.

Every state change happens under `locked()`, which holds the approval row and
serialises all approvals of the same request digest until the transaction ends.
That makes decision, revocation, admission and outcome compare-and-set.

A caller may pass its own pgdbm transaction. The change then commits or rolls
back with the caller's other writes, such as an audit outbox entry, and the
locks are held until the caller's transaction ends.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any, Protocol

from pgdbm import AsyncDatabaseManager, AsyncMigrationManager
from pgdbm.core import TransactionManager

from aweb_naapp.restore_ledger import Reductions, restorable
from aweb_naapp.runtime.approvals.model import (
    Approval,
    ApprovalState,
    Assurance,
    Candidate,
    DecidedBy,
    DeliveryStatus,
    DispatchOutcome,
    PresentationKind,
)
from aweb_naapp.runtime.links import LinkLifetime

MIGRATIONS = Path(__file__).parent / "migrations"
MIGRATION_MODULE = "aweb_naapp_approvals"

# Restore tombstones (aweb-acyp 5b-1): each recorded at the write, before the
# act's transaction commits, with the state the act moved the row from.
REVOKED = "approvals-revoked"
REJECTED = "approvals-rejected"
CANDIDATE_RETIRED = "approvals-candidate-retired"
# An approval's lifecycle, for the states a restore can bring a row back in.
# revoked_at is the revocation; a consumed approval keeps its state when revoked.
LIFECYCLE: Mapping[str, frozenset[str]] = {
    "pending": frozenset({"approved", "rejected", "revoked"}),
    "approved": frozenset({"consumed", "revoked"}),
}


def revocable_from(from_state: str) -> frozenset[str]:
    """The states a restored approval revoked from ``from_state`` may hold."""
    return restorable(LIFECYCLE, from_state) - {"revoked", "rejected"}


@dataclass(frozen=True)
class StoredRequest:
    request_ref: str
    request_sha256: str
    canonical: bytes
    created_at: datetime


@dataclass(frozen=True)
class ApprovalLink:
    link_id: str
    approval_id: str
    candidate_subject: str
    request_sha256: str
    verifier_sha256: str
    created_at: datetime
    lifetime: LinkLifetime


class LinkAlreadyUsed(Exception):
    """The decision's link was already used or revoked."""


class LockedApproval(Protocol):
    approval: Approval | None
    transaction: TransactionManager

    async def unreconciled_dispatch_exists(self) -> bool: ...

    async def set_decision(
        self,
        state: ApprovalState,
        decided_by: DecidedBy,
        task_answer_ref: str | None,
        link_id: str | None,
        at: datetime,
    ) -> Approval: ...

    async def revoke(self, at: datetime) -> Approval: ...

    async def consume(self, operation_id: str, at: datetime) -> Approval: ...

    async def set_outcome(
        self, outcome: DispatchOutcome, response_status: str | None, at: datetime
    ) -> Approval: ...


class ApprovalStore(Protocol):
    async def create(
        self,
        request: StoredRequest,
        approval: Approval,
        links: Sequence[ApprovalLink],
        tx: TransactionManager,
    ) -> None: ...

    def transaction(
        self, tx: TransactionManager | None
    ) -> AbstractAsyncContextManager[TransactionManager]: ...

    async def get(self, approval_id: str) -> Approval | None: ...

    async def get_in(self, approval_id: str, tx: TransactionManager) -> Approval | None: ...

    async def get_by_request(self, request_ref: str) -> Approval | None: ...

    async def get_by_request_in(
        self, request_ref: str, tx: TransactionManager
    ) -> Approval | None: ...

    async def request_canonical(self, request_ref: str) -> bytes: ...

    async def request_canonical_in(self, request_ref: str, tx: TransactionManager) -> bytes: ...

    async def find_link(self, verifier_sha256: str) -> ApprovalLink | None: ...

    async def find_link_in(
        self, verifier_sha256: str, tx: TransactionManager
    ) -> ApprovalLink | None: ...

    async def set_delivery_status(self, approval_id: str, status: DeliveryStatus) -> None: ...

    def locked(
        self, approval_id: str, tx: TransactionManager | None
    ) -> AbstractAsyncContextManager[LockedApproval]: ...

    async def lock_many(self, approval_ids: Sequence[str], tx: TransactionManager) -> None: ...

    async def lock_requests(
        self, request_digests: Sequence[str], tx: TransactionManager
    ) -> None: ...

    async def revoke_many(
        self, approval_ids: Sequence[str], at: datetime, tx: TransactionManager
    ) -> list[Approval]: ...

    async def retire_candidate(
        self, subject: str, at: datetime, tx: TransactionManager
    ) -> list[Approval]: ...


_APPROVAL_COLUMNS = (
    "approval_id, request_sha256, request_ref, policy_ref, policy_version, requested_by, "
    "decided_scope, decided_subject, authenticator, auth_evidence_ref, "
    "presentation_kind, presentation_ref, task_answer_ref, state, delivery_status, "
    "created_at, expires_at, decided_at, revoked_at, consumed_operation_id, dispatch_outcome, "
    "response_status"
)
_CANDIDATE_COLUMNS = "subject, scope, subject_type, principal_did, retired_at"
_LINK_COLUMNS = (
    "link_id, approval_id, candidate_subject, request_sha256, verifier_sha256, created_at, "
    "expires_at, revoked_at, used_at"
)


def _candidate(row: dict[str, Any]) -> Candidate:
    return Candidate(
        scope=row["scope"],
        subject=row["subject"],
        subject_type=row["subject_type"],
        principal_did=row["principal_did"],
        retired_at=row["retired_at"],
    )


async def _with_candidates(
    conn: AsyncDatabaseManager | TransactionManager, row: dict[str, Any] | None
) -> Approval | None:
    if row is None:
        return None
    rows = await conn.fetch_all(
        f"SELECT {_CANDIDATE_COLUMNS} FROM {{{{tables.approval_candidates}}}} "
        "WHERE approval_id = $1 ORDER BY position",
        row["approval_id"],
    )
    return _approval(row, tuple(_candidate(r) for r in rows))


def _approval(row: dict[str, Any], candidates: tuple[Candidate, ...]) -> Approval:
    decided_by = None
    if row["decided_subject"] is not None:
        decided_by = DecidedBy(
            scope=row["decided_scope"],
            subject=row["decided_subject"],
            assurance=Assurance(row["authenticator"]),
            evidence_ref=row["auth_evidence_ref"],
        )
    return Approval(
        approval_id=row["approval_id"],
        request_sha256=row["request_sha256"],
        request_ref=row["request_ref"],
        policy_ref=row["policy_ref"],
        policy_version=row["policy_version"],
        requested_by=row["requested_by"],
        candidates=candidates,
        decided_by=decided_by,
        presentation_kind=PresentationKind(row["presentation_kind"]),
        presentation_ref=row["presentation_ref"],
        task_answer_ref=row["task_answer_ref"],
        state=ApprovalState(row["state"]),
        delivery_status=DeliveryStatus(row["delivery_status"]),
        created_at=row["created_at"],
        expires_at=row["expires_at"],
        decided_at=row["decided_at"],
        revoked_at=row["revoked_at"],
        consumed_operation_id=row["consumed_operation_id"],
        dispatch_outcome=DispatchOutcome(row["dispatch_outcome"])
        if row["dispatch_outcome"]
        else None,
        response_status=row["response_status"],
    )


def _link(row: dict[str, Any] | None) -> ApprovalLink | None:
    if row is None:
        return None
    return ApprovalLink(
        link_id=row["link_id"],
        approval_id=row["approval_id"],
        candidate_subject=row["candidate_subject"],
        request_sha256=row["request_sha256"],
        verifier_sha256=row["verifier_sha256"],
        created_at=row["created_at"],
        lifetime=LinkLifetime(
            expires_at=row["expires_at"], revoked_at=row["revoked_at"], used_at=row["used_at"]
        ),
    )


async def _revoke_links(tx: TransactionManager, approval_ids: list[str], at: datetime) -> None:
    await tx.execute(
        "UPDATE {{tables.approval_links}} SET revoked_at = $2 "
        "WHERE approval_id = ANY($1::text[]) AND revoked_at IS NULL",
        approval_ids,
        at,
    )


class _PgLockedApproval:
    def __init__(
        self,
        tx: TransactionManager,
        approval: Approval | None,
        reductions: Reductions,
        schema: str,
    ) -> None:
        self.transaction = tx
        self.approval = approval
        self._reductions = reductions
        self._schema = schema

    async def _update(self, assignments: str, *args: Any) -> Approval:
        assert self.approval is not None
        row = await self.transaction.fetch_one(
            f"UPDATE {{{{tables.approvals}}}} SET {assignments} "
            f"WHERE approval_id = $1 RETURNING {_APPROVAL_COLUMNS}",
            self.approval.approval_id,
            *args,
        )
        self.approval = await _with_candidates(self.transaction, row)
        assert self.approval is not None
        return self.approval

    async def unreconciled_dispatch_exists(self) -> bool:
        assert self.approval is not None
        return bool(
            await self.transaction.fetch_value(
                "SELECT EXISTS (SELECT 1 FROM {{tables.approvals}} "
                "WHERE request_sha256 = $1 AND approval_id <> $2 "
                "AND dispatch_outcome IN ('dispatching', 'outcome_unknown'))",
                self.approval.request_sha256,
                self.approval.approval_id,
            )
        )

    async def set_decision(
        self,
        state: ApprovalState,
        decided_by: DecidedBy,
        task_answer_ref: str | None,
        link_id: str | None,
        at: datetime,
    ) -> Approval:
        """Record the one decision, use the decider's link, and revoke every
        other candidate's link."""
        if state is ApprovalState.REJECTED:
            assert self.approval is not None
            await self._reductions.record(
                self.transaction,
                REJECTED,
                {"approval_id": self.approval.approval_id, "schema": self._schema},
                {
                    "decided_scope": decided_by.scope,
                    "decided_subject": decided_by.subject,
                    "authenticator": decided_by.assurance.value,
                    "auth_evidence_ref": decided_by.evidence_ref,
                },
                from_state=self.approval.state.value,
            )
        approval = await self._update(
            "state = $2, decided_scope = $3, decided_subject = $4, authenticator = $5, "
            "auth_evidence_ref = $6, task_answer_ref = $7, decided_at = $8",
            state.value,
            decided_by.scope,
            decided_by.subject,
            decided_by.assurance.value,
            decided_by.evidence_ref,
            task_answer_ref,
            at,
        )
        if link_id is not None:
            used = await self.transaction.fetch_value(
                "UPDATE {{tables.approval_links}} SET used_at = $2 "
                "WHERE link_id = $1 AND approval_id = $3 AND used_at IS NULL "
                "AND revoked_at IS NULL RETURNING link_id",
                link_id,
                at,
                approval.approval_id,
            )
            if used is None:
                raise LinkAlreadyUsed(link_id)
        await _revoke_links(self.transaction, [approval.approval_id], at)
        return approval

    async def revoke(self, at: datetime) -> Approval:
        assert self.approval is not None
        await self._reductions.record(
            self.transaction,
            REVOKED,
            {"approval_id": self.approval.approval_id, "schema": self._schema},
            {},
            from_state=self.approval.state.value,
        )
        approval = await self._update(
            "state = CASE WHEN state = 'consumed' THEN state ELSE 'revoked' END, revoked_at = $2",
            at,
        )
        await _revoke_links(self.transaction, [approval.approval_id], at)
        return approval

    async def consume(self, operation_id: str, at: datetime) -> Approval:
        return await self._update(
            "state = 'consumed', consumed_operation_id = $2, consumed_at = $3, "
            "dispatch_outcome = 'dispatching', outcome_at = $3",
            operation_id,
            at,
        )

    async def set_outcome(
        self, outcome: DispatchOutcome, response_status: str | None, at: datetime
    ) -> Approval:
        return await self._update(
            "dispatch_outcome = $2, response_status = $3, outcome_at = $4",
            outcome.value,
            response_status,
            at,
        )


class PgApprovalStore:
    """Approval storage in the app's own pgdbm database and schema.

    A caller transaction must be on the same database; the store renders its own
    table names on that transaction's connection.
    """

    def __init__(self, db: AsyncDatabaseManager, *, reductions: Reductions) -> None:
        """``reductions`` is the app's restore ledger, or NO_RESTORE_LEDGER for
        an app that keeps none. A ledger must reduce this store's database."""
        try:
            content = reductions.content
        except AttributeError:
            content = None
        if content is not None and _dsn(content) != _dsn(db):
            raise ValueError("the restore ledger must reduce this store's content database")
        self.db = db
        self._reductions = reductions
        self._schema = db.schema or "public"
        # Each is a pure reduction (it replaces nothing): its unconfirmed
        # reducer is the reducer.
        reductions.bind(MIGRATION_MODULE, db)
        for kind, function in (
            (REVOKED, _reduce_revoked),
            (REJECTED, _reduce_rejected),
            (CANDIDATE_RETIRED, _reduce_candidate_retired),
        ):
            reduce = partial(function, reductions)
            reductions.register(kind, reduce, unconfirmed=reduce)

    async def migrate(self) -> None:
        await AsyncMigrationManager(
            self.db, migrations_path=str(MIGRATIONS), module_name=MIGRATION_MODULE
        ).apply_pending_migrations()

    @asynccontextmanager
    async def transaction(self, tx: TransactionManager | None) -> AsyncIterator[TransactionManager]:
        if tx is None:
            async with self.db.transaction() as own:
                yield own
        else:
            async with TransactionManager(tx.connection, self.db).transaction() as nested:
                yield nested

    async def create(
        self,
        request: StoredRequest,
        approval: Approval,
        links: Sequence[ApprovalLink],
        tx: TransactionManager,
    ) -> None:
        await tx.execute(
            "INSERT INTO {{tables.approval_requests}} "
            "(request_ref, request_sha256, canonical, created_at) VALUES ($1, $2, $3, $4)",
            request.request_ref,
            request.request_sha256,
            request.canonical,
            request.created_at,
        )
        await tx.execute(
            f"INSERT INTO {{{{tables.approvals}}}} ({_APPROVAL_COLUMNS}) VALUES "
            "($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, "
            "$17, $18, $19, $20, $21, $22)",
            approval.approval_id,
            approval.request_sha256,
            approval.request_ref,
            approval.policy_ref,
            approval.policy_version,
            approval.requested_by,
            None,
            None,
            None,
            None,
            approval.presentation_kind.value,
            approval.presentation_ref,
            approval.task_answer_ref,
            approval.state.value,
            approval.delivery_status.value,
            approval.created_at,
            approval.expires_at,
            approval.decided_at,
            approval.revoked_at,
            approval.consumed_operation_id,
            approval.dispatch_outcome.value if approval.dispatch_outcome else None,
            approval.response_status,
        )
        for position, candidate in enumerate(approval.candidates):
            await tx.execute(
                "INSERT INTO {{tables.approval_candidates}} "
                "(approval_id, subject, scope, subject_type, principal_did, position) "
                "VALUES ($1, $2, $3, $4, $5, $6)",
                approval.approval_id,
                candidate.subject,
                candidate.scope,
                candidate.subject_type,
                candidate.principal_did,
                position,
            )
        for link in links:
            await tx.execute(
                f"INSERT INTO {{{{tables.approval_links}}}} ({_LINK_COLUMNS}) "
                "VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                link.link_id,
                link.approval_id,
                link.candidate_subject,
                link.request_sha256,
                link.verifier_sha256,
                link.created_at,
                link.lifetime.expires_at,
                link.lifetime.revoked_at,
                link.lifetime.used_at,
            )

    async def get(self, approval_id: str) -> Approval | None:
        return await _with_candidates(
            self.db,
            await self.db.fetch_one(
                f"SELECT {_APPROVAL_COLUMNS} FROM {{{{tables.approvals}}}} WHERE approval_id = $1",
                approval_id,
            ),
        )

    async def get_by_request(self, request_ref: str) -> Approval | None:
        return await _with_candidates(
            self.db,
            await self.db.fetch_one(
                f"SELECT {_APPROVAL_COLUMNS} FROM {{{{tables.approvals}}}} WHERE request_ref = $1",
                request_ref,
            ),
        )

    async def get_in(self, approval_id: str, tx: TransactionManager) -> Approval | None:
        """Read on the supplied connection without a savepoint or lock request."""
        t = TransactionManager(tx.connection, self.db)
        return await _with_candidates(
            t,
            await t.fetch_one(
                f"SELECT {_APPROVAL_COLUMNS} FROM {{{{tables.approvals}}}} WHERE approval_id=$1",
                approval_id,
            ),
        )

    async def get_by_request_in(self, request_ref: str, tx: TransactionManager) -> Approval | None:
        """Request association on the supplied connection, without another checkout."""
        t = TransactionManager(tx.connection, self.db)
        return await _with_candidates(
            t,
            await t.fetch_one(
                f"SELECT {_APPROVAL_COLUMNS} FROM {{{{tables.approvals}}}} WHERE request_ref=$1",
                request_ref,
            ),
        )

    async def lock_requests(self, request_digests: Sequence[str], tx: TransactionManager) -> None:
        """After the complete B2 row union, lock request digests in fixed order."""
        for digest in sorted(set(request_digests)):
            await tx.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                f"{MIGRATION_MODULE}:{digest}",
            )

    async def request_canonical(self, request_ref: str) -> bytes:
        return await self.db.fetch_value(
            "SELECT canonical FROM {{tables.approval_requests}} WHERE request_ref = $1",
            request_ref,
        )

    async def request_canonical_in(self, request_ref: str, tx: TransactionManager) -> bytes:
        t = TransactionManager(tx.connection, self.db)
        return await t.fetch_value(
            "SELECT canonical FROM {{tables.approval_requests}} WHERE request_ref = $1",
            request_ref,
        )

    async def find_link(self, verifier_sha256: str) -> ApprovalLink | None:
        return _link(
            await self.db.fetch_one(
                f"SELECT {_LINK_COLUMNS} FROM {{{{tables.approval_links}}}} "
                "WHERE verifier_sha256 = $1",
                verifier_sha256,
            )
        )

    async def find_link_in(
        self, verifier_sha256: str, tx: TransactionManager
    ) -> ApprovalLink | None:
        t = TransactionManager(tx.connection, self.db)
        return _link(
            await t.fetch_one(
                f"SELECT {_LINK_COLUMNS} FROM {{{{tables.approval_links}}}} "
                "WHERE verifier_sha256 = $1",
                verifier_sha256,
            )
        )

    async def set_delivery_status(self, approval_id: str, status: DeliveryStatus) -> None:
        await self.db.execute(
            "UPDATE {{tables.approvals}} SET delivery_status = $2 WHERE approval_id = $1",
            approval_id,
            status.value,
        )

    @asynccontextmanager
    async def locked(
        self, approval_id: str, tx: TransactionManager | None
    ) -> AsyncIterator[LockedApproval]:
        async with self.transaction(tx) as t:
            approval = await _with_candidates(
                t,
                await t.fetch_one(
                    f"SELECT {_APPROVAL_COLUMNS} FROM {{{{tables.approvals}}}} "
                    "WHERE approval_id = $1 FOR UPDATE",
                    approval_id,
                ),
            )
            if approval is not None:
                await t.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
                    f"{MIGRATION_MODULE}:{approval.request_sha256}",
                )
            yield _PgLockedApproval(t, approval, self._reductions, self._schema)

    async def lock_many(self, approval_ids: Sequence[str], tx: TransactionManager) -> None:
        """Hold existing approval rows in ID order until the caller's transaction ends."""
        await tx.fetch_all(
            "SELECT approval_id FROM {{tables.approvals}} "
            "WHERE approval_id = ANY($1::text[]) ORDER BY approval_id FOR UPDATE",
            list(approval_ids),
        )

    async def revoke_many(
        self, approval_ids: Sequence[str], at: datetime, tx: TransactionManager
    ) -> list[Approval]:
        """Revoke those of the given approvals that are still pending or approved,
        and stop the transport retry of those consumed but never sent."""
        await self.lock_many(approval_ids, tx)
        return await self._revoke_live(tx, "approval_id = ANY($1::text[])", list(approval_ids), at)

    async def retire_candidate(
        self, subject: str, at: datetime, tx: TransactionManager
    ) -> list[Approval]:
        """A retired approver stops being a candidate of every approval still
        pending, and loses their link to it; the approvals they decided and
        that are not yet dispatched are revoked. Returns those revoked."""
        # Lock every approval this touches first, in a fixed order, so that a
        # decision on any of them serialises with the retirement.
        await tx.fetch_all(
            "SELECT a.approval_id FROM {{tables.approvals}} a "
            "WHERE a.decided_subject = $1 OR (a.state = 'pending' AND EXISTS ("
            "SELECT 1 FROM {{tables.approval_candidates}} c "
            "WHERE c.approval_id = a.approval_id AND c.subject = $1)) "
            "ORDER BY a.approval_id FOR UPDATE",
            subject,
        )
        retired = await tx.fetch_all(
            "UPDATE {{tables.approval_candidates}} c SET retired_at = $2 "
            "FROM {{tables.approvals}} a "
            "WHERE c.subject = $1 AND c.retired_at IS NULL AND a.approval_id = c.approval_id "
            "AND a.state = 'pending' AND a.revoked_at IS NULL RETURNING c.approval_id",
            subject,
            at,
        )
        for row in retired:
            await self._reductions.record(
                tx,
                CANDIDATE_RETIRED,
                {"approval_id": row["approval_id"], "subject": subject, "schema": self._schema},
                {},
                from_state="candidate",
            )
        await tx.execute(
            "UPDATE {{tables.approval_links}} SET revoked_at = $3 "
            "WHERE approval_id = ANY($1::text[]) AND candidate_subject = $2 AND revoked_at IS NULL",
            [row["approval_id"] for row in retired],
            subject,
            at,
        )
        return await self._revoke_live(tx, "decided_subject = $1", subject, at)

    async def _revoke_live(
        self, tx: TransactionManager, selection: str, argument: Any, at: datetime
    ) -> list[Approval]:
        live = await tx.fetch_all(
            f"SELECT approval_id, state FROM {{{{tables.approvals}}}} "
            f"WHERE {selection} AND revoked_at IS NULL "
            "AND (state IN ('pending', 'approved') "
            "OR (state = 'consumed' AND dispatch_outcome = 'not_sent')) "
            "ORDER BY approval_id FOR UPDATE",
            argument,
        )
        for row in live:
            await self._reductions.record(
                tx,
                REVOKED,
                {"approval_id": row["approval_id"], "schema": self._schema},
                {},
                from_state=row["state"],
            )
        rows = await tx.fetch_all(
            f"UPDATE {{{{tables.approvals}}}} SET revoked_at = $2, "
            "state = CASE WHEN state = 'consumed' THEN state ELSE 'revoked' END "
            "WHERE approval_id = ANY($1::text[]) "
            f"RETURNING {_APPROVAL_COLUMNS}",
            [row["approval_id"] for row in live],
            at,
        )
        revoked = [a for a in [await _with_candidates(tx, row) for row in rows] if a is not None]
        await _revoke_links(tx, [a.approval_id for a in revoked], at)
        return revoked


# Reducers, applied to a restored content database before it serves. Each
# renders with the store's own manager on the reapply transaction's connection
# and moves a row only from a state the act's recorded from-state could have
# been restored to.


async def _run(db: AsyncDatabaseManager, tx: TransactionManager, query: str, *args: Any) -> None:
    await tx.connection.execute(db.prepare_query(query), *args)


async def _revoke_links_of(db: AsyncDatabaseManager, tx: TransactionManager, approval_id: str) -> None:
    await _run(
        db,
        tx,
        "UPDATE {{tables.approval_links}} SET revoked_at = clock_timestamp() "
        "WHERE approval_id = $1 AND revoked_at IS NULL",
        approval_id,
    )


async def _reduce_revoked(
    reductions: Reductions,
    tx: TransactionManager,
    key: Mapping[str, Any],
    record: Mapping[str, Any],
) -> None:
    db = reductions.manager(MIGRATION_MODULE, key["schema"])
    states = revocable_from(record["from_state"])
    await _run(
        db,
        tx,
        "UPDATE {{tables.approvals}} SET revoked_at = clock_timestamp(), "
        "state = CASE WHEN state = 'consumed' THEN state ELSE 'revoked' END "
        "WHERE approval_id = $1 AND revoked_at IS NULL AND state = ANY($2::text[]) "
        "AND (state <> 'consumed' OR dispatch_outcome = 'not_sent')",
        key["approval_id"],
        sorted(states),
    )
    await _revoke_links_of(db, tx, key["approval_id"])


async def _reduce_rejected(
    reductions: Reductions,
    tx: TransactionManager,
    key: Mapping[str, Any],
    record: Mapping[str, Any],
) -> None:
    db = reductions.manager(MIGRATION_MODULE, key["schema"])
    # Pending is an approval's first state: only a pending row can be rejected.
    await _run(
        db,
        tx,
        "UPDATE {{tables.approvals}} SET state = 'rejected', decided_at = clock_timestamp(), "
        "decided_scope = $2, decided_subject = $3, authenticator = $4, auth_evidence_ref = $5 "
        "WHERE approval_id = $1 AND state = 'pending' AND revoked_at IS NULL",
        key["approval_id"],
        record["decided_scope"],
        record["decided_subject"],
        record["authenticator"],
        record["auth_evidence_ref"],
    )
    await _revoke_links_of(db, tx, key["approval_id"])


async def _reduce_candidate_retired(
    reductions: Reductions,
    tx: TransactionManager,
    key: Mapping[str, Any],
    record: Mapping[str, Any],
) -> None:
    db = reductions.manager(MIGRATION_MODULE, key["schema"])
    await _run(
        db,
        tx,
        "UPDATE {{tables.approval_candidates}} c SET retired_at = clock_timestamp() "
        "FROM {{tables.approvals}} a "
        "WHERE c.approval_id = $1 AND c.subject = $2 AND c.retired_at IS NULL "
        "AND a.approval_id = c.approval_id AND a.state = 'pending' AND a.revoked_at IS NULL",
        key["approval_id"],
        key["subject"],
    )
    await _run(
        db,
        tx,
        "UPDATE {{tables.approval_links}} SET revoked_at = clock_timestamp() "
        "WHERE approval_id = $1 AND candidate_subject = $2 AND revoked_at IS NULL",
        key["approval_id"],
        key["subject"],
    )


def _dsn(db: AsyncDatabaseManager) -> str | None:
    return db.config.get_dsn() if db.config is not None else None
