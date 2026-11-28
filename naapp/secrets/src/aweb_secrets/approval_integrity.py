"""Authenticated binding of a passkey approval to its effect."""

from __future__ import annotations

import hashlib
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC

from aweb_naapp.runtime.approvals import Approval, ApprovalState, Assurance
from aweb_naapp.runtime.installation import AdmittedInstallation
from aweb_naapp.runtime.passkeys import PasskeyProofUnavailable, Passkeys, RetainedPasskeyProof
from pgdbm.core import TransactionManager

from aweb_secrets.authority_integrity import AuthorityEvidenceInvalid, AuthorityRecords
from aweb_secrets.revisions import config_revision

ApprovalDecisionCheck = Callable[[TransactionManager, Approval], Awaitable[None]]


def approval_effect_body(
    approval: Approval, *, dispatch_id: str, prepared_sha256: str, slot: int | None = None
) -> dict[str, object]:
    """Bind B2's frozen request to the submitted broker input or run plan."""
    return {
        "request_sha256": approval.request_sha256,
        "dispatch_id": dispatch_id,
        "prepared_sha256": prepared_sha256,
        "slot": slot,
    }


async def _publish_current(
    tx: TransactionManager,
    authority: AuthorityRecords,
    approval: Approval,
    kind: str,
    body: Mapping[str, object],
) -> None:
    scope = authority.scope
    revision = await config_revision(tx, scope.installation_id, team_id=scope.team_id)
    if revision == 0:
        raise AuthorityEvidenceInvalid()
    await authority.publish(tx, kind, (approval.approval_id,), body, revision=revision)


async def publish_approval_effect(
    tx: TransactionManager,
    authority: AuthorityRecords,
    approval: Approval,
    *,
    dispatch_id: str,
    prepared_sha256: str,
    slot: int | None = None,
) -> None:
    """Authenticate the effect selected at mint, before the approval is delivered."""
    await _publish_current(
        tx,
        authority,
        approval,
        "approval_effect",
        approval_effect_body(
            approval, dispatch_id=dispatch_id, prepared_sha256=prepared_sha256, slot=slot
        ),
    )


def approval_decision_body(
    installation: AdmittedInstallation, approval: Approval, proof: RetainedPasskeyProof
) -> dict[str, object]:
    """Match an approving assertion to the decision fields used for an effect."""
    decider = approval.decided_by
    if (
        decider is None
        or decider.assurance is not Assurance.PASSKEY
        or approval.state not in (ApprovalState.APPROVED, ApprovalState.CONSUMED)
        or approval.revoked_at is not None
        or approval.decided_at is None
        or approval.decided_at >= approval.expires_at
    ):
        raise AuthorityEvidenceInvalid()

    context, metadata = proof.context, proof.metadata
    if (
        context.get("app_id"),
        context.get("team_id"),
        context.get("installation_id"),
        context.get("generation"),
        context.get("scope"),
    ) != (
        installation.app_id,
        installation.team_id,
        installation.installation_id,
        installation.generation,
        decider.scope,
    ):
        raise AuthorityEvidenceInvalid()
    if (
        metadata.get("purpose"),
        metadata.get("approval_id"),
        metadata.get("request_sha256"),
        metadata.get("policy_ref"),
        metadata.get("policy_version"),
        metadata.get("subject"),
        metadata.get("evidence_ref"),
        metadata.get("task_answer_ref"),
    ) != (
        "approve",
        approval.approval_id,
        approval.request_sha256,
        approval.policy_ref,
        approval.policy_version,
        decider.subject,
        decider.evidence_ref,
        approval.task_answer_ref,
    ):
        raise AuthorityEvidenceInvalid()

    return {
        "approval_id": approval.approval_id,
        "decision": "approve",
        "request_sha256": approval.request_sha256,
        "requested_by": approval.requested_by,
        "policy_ref": approval.policy_ref,
        "policy_version": approval.policy_version,
        "scope": decider.scope,
        "subject": decider.subject,
        "evidence_ref": decider.evidence_ref,
        "credential_id": proof.credential_id.hex(),
        "credential_key_sha256": hashlib.sha256(proof.credential_public_key_cose).hexdigest(),
        "task_answer_ref": approval.task_answer_ref,
        "decided_at": approval.decided_at.astimezone(UTC).isoformat(),
        "expires_at": approval.expires_at.astimezone(UTC).isoformat(),
    }


async def _retained_approval_proof(
    tx: TransactionManager, passkeys: Passkeys, approval: Approval
) -> RetainedPasskeyProof:
    if approval.decided_by is None:
        raise AuthorityEvidenceInvalid()
    try:
        return await passkeys.retained_proof(approval.decided_by.evidence_ref, tx=tx)
    except PasskeyProofUnavailable:
        raise AuthorityEvidenceInvalid() from None


async def require_approval_decision(
    tx: TransactionManager, authority: AuthorityRecords, passkeys: Passkeys, approval: Approval
) -> None:
    proof = await _retained_approval_proof(tx, passkeys, approval)
    body = approval_decision_body(authority.scope, approval, proof)
    await authority.require(tx, "approval_decision", (approval.approval_id,), body)


async def publish_approval_decision(
    tx: TransactionManager, approval: Approval, *, authority: AuthorityRecords, passkeys: Passkeys
) -> None:
    """Publish from a freshly verified B2 decision in its effect transaction."""
    if approval.state is not ApprovalState.APPROVED:
        raise AuthorityEvidenceInvalid()
    proof = await _retained_approval_proof(tx, passkeys, approval)
    scope = authority.scope
    body = approval_decision_body(scope, approval, proof)
    await authority.require(
        tx,
        "passkey_credential",
        (proof.credential_id.hex(),),
        {
            "scope": body["scope"],
            "subject": body["subject"],
            "public_key_sha256": body["credential_key_sha256"],
        },
    )
    await _publish_current(tx, authority, approval, "approval_decision", body)
