"""Owner-only value ingress on the human origin, before fresh confirmation.

Composition shares OwnerConsole's sessions, authoritative installation lookup,
F6 and role directory with the broker. Only the human app mounts this router.
Native values are sealed together with their pending change set. The entered
token uses native custody's inert allocator. Reference validation
opens that scoped token and calls the SDK outside authority transactions; only
metadata enters the final, reauthorized staging transaction. The later console
draft/approve/confirm flow owns activation of both candidates.
"""

import asyncio
from datetime import UTC, datetime
from typing import Any

from aweb_naapp.console import ConsoleRoute, ConsoleSession, KeyBoundConsoleSession
from aweb_naapp.runtime.installation import AdmittedInstallation, InstallationRefused
from aweb_secrets_values import OAUTH2_CERTIFICATE
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pgdbm import TransactionManager

from aweb_secrets import records
from aweb_secrets.client_assertion import generate_certificate_value
from aweb_secrets.console import OwnerConsole, _body, _require_json, _text
from aweb_secrets.console_changes import ConsoleChanges, _errors
from aweb_secrets.console_forms.grants import ACCESS_FIELDS, access_changes, access_invalid
from aweb_secrets.custody import (
    Custody,
    CustodyUnavailable,
    SealContext,
    ValueInvalid,
    encode_value,
)
from aweb_secrets.custody.onepassword import (
    Choice,
    OnePasswordRead,
    OnePasswordReference,
    OnePasswordSDK,
    is_onepassword_id,
)
from aweb_secrets.custody.store import BACKEND_CREDENTIAL_ID, StagedOnePasswordReference
from aweb_secrets.owners import hold_owner as hold_owner_holding
from aweb_secrets.owners import owner_scope
from aweb_secrets.secret import SecretInvalid, SecretRecord


class ConsoleValues:
    """Console-only staging capability; it never returns entered bytes."""

    def __init__(self, *, console: OwnerConsole, custody: Custody) -> None:
        self.console = console
        self._custody = custody

    async def _session_open(self, tx: TransactionManager, current: ConsoleSession) -> None:
        if isinstance(current, KeyBoundConsoleSession):
            await self.console.check_key_bound(tx, current)
            return
        # A vault read can outlast a logout, without retiring its LOGIN proof.
        # Read only: no session lock is added after parent/custody locks.
        if current.expires_at <= datetime.now(UTC) or not await tx.fetch_value(
            "SELECT 1 FROM {{tables.console_sessions}} WHERE token_sha256=$1"
            " AND closed_at IS NULL AND expires_at>clock_timestamp()",
            current.token_sha256,
        ):
            raise HTTPException(status_code=401, detail="console_session_required")
        current.member.require_fresh()

    async def _authorize(
        self, tx: TransactionManager, current: ConsoleSession, admitted: AdmittedInstallation
    ) -> None:
        await self.console.fence.check(tx, admitted)
        owner = await self.console.directory.owner_of(tx, current.scope)
        if (
            owner is None
            or owner.team_id != admitted.team_id
            or current.scope
            != owner_scope(admitted.installation_id, admitted.team_id, owner.principal_did)
            or not await hold_owner_holding(tx, owner, installation_id=admitted.installation_id)
        ):
            raise HTTPException(status_code=403, detail="owner_required")
        await self.console.prepare_session(
            tx, current, approver_pairs=[(current.scope, current.subject)]
        )
        if not await self.console.passkeys.login_evidence_is_current(
            current.scope,
            current.subject,
            current.evidence_ref,
            tx=tx,
            hold=not isinstance(current, KeyBoundConsoleSession),
        ):
            raise HTTPException(status_code=401, detail="console_session_required")
        await self._session_open(tx, current)

    async def draft_native_value(
        self,
        current: ConsoleSession,
        *,
        changes: ConsoleChanges,
        installation_id: str,
        initial: SecretRecord | None,
        ref: str,
        value: Any,
        reason: str,
        access: dict[str, Any] | None = None,
    ) -> dict[str, int | datetime | str]:
        """Seal a native value and draft it, with ``access`` (the grant form's
        who and where) in the same change set when the one page sends it."""
        admitted = await changes._installation(current, installation_id)
        registration: dict[str, str] = {}
        async with self.console.db.transaction() as tx:
            await self._authorize(tx, current, admitted)
            items: list[dict[str, Any]] = []
            change = await changes._change(tx, current, admitted, items=items, reason=reason)
            # Custody seals the value below, outside the database: a draft that
            # would mail a link with mail unset is refused before that.
            await changes.changes.require_mail_for(
                tx, change, confirm_in_aw=isinstance(current, KeyBoundConsoleSession)
            )
            stored = await records.secret_by_ref(tx, installation_id, admitted.team_id, ref)
            if initial is None:
                if stored is None or stored.record.backend != "native":
                    raise HTTPException(404, "secret_unknown")
                record = stored.record
            else:
                if stored is not None:
                    raise HTTPException(409, "secret_exists")
                record = initial
                items.append({"kind": "secret", "op": "create", "ref": ref, "after": record.after})
            granted: list[dict[str, Any]] = []
            if access is not None:
                # Built before the value is sealed; a refusal rolls back nothing sealed.
                owner = await self.console.directory.owner_of(tx, current.scope)
                if owner is None:
                    raise HTTPException(403, "owner_required")
                granted = access_changes(
                    access, secret=record, team_id=admitted.team_id, owner=owner.principal_did
                )
            if isinstance(value, dict) and "generate_certificate" in value:
                required = {"generate_certificate", "client_id"}
                if (
                    record.kind != OAUTH2_CERTIFICATE
                    or not required <= value.keys() <= required | {"key_id"}
                    or value["generate_certificate"] is not True
                ):
                    raise ValueInvalid("invalid certificate generation request")
                client_id = _text(value, "client_id")
                key_id = _text(value, "key_id") if "key_id" in value else None
                value, fingerprint = await asyncio.to_thread(generate_certificate_value, client_id)
                if key_id is not None:
                    value["key_id"] = key_id
                registration = {
                    "certificate_pem": value["certificate_pem"],
                    "certificate_sha256": fingerprint,
                }
            version = await self._custody.sealer.ingest(
                tx,
                installation_id=installation_id,
                team_id=admitted.team_id,
                secret_id=record.secret_id,
                value=encode_value(record.kind, value),
                initial=initial,
            )
            context = SealContext(installation_id, admitted.team_id, record.secret_id, version)
            created_at = await tx.fetch_value(
                "SELECT created_at FROM {{tables.sealed_versions}}"
                " WHERE installation_id=$1 AND team_id=$2 AND secret_id=$3 AND version=$4",
                installation_id, admitted.team_id, record.secret_id, version,
            )
            items.append({
                "kind": "secret_value", "op": "create", "ref": ref,
                "after": {"v": 1, "secret_ref": ref, "version": version},
            })
            items.extend(granted)
            change_id, pending = await changes._record_draft(
                tx, current, admitted, change, sealed=[context]
            )
        await changes.approvals.deliver(pending)
        # The draft's id leads the drafting owner to its review page.
        return {
            "change_id": change_id,
            "version": version,
            "created_at": created_at,
            **registration,
        }

    async def stage_onepassword_reference(
        self,
        current: ConsoleSession,
        *,
        installation_id: str,
        initial: SecretRecord,
        reference: OnePasswordReference,
        credential_version: int,
    ) -> StagedOnePasswordReference:
        """Observe outside locks, then stage metadata under fresh owner checks.

        Preview permits a token candidate and reference to be confirmed together.
        Neither this preview nor the staged binding grants broker authority.
        """
        if (
            type(credential_version) is not int
            or credential_version <= 0
            or initial.backend != "onepassword"
            or initial.kind != reference.kind
        ):
            raise HTTPException(status_code=400, detail="request_invalid")
        admitted = await self.console.session_installation(current, installation_id)
        if admitted.installation_id != installation_id:
            raise HTTPException(status_code=403, detail="owner_required")
        async with self.console.db.transaction() as tx:
            await self._authorize(tx, current, admitted)
        # The authorization transaction has ended before KMS or SDK I/O.
        credential = await self._custody.backend_credential_preview.open(
            SealContext(
                installation_id, admitted.team_id, BACKEND_CREDENTIAL_ID, credential_version
            )
        )
        observed = await OnePasswordSDK().read(reference, credential=credential)
        return await self._stage_observed_reference(
            current, admitted=admitted, initial=initial, observed=observed
        )

    async def onepassword_choices(
        self,
        current: ConsoleSession,
        *,
        installation_id: str,
        vault_id: str | None,
        item_id: str | None,
    ) -> tuple[Choice, ...]:
        """Names and IDs to pick a reference from, read with the team's
        confirmed token only (not a candidate); no value leaves this call."""
        admitted = await self.console.session_installation(current, installation_id)
        if admitted.installation_id != installation_id:
            raise HTTPException(status_code=403, detail="owner_required")
        async with self.console.db.transaction() as tx:
            await self._authorize(tx, current, admitted)
            version = await tx.fetch_value(
                "SELECT active_version FROM {{tables.onepassword_credentials}}"
                " WHERE installation_id=$1 AND team_id=$2",
                admitted.installation_id,
                admitted.team_id,
            )
        if version is None:
            raise HTTPException(status_code=409, detail="onepassword_not_connected")
        # The authorization transaction has ended before KMS or SDK I/O. The
        # opener requires this version still active at the open: a token
        # retired by a rotation since the read is refused, never used.
        credential = await self._custody.backend_credential_opener.open(
            SealContext(installation_id, admitted.team_id, BACKEND_CREDENTIAL_ID, version)
        )
        return await OnePasswordSDK().choices(
            credential=credential, vault_id=vault_id, item_id=item_id
        )

    async def _stage_observed_reference(
        self,
        current: ConsoleSession,
        *,
        admitted: AdmittedInstallation,
        initial: SecretRecord,
        observed: OnePasswordRead,
    ) -> StagedOnePasswordReference:
        # observed is internal SDK output, never request JSON. Custody rechecks
        # its exact scoped token, locked actual record kind and immutable shape.
        async with self.console.db.transaction() as tx:
            await self._authorize(tx, current, admitted)
            staged = await self._custody.stage_onepassword_reference(
                tx,
                installation_id=admitted.installation_id,
                team_id=admitted.team_id,
                secret_id=initial.secret_id,
                observed=observed,
                initial=initial,
            )
            await self.console.fence.check(tx, admitted)
            await self._session_open(tx, current)
        return staged

    async def stage_backend_credential(
        self,
        current: ConsoleSession,
        *,
        installation_id: str,
        value: bytes,
    ) -> SealContext:
        # Authoritative F6 lookup/refresh is outside the write transaction.
        admitted = await self.console.session_installation(current, installation_id)
        if admitted.installation_id != installation_id:
            raise HTTPException(status_code=403, detail="owner_required")
        async with self.console.db.transaction() as tx:
            await self._authorize(tx, current, admitted)
            # There is no ordinary secret ancestry here: bkc_onepassword has
            # its private parent. B3's approver/credential locks precede that
            # parent and custody; retirement cannot race this ingress.
            context = await self._custody.stage_backend_credential(
                tx,
                installation_id=admitted.installation_id,
                team_id=admitted.team_id,
                value=value,
            )
            # The parent or key provider may have waited past the F6 deadline.
            # The same fence lock is already held; sample its live clock again.
            await self.console.fence.check(tx, admitted)
            await self._session_open(tx, current)
        return context


def console_values_router(services: ConsoleValues, *, prefix: str = "") -> APIRouter:
    """Mount alongside owner_console_router only on the human-origin app."""
    router = APIRouter(prefix=prefix, route_class=ConsoleRoute)

    @router.post(
        "/installations/{installation_id}/onepassword/references",
        status_code=201,
        dependencies=[Depends(_require_json)],
    )
    async def onepassword_reference(installation_id: str, request: Request) -> dict:
        current = await services.console.sessions.current(request)
        body = await _body(request, {"secret", "reference", "credential_version"})
        try:
            initial = SecretRecord.from_after(body["secret"])
            reference = OnePasswordReference.from_config(initial.kind, body["reference"])
        except (SecretInvalid, CustodyUnavailable):
            raise HTTPException(status_code=400, detail="request_invalid") from None
        try:
            staged = await services.stage_onepassword_reference(
                current,
                installation_id=installation_id,
                initial=initial,
                reference=reference,
                credential_version=body["credential_version"],
            )
        except HTTPException as refused:
            if refused.status_code == 401:
                await services.console.sessions.close(current)
                response = Response()
                services.console.sessions.clear_cookie(response)
                raise HTTPException(
                    status_code=401,
                    detail="console_session_required",
                    headers={"Set-Cookie": response.headers["set-cookie"]},
                ) from None
            raise
        except ValueInvalid:
            raise HTTPException(status_code=400, detail="request_invalid") from None
        except InstallationRefused as refused:
            raise HTTPException(status_code=refused.status, detail=refused.code) from None
        except LookupError:
            raise HTTPException(status_code=403, detail="owner_required") from None
        except CustodyUnavailable:
            raise HTTPException(status_code=503, detail="custody_unavailable") from None
        return staged.after

    @router.post(
        "/installations/{installation_id}/onepassword/browse",
        dependencies=[Depends(_require_json)],
    )
    async def onepassword_browse(installation_id: str, request: Request) -> dict:
        """The vaults; with vault_id, its items; with item_id too, the item's
        fields. Names and IDs only; a malformed ID is refused before any read."""
        current = await services.console.sessions.current(request)
        try:
            body = await request.json()
        except ValueError:
            raise HTTPException(status_code=400, detail="request_invalid") from None
        if not isinstance(body, dict) or not set(body) <= {"vault_id", "item_id"}:
            raise HTTPException(status_code=400, detail="request_invalid")
        vault_id, item_id = body.get("vault_id"), body.get("item_id")
        for name, value in (("vault_id", vault_id), ("item_id", item_id)):
            if name in body and not is_onepassword_id(value):
                raise HTTPException(
                    status_code=400, detail={"code": "browse_invalid", "field": name}
                )
        if item_id is not None and vault_id is None:
            raise HTTPException(
                status_code=400, detail={"code": "browse_invalid", "field": "vault_id"}
            )
        try:
            choices = await services.onepassword_choices(
                current, installation_id=installation_id, vault_id=vault_id, item_id=item_id
            )
        except InstallationRefused as refused:
            raise HTTPException(status_code=refused.status, detail=refused.code) from None
        except LookupError:
            raise HTTPException(status_code=403, detail="owner_required") from None
        except CustodyUnavailable:
            raise HTTPException(status_code=503, detail="onepassword_unavailable") from None
        key = "vaults" if vault_id is None else "items" if item_id is None else "fields"
        return {key: [{"id": choice.id, "title": choice.title} for choice in choices]}

    @router.post(
        "/installations/{installation_id}/backend-credentials/onepassword/versions",
        status_code=201,
        dependencies=[Depends(_require_json)],
    )
    async def backend_credential(installation_id: str, request: Request) -> dict[str, str | int]:
        current = await services.console.sessions.current(request)
        body = await _body(request, {"value"})
        try:
            value = encode_value("bearer", {"value": _text(body, "value")})
            context = await services.stage_backend_credential(
                current,
                installation_id=installation_id,
                value=value,
            )
        except HTTPException as refused:
            if refused.status_code == 401:
                # The write transaction has rolled back. Preserve S4's normal
                # close/clearing-cookie behavior for a session lost mid-request.
                await services.console.sessions.close(current)
                response = Response()
                services.console.sessions.clear_cookie(response)
                raise HTTPException(
                    status_code=401,
                    detail="console_session_required",
                    headers={"Set-Cookie": response.headers["set-cookie"]},
                ) from None
            raise
        except ValueInvalid:
            raise HTTPException(status_code=400, detail="request_invalid") from None
        except InstallationRefused as refused:
            raise HTTPException(status_code=refused.status, detail=refused.code) from None
        except LookupError:
            raise HTTPException(status_code=403, detail="owner_required") from None
        except CustodyUnavailable:
            raise HTTPException(status_code=503, detail="custody_unavailable") from None
        return {
            "v": 1,
            "backend": "onepassword",
            "credential_id": context.secret_id,
            "version": context.version,
        }

    return router


_CREDENTIAL_FIELDS = ACCESS_FIELDS | {"secret", "value", "binding", "reason"}


def console_credential_router(services: ConsoleValues, *, changes: ConsoleChanges) -> APIRouter:
    """The one page (design s.8.2): a credential, its value, where and who, in
    one change set the owner confirms in place with their passkey."""
    router = APIRouter(route_class=ConsoleRoute)

    async def _access_for(current, installation_id: str, record: SecretRecord, body) -> list:
        admitted = await changes._installation(current, installation_id)
        async with services.console.db.transaction() as tx:
            await changes._owner(tx, current, admitted)
            owner = await services.console.directory.owner_of(tx, current.scope)
            if owner is None:
                raise HTTPException(403, "owner_required")
            return access_changes(
                body, secret=record, team_id=admitted.team_id, owner=owner.principal_did
            )

    @router.post(
        "/installations/{installation_id}/credentials/drafts",
        status_code=201,
        dependencies=[Depends(_require_json)],
    )
    async def draft_credential(installation_id: str, request: Request) -> dict[str, Any]:
        current = await services.console.sessions.current(request)
        body = await _body(request, _CREDENTIAL_FIELDS)
        async with _errors(services.console, current):
            try:
                record = SecretRecord.from_after(body["secret"])
            except SecretInvalid:
                raise access_invalid("secret") from None
            reason = _text(body, "reason")
            if record.backend == "native":
                if body["binding"] is not None:
                    raise access_invalid("binding")
                try:
                    return await services.draft_native_value(
                        current, changes=changes, installation_id=installation_id,
                        initial=record, ref=record.ref, value=body["value"], reason=reason,
                        access=body,
                    )
                except ValueInvalid:
                    raise access_invalid("value") from None
                except CustodyUnavailable:
                    raise HTTPException(503, "custody_unavailable") from None
            if record.backend != "onepassword":
                raise access_invalid("secret")
            # A 1Password value was observed and staged inert by the reference
            # route; this page binds it and grants access in one change set.
            binding = body["binding"]
            if (
                body["value"] is not None
                or not isinstance(binding, dict)
                or binding.get("secret_id") != record.secret_id
                or type(binding.get("version")) is not int
            ):
                raise access_invalid("binding")
            granted = await _access_for(current, installation_id, record, body)
            return await changes.draft(
                current,
                installation_id,
                {
                    "changes": [
                        {"kind": "secret", "op": "create", "ref": record.ref, "after": record.after},
                        {
                            "kind": "onepassword_binding", "op": "create",
                            "ref": record.secret_id, "after": binding,
                        },
                        *granted,
                    ],
                    "sealed": [{"secret_id": record.secret_id, "version": binding["version"]}],
                    "reason": reason,
                },
            )

    return router


def console_native_values_router(services: ConsoleValues, *, changes: ConsoleChanges) -> APIRouter:
    """Stage a native value and its owner draft in one transaction."""
    router = APIRouter(route_class=ConsoleRoute)
    root = "/installations/{installation_id}/native-values"

    @router.post(root, status_code=201, dependencies=[Depends(_require_json)])
    @router.post(root + "/{ref}", status_code=201, dependencies=[Depends(_require_json)])
    async def draft_native_value(
        installation_id: str, request: Request, ref: str | None = None
    ) -> dict[str, int | datetime | str]:
        current = await services.console.sessions.current(request)
        creating = ref is None
        fields = {"secret", "value", "reason"} if creating else {"value", "reason"}
        body = await _body(request, fields)
        async with _errors(services.console, current):
            try:
                initial = SecretRecord.from_after(body["secret"]) if creating else None
                if initial is not None:
                    if initial.backend != "native":
                        raise HTTPException(400, "request_invalid")
                    ref = initial.ref
                assert ref is not None
                return await services.draft_native_value(
                    current, changes=changes, installation_id=installation_id, initial=initial,
                    ref=ref, value=body["value"], reason=_text(body, "reason"),
                )
            except (SecretInvalid, ValueInvalid):
                raise HTTPException(400, "request_invalid") from None
            except CustodyUnavailable:
                raise HTTPException(503, "custody_unavailable") from None

    return router
