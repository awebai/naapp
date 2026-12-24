"""Sealed secret versions at rest.

The console holds a :class:`SecretSealer`, which can only add a value. The
broker holds a :class:`SecretOpener`, which is the only way a stored value is
unsealed. The app's composition hands each its own; :class:`Custody` holds
both, with the operations that never reveal a value.

Lock order (decisions 43, 59, 65c, 78): installation fence, role hold,
replacement/reenable ancestry and grants where applicable, the complete approval
union and candidates, four-eyes setting, revision, then record writes. Within record
writes, lock the parent secrets row before custody rows: KEY SHARE for ingest,
UPDATE for reshaping. Existing ingest validates against the record re-read under
that lock; only initial-create drafts may have no parent yet. All callers run
at READ COMMITTED. Reshape checks retained custody history in a separate
statement after acquiring UPDATE, so an ingest it waited for is visible.
Initial drafts also pin their immutable shape in custody history. Confirmation
pins a zero-version custody row after creating the parent, so a concurrent
initial ingest and create serialize on the same key even before a parent is
visible. A zero-version pin may be reshaped; a sealed history may not.
Validated 1Password candidates use that same retained shape/version history,
but store only a reference and an opaque audit handle, never the item value.
Private backend-token staging locks its onepassword_credentials parent before
the reserved custody key. It creates no ordinary secret or active credential.
BackendCredentialOpener opens only the exact active token; console composition
alone holds BackendCredentialPreview for inert reference previews. Both return
the token paired with its authenticated context. Their read completes before
unsealing; callers perform SDK I/O outside every held transaction or lock and
recheck current authority separately before activation or dispatch.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections.abc import Mapping
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from aweb_secrets_values import OAUTH2_CERTIFICATE
from pgdbm import AsyncDatabaseManager, AsyncMigrationManager
from pgdbm.core import TransactionManager

from aweb_secrets import run_pin_store
from aweb_secrets.client_assertion import CertificateCredential
from aweb_secrets.secret import SecretRecord, sealed_shape

from .providers import AwsKmsProvider, LocalKeyFileProvider, RotatingProvider, rewrap
from .repeat_requests import RepeatRequests, request_context
from .restore import CustodyLedger
from .run_pins import RunPins, key_context
from .sealing import (
    CustodyUnavailable,
    KeyProvider,
    OpenedBackendCredential,
    Plaintext,
    SealContext,
    SealedValue,
    seal,
    seal_canary,
    unseal,
)
from .values import ValueInvalid, decode_value

_LOG = logging.getLogger(__name__)

if TYPE_CHECKING:
    from .onepassword import OnePasswordRead, OnePasswordReference
    from .opening import BackendObservation

MIGRATIONS_PATH = Path(__file__).resolve().parent / "migrations"
MIGRATIONS_MODULE = "aweb_secrets_custody"
BACKEND_CREDENTIAL_ID = "bkc_onepassword"
_BACKEND_CREDENTIAL_SHAPE = {"v": 1, "purpose": "onepassword-service-account", "backend": "native"}


async def apply_custody_migrations(db: AsyncDatabaseManager) -> None:
    await AsyncMigrationManager(
        db, migrations_path=str(MIGRATIONS_PATH), module_name=MIGRATIONS_MODULE
    ).apply_pending_migrations()


class SecretSealer:
    """Seals and stores new versions of a secret's value."""

    def __init__(self, provider: KeyProvider, *, ledger: CustodyLedger | None = None) -> None:
        self._provider = provider
        self._ledger = ledger

    async def ingest(
        self,
        tx: TransactionManager,
        *,
        installation_id: str,
        team_id: str,
        secret_id: str,
        value: bytes,
        initial: SecretRecord | None = None,
    ) -> int:
        """Store ``value`` as the secret's next version, in the caller's transaction.

        Returns the version number. Allocating it locks the secret's row until
        the transaction ends, so concurrent ingests take turns. A disabled
        secret takes no new value. Sealing makes one call to the key provider
        while that lock is held, so with KMS the transaction's latency includes
        one KMS round trip, bounded by the client's timeouts.

        ``value`` is encoded with encode_value. Existing records are re-read
        under KEY SHARE and their current kind/backend/params govern validation.
        ``initial`` is only for an inert first-create draft with no record yet;
        if a parent exists, it always wins over that candidate."""
        row = await tx.fetch_one(
            "SELECT record FROM {{tables.secrets}}"
            " WHERE installation_id = $1 AND team_id = $2 AND secret_id = $3 FOR KEY SHARE",
            installation_id,
            team_id,
            secret_id,
        )
        if row is not None:
            record = SecretRecord.from_after(json.loads(row["record"]))
        elif initial is not None and initial.secret_id == secret_id:
            # The candidate belongs to a first-create draft; confirmation will
            # create its record. The existing-record path never trusts it.
            record = SecretRecord.from_after(initial.after)
        else:
            raise CustodyUnavailable("no secret record or initial-create candidate")
        if record.backend != "native":
            raise CustodyUnavailable("the secret does not use native custody")
        fields = decode_value(record.kind, value)
        if record.kind == OAUTH2_CERTIFICATE:
            await asyncio.to_thread(CertificateCredential.load, fields)
        return await self._store_validated(
            tx,
            installation_id=installation_id,
            team_id=team_id,
            secret_id=secret_id,
            value=value,
            shape=sealed_shape(record),
        )

    async def _allocate_validated(
        self,
        tx: TransactionManager,
        *,
        installation_id: str,
        team_id: str,
        secret_id: str,
        shape: dict,
    ) -> SealContext:
        """Caller has locked the parent and validated the immutable shape."""
        allocated = await tx.fetch_one(
            """
            INSERT INTO {{tables.custody_secrets}}
                (installation_id, team_id, secret_id, last_version, immutable_shape)
            VALUES ($1, $2, $3, 1, $4)
            ON CONFLICT (installation_id, team_id, secret_id) DO UPDATE
                SET last_version = {{tables.custody_secrets}}.last_version + 1
                WHERE {{tables.custody_secrets}}.immutable_shape = EXCLUDED.immutable_shape
            RETURNING last_version, disabled_at
            """,
            installation_id,
            team_id,
            secret_id,
            json.dumps(shape),
        )
        if allocated is None:
            raise CustodyUnavailable("the sealed secret's immutable shape differs")
        if allocated["disabled_at"] is not None:
            raise CustodyUnavailable("the secret is disabled")
        version = int(allocated["last_version"])
        context = SealContext(
            installation_id=installation_id, team_id=team_id, secret_id=secret_id, version=version
        )
        if self._ledger is not None:
            await self._ledger.allocated(tx, context)
        return context

    async def _store_validated(
        self,
        tx: TransactionManager,
        *,
        installation_id: str,
        team_id: str,
        secret_id: str,
        value: bytes,
        shape: dict,
    ) -> int:
        context = await self._allocate_validated(
            tx, installation_id=installation_id, team_id=team_id, secret_id=secret_id, shape=shape
        )
        version = context.version
        sealed = await asyncio.to_thread(seal, self._provider, context, value)
        await tx.execute(
            """
            INSERT INTO {{tables.sealed_versions}}
                (installation_id, team_id, secret_id, version, key_id, wrapped_key, nonce, ciphertext)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            """,
            installation_id,
            team_id,
            secret_id,
            version,
            sealed.key_id,
            sealed.wrapped_key,
            sealed.nonce,
            sealed.ciphertext,
        )
        return version


class SecretOpener:
    """Unseals a stored version for one use. Only the broker path holds one."""

    def __init__(self, provider: KeyProvider, db: AsyncDatabaseManager) -> None:
        self._provider = provider
        self._db = db

    async def open(self, context: SealContext) -> Plaintext:
        if context.secret_id == BACKEND_CREDENTIAL_ID:
            raise CustodyUnavailable("backend credentials are not ordinary secret values")
        row = await self._db.fetch_one(
            """
            SELECT v.key_id, v.wrapped_key, v.nonce, v.ciphertext
            FROM {{tables.sealed_versions}} v
            JOIN {{tables.custody_secrets}} s USING (installation_id, team_id, secret_id)
            WHERE v.installation_id = $1 AND v.team_id = $2 AND v.secret_id = $3
                AND v.version = $4 AND s.disabled_at IS NULL
            """,
            context.installation_id,
            context.team_id,
            context.secret_id,
            context.version,
        )
        if row is None:
            raise CustodyUnavailable("no usable sealed value for that secret version")
        sealed = SealedValue(
            key_id=row["key_id"],
            wrapped_key=bytes(row["wrapped_key"]),
            nonce=bytes(row["nonce"]),
            ciphertext=bytes(row["ciphertext"]),
        )
        return await asyncio.to_thread(unseal, self._provider, context, sealed)


async def _open_backend_credential(
    provider: KeyProvider,
    db: AsyncDatabaseManager,
    context: SealContext,
    *,
    require_active: bool,
) -> OpenedBackendCredential:
    if (
        context.secret_id != BACKEND_CREDENTIAL_ID
        or type(context.version) is not int
        or context.version <= 0
    ):
        raise CustodyUnavailable("no usable backend credential")
    row = await db.fetch_one(
        "SELECT v.key_id, v.wrapped_key, v.nonce, v.ciphertext"
        " FROM {{tables.onepassword_credentials}} p"
        " JOIN {{tables.custody_secrets}} c USING (installation_id, team_id)"
        " JOIN {{tables.sealed_versions}} v USING (installation_id, team_id, secret_id)"
        " WHERE p.installation_id=$1 AND p.team_id=$2"
        " AND c.secret_id=p.credential_id AND v.version=$3"
        " AND c.disabled_at IS NULL AND c.immutable_shape=$4::jsonb"
        " AND (NOT $5::boolean OR p.active_version=v.version)",
        context.installation_id,
        context.team_id,
        context.version,
        json.dumps(_BACKEND_CREDENTIAL_SHAPE),
        require_active,
    )
    if row is None:
        raise CustodyUnavailable("no usable backend credential")
    sealed = SealedValue(
        key_id=row["key_id"],
        wrapped_key=bytes(row["wrapped_key"]),
        nonce=bytes(row["nonce"]),
        ciphertext=bytes(row["ciphertext"]),
    )
    plaintext = await asyncio.to_thread(unseal, provider, context, sealed)
    try:
        decode_value("bearer", plaintext.reveal())
    except ValueInvalid:
        raise CustodyUnavailable("unusable backend credential") from None
    return OpenedBackendCredential(context, plaintext)


class BackendCredentialOpener:
    """Private use-time capability; never opens an inert token candidate.

    Opening is an observation, not an authority fence. The caller must recheck
    the exact credential epoch under its normal fence after any SDK read.
    """

    def __init__(self, provider: KeyProvider, db: AsyncDatabaseManager) -> None:
        self._provider, self._db = provider, db

    async def open(self, context: SealContext) -> OpenedBackendCredential:
        return await _open_backend_credential(
            self._provider, self._db, context, require_active=True
        )


class BackendCredentialPreview:
    """Console-only capability for validating an inert staged token/reference.

    Composition gives this only to the owner-console service. That service
    authorizes the owner before preview and fences staging/confirmation after
    the network read. There is no transaction argument and no activation here.
    """

    def __init__(self, provider: KeyProvider, db: AsyncDatabaseManager) -> None:
        self._provider, self._db = provider, db

    async def open(self, context: SealContext) -> OpenedBackendCredential:
        return await _open_backend_credential(
            self._provider, self._db, context, require_active=False
        )


@dataclass(frozen=True)
class Description:
    """A secret's custody state: its latest stored version, never its value."""

    version: int | None
    updated_at: datetime | None
    state: Literal["active", "disabled"]


@dataclass(frozen=True)
class Health:
    ok: bool
    reason: str | None = None


@dataclass(frozen=True)
class StagedOnePasswordReference:
    """An inert reference candidate; contains no item value or token."""

    context: SealContext
    version_ref: str
    _binding_json: str = field(repr=False)

    @property
    def after(self) -> dict[str, Any]:
        return json.loads(self._binding_json)


class Custody:
    """The native envelope-encrypted store of one deployment."""

    def __init__(
        self,
        provider: KeyProvider,
        db: AsyncDatabaseManager,
        *,
        previous: KeyProvider | None = None,
        ledger: CustodyLedger | None = None,
    ) -> None:
        """``ledger`` records each allocation and destruction before the
        content commits (aweb-acyp), so a restore reapplies them.

        ``previous`` is the key-encryption key a rotation moves away from:
        it only opens what it wrapped, until :meth:`rotate` has rewrapped
        every carrier under ``provider``."""
        self._current, self._previous = provider, previous
        if previous is not None:
            provider = RotatingProvider(provider, previous)
        self._provider = provider
        self._db = db
        self._ledger = ledger
        self._rotation_complete = False
        self.sealer = SecretSealer(provider, ledger=ledger)
        self.opener = SecretOpener(provider, db)
        self.backend_credential_opener = BackendCredentialOpener(provider, db)
        self.backend_credential_preview = BackendCredentialPreview(provider, db)
        self.run_pins = RunPins(provider)
        self.repeat_requests = RepeatRequests(provider)

    async def stage_backend_credential(
        self,
        tx: TransactionManager,
        *,
        installation_id: str,
        team_id: str,
        value: bytes,
    ) -> SealContext:
        """Stage an inert native token for the caller's owner-console ceremony.

        Authorization/fence/role checks belong to that caller, as for ordinary
        ingest. This dedicated path accepts only the fixed private credential,
        creates no secret record and never sets active_version. Confirmation
        must bind the returned context to the exact scoped change before use.
        """
        decode_value("bearer", value)
        await tx.execute(
            "INSERT INTO {{tables.onepassword_credentials}}"
            " (installation_id, team_id, credential_id) VALUES ($1, $2, $3)"
            " ON CONFLICT (installation_id, team_id) DO UPDATE"
            " SET credential_id = EXCLUDED.credential_id",
            installation_id,
            team_id,
            BACKEND_CREDENTIAL_ID,
        )
        version = await self.sealer._store_validated(
            tx,
            installation_id=installation_id,
            team_id=team_id,
            secret_id=BACKEND_CREDENTIAL_ID,
            value=value,
            shape=_BACKEND_CREDENTIAL_SHAPE,
        )
        return SealContext(installation_id, team_id, BACKEND_CREDENTIAL_ID, version)

    async def backend_credential_matches(
        self, tx: TransactionManager, context: SealContext
    ) -> bool:
        """Whether this scoped private token version still exists for a draft.

        This performs no activation and takes no authority lock. Confirmation
        must recheck under its normal fence/role/preparation/write lock order.
        """
        if (
            context.secret_id != BACKEND_CREDENTIAL_ID
            or type(context.version) is not int
            or context.version <= 0
        ):
            return False
        return bool(
            await tx.fetch_value(
                "SELECT 1 FROM {{tables.onepassword_credentials}} p"
                " JOIN {{tables.custody_secrets}} c USING (installation_id, team_id)"
                " JOIN {{tables.sealed_versions}} v USING (installation_id, team_id, secret_id)"
                " WHERE p.installation_id=$1 AND p.team_id=$2"
                " AND c.secret_id=p.credential_id AND v.version=$3"
                " AND c.disabled_at IS NULL AND c.immutable_shape=$4::jsonb",
                context.installation_id,
                context.team_id,
                context.version,
                json.dumps(_BACKEND_CREDENTIAL_SHAPE),
            )
        )

    async def stage_onepassword_reference(
        self,
        tx: TransactionManager,
        *,
        installation_id: str,
        team_id: str,
        secret_id: str,
        observed: OnePasswordRead,
        initial: SecretRecord | None = None,
    ) -> StagedOnePasswordReference:
        """Persist an inert, shape-validated reference, never its opened value.

        The owner-console caller obtains ``observed`` from the SDK OUTSIDE its
        transaction, binding its exact native credential context. This method
        does no network I/O. An observation is internal data, never a user JSON
        object or an assertion of authority. Draft/confirmation must compare
        the staged row again and authorize activation in their existing path.
        """
        from .onepassword import OnePasswordReference

        credential = observed.credential_context
        if (
            credential is None
            or (credential.installation_id, credential.team_id) != (installation_id, team_id)
            or not await self.backend_credential_matches(tx, credential)
        ):
            raise CustodyUnavailable("no matching backend credential for the observation")
        row = await tx.fetch_one(
            "SELECT record FROM {{tables.secrets}}"
            " WHERE installation_id=$1 AND team_id=$2 AND secret_id=$3 FOR KEY SHARE",
            installation_id,
            team_id,
            secret_id,
        )
        if row is not None:
            record = SecretRecord.from_after(json.loads(row["record"]))
        elif initial is not None and initial.secret_id == secret_id:
            record = SecretRecord.from_after(initial.after)
        else:
            raise CustodyUnavailable("no secret record or initial-create candidate")
        if record.backend != "onepassword" or observed.reference.kind != record.kind:
            raise CustodyUnavailable("the observation does not match the secret record")
        reference = OnePasswordReference.from_config(record.kind, observed.reference.as_config())
        if type(observed.item_version) is not int or observed.item_version <= 0:
            raise CustodyUnavailable("invalid observed item version")
        decoded = decode_value(record.kind, observed.value.reveal())
        if decoded.keys() != dict(reference.fields).keys():
            raise CustodyUnavailable("the observation does not match its selected fields")
        return await self._store_onepassword_reference(
            tx,
            installation_id=installation_id,
            team_id=team_id,
            record=record,
            credential=credential,
            reference=reference,
            item_version=observed.item_version,
            updated_at=observed.updated_at,
        )

    async def stage_onepassword_observation(
        self,
        tx: TransactionManager,
        observation: BackendObservation,
    ) -> StagedOnePasswordReference:
        """Reconciliation-only allocation after the complete forest/B2 prelocks.

        The SDK has validated the whole value and discarded its bytes before
        this transaction. Recheck its exact active binding, immutable shape and
        credential epoch; this metadata candidate grants no dispatch authority.
        """
        from .opening import active_binding

        context = observation.binding.context
        row = await tx.fetch_one(
            "SELECT record FROM {{tables.secrets}}"
            " WHERE installation_id=$1 AND team_id=$2 AND secret_id=$3 FOR UPDATE",
            context.installation_id,
            context.team_id,
            context.secret_id,
        )
        if (
            row is None
            or await active_binding(tx, context) != observation.binding
            or type(observation.item_version) is not int
            or observation.item_version <= 0
            or observation.item_version == observation.binding.item_version
            or not isinstance(observation.updated_at, datetime)
            or observation.updated_at.utcoffset() is None
        ):
            raise CustodyUnavailable("unusable backend observation")
        return await self._store_onepassword_reference(
            tx,
            installation_id=context.installation_id,
            team_id=context.team_id,
            record=SecretRecord.from_after(json.loads(row["record"])),
            credential=observation.binding.credential_context,
            reference=observation.binding.reference,
            item_version=observation.item_version,
            updated_at=observation.updated_at.astimezone(UTC),
        )

    async def _store_onepassword_reference(
        self,
        tx: TransactionManager,
        *,
        installation_id: str,
        team_id: str,
        record: SecretRecord,
        credential: SealContext,
        reference: OnePasswordReference,
        item_version: int,
        updated_at: datetime,
    ) -> StagedOnePasswordReference:
        context = await self.sealer._allocate_validated(
            tx,
            installation_id=installation_id,
            team_id=team_id,
            secret_id=record.secret_id,
            shape=sealed_shape(record),
        )
        binding = {
            "v": 1,
            "secret_id": record.secret_id,
            "version": context.version,
            "credential_version": credential.version,
            **reference.as_config(),
            "item_version": item_version,
        }
        binding_json = json.dumps(binding)
        version_ref = "sv_" + uuid.uuid4().hex
        await tx.execute(
            "INSERT INTO {{tables.onepassword_versions}}"
            " (installation_id, team_id, secret_id, version, credential_version,"
            " version_ref, binding, item_updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
            installation_id,
            team_id,
            record.secret_id,
            context.version,
            credential.version,
            version_ref,
            binding_json,
            updated_at,
        )
        return StagedOnePasswordReference(context, version_ref, binding_json)

    async def onepassword_binding_matches(
        self,
        tx: TransactionManager,
        context: SealContext,
        record: SecretRecord,
        after: Mapping[str, Any],
    ) -> bool:
        """Read-only comparison of the full scoped candidate, shape and token.

        The caller's confirmed path supplies authority locks and must recheck
        current credential/reference epochs before any activation.
        """
        if (
            record.backend != "onepassword"
            or type(context.version) is not int
            or record.secret_id != context.secret_id
            or after.get("secret_id") != context.secret_id
            or type(after.get("version")) is not int
            or after.get("version") != context.version
            or type(after.get("item_version")) is not int
            or type(after.get("credential_version")) is not int
        ):
            return False
        if not await self.backend_credential_matches(
            tx,
            SealContext(
                context.installation_id,
                context.team_id,
                BACKEND_CREDENTIAL_ID,
                after["credential_version"],
            ),
        ):
            return False
        return bool(
            await tx.fetch_value(
                "SELECT 1 FROM {{tables.onepassword_versions}} v"
                " JOIN {{tables.custody_secrets}} c USING (installation_id,team_id,secret_id)"
                " WHERE v.installation_id=$1 AND v.team_id=$2 AND v.secret_id=$3"
                " AND v.version=$4 AND v.binding=$5::jsonb AND c.immutable_shape=$6::jsonb"
                " AND c.disabled_at IS NULL AND v.destroyed_at IS NULL",
                context.installation_id,
                context.team_id,
                context.secret_id,
                context.version,
                json.dumps(dict(after)),
                json.dumps(sealed_shape(record)),
            )
        )

    async def describe(
        self, *, installation_id: str, team_id: str, secret_id: str
    ) -> Description | None:
        row = await self._db.fetch_one(
            """
            SELECT s.disabled_at, v.version, v.created_at
            FROM {{tables.custody_secrets}} s
            LEFT JOIN LATERAL (
                SELECT version, created_at FROM {{tables.sealed_versions}}
                WHERE installation_id = s.installation_id AND team_id = s.team_id
                    AND secret_id = s.secret_id
                ORDER BY version DESC LIMIT 1
            ) v ON TRUE
            WHERE s.installation_id = $1 AND s.team_id = $2 AND s.secret_id = $3
            """,
            installation_id,
            team_id,
            secret_id,
        )
        if row is None:
            return None
        return Description(
            version=row["version"],
            updated_at=row["created_at"],
            state="disabled" if row["disabled_at"] is not None else "active",
        )

    async def shape_allows(
        self, tx: TransactionManager, *, installation_id: str, team_id: str, record: SecretRecord
    ) -> bool:
        """Draft-time check only. Confirmation must atomically bind_shape."""
        row = await tx.fetch_one(
            "SELECT last_version, immutable_shape FROM {{tables.custody_secrets}}"
            " WHERE installation_id = $1 AND team_id = $2 AND secret_id = $3",
            installation_id,
            team_id,
            record.secret_id,
        )
        return (
            row is None
            or row["last_version"] == 0
            or (
                row["immutable_shape"] is not None
                and json.loads(row["immutable_shape"]) == sealed_shape(record)
            )
        )

    async def bind_shape(
        self, tx: TransactionManager, *, installation_id: str, team_id: str, record: SecretRecord
    ) -> bool:
        """Pin a confirmed record after locking its parent. Initial ingest and
        initial creation take turns on this key, even with no visible parent.
        Only a history that never sealed a version may change its shape."""
        return bool(
            await tx.fetch_value(
                "INSERT INTO {{tables.custody_secrets}} AS c"
                " (installation_id, team_id, secret_id, last_version, immutable_shape)"
                " VALUES ($1, $2, $3, 0, $4)"
                " ON CONFLICT (installation_id, team_id, secret_id) DO UPDATE"
                " SET immutable_shape = EXCLUDED.immutable_shape"
                " WHERE c.last_version = 0 OR c.immutable_shape = EXCLUDED.immutable_shape"
                " RETURNING 1",
                installation_id,
                team_id,
                record.secret_id,
                json.dumps(sealed_shape(record)),
            )
        )

    async def value_matches(
        self, tx: TransactionManager, context: SealContext, record: SecretRecord
    ) -> bool:
        """Whether a live sealed version was ingested for this immutable shape."""
        return bool(
            await tx.fetch_value(
                "SELECT 1 FROM {{tables.custody_secrets}} c"
                " JOIN {{tables.sealed_versions}} v USING (installation_id, team_id, secret_id)"
                " WHERE c.installation_id = $1 AND c.team_id = $2 AND c.secret_id = $3"
                " AND v.version = $4 AND c.immutable_shape = $5::jsonb",
                context.installation_id,
                context.team_id,
                context.secret_id,
                context.version,
                json.dumps(sealed_shape(record)),
            )
        )

    async def ever_sealed(
        self, tx: TransactionManager, *, installation_id: str, team_id: str, secret_id: str
    ) -> bool:
        """Whether retained version history fixes the secret's shape.

        Native versions were sealed; 1Password versions were validated reference
        candidates. Destruction does not erase either history. The caller holds the
        parent secrets row FOR UPDATE before using this to authorize a reshape;
        this read alone cannot lock a custody row that does not yet exist."""
        return bool(
            await tx.fetch_value(
                "SELECT 1 FROM {{tables.custody_secrets}}"
                " WHERE installation_id = $1 AND team_id = $2 AND secret_id = $3"
                " AND last_version > 0",
                installation_id,
                team_id,
                secret_id,
            )
        )

    async def disable(
        self, tx: TransactionManager, *, installation_id: str, team_id: str, secret_id: str
    ) -> None:
        """Refuse every open/ingest; caller prepares affected S3/pins before effects."""
        await run_pin_store.discard_secret(
            tx,
            installation_id=installation_id,
            team_id=team_id,
            secret_id=secret_id,
            backend_credential=secret_id == BACKEND_CREDENTIAL_ID,
        )
        await tx.execute(
            "UPDATE {{tables.custody_secrets}} SET disabled_at = NOW()"
            " WHERE installation_id = $1 AND team_id = $2 AND secret_id = $3"
            " AND disabled_at IS NULL",
            installation_id,
            team_id,
            secret_id,
        )

    async def enable(
        self, tx: TransactionManager, *, installation_id: str, team_id: str, secret_id: str
    ) -> None:
        """Restore custody access as part of the caller's confirmed reenable.

        This only clears the disabled marker. Destroyed versions stay destroyed,
        and retained version/shape history stays intact. The caller authorizes
        the widening act and updates the secret's record in this transaction.
        """
        await tx.execute(
            "UPDATE {{tables.custody_secrets}} SET disabled_at = NULL"
            " WHERE installation_id = $1 AND team_id = $2 AND secret_id = $3"
            " AND disabled_at IS NOT NULL",
            installation_id,
            team_id,
            secret_id,
        )

    async def destroy(self, tx: TransactionManager, context: SealContext) -> None:
        """Delete a native value, or forget a reference while retaining its audit handle.

        Copies in backups and the write-ahead log stay decryptable until they
        expire or the key-encryption key is retired. A reference's monotonic
        allocator and opaque local version handle survive its destruction;
        no provider write or deletion is performed. The caller prepares the
        complete affected S3/pin union before revision or per-secret effects."""
        if self._ledger is not None:
            await self._ledger.destroyed(tx, context)
        await destroy_rows(tx, context)

    def transaction(self) -> AbstractAsyncContextManager[TransactionManager]:
        """The transaction a flow that may destroy custody material opens
        outermost: the restore ledger's, which records the flow's destroys
        only if it completes."""
        if self._ledger is None:
            return self._db.transaction()
        return self._ledger.restore.transaction()

    async def health(self) -> Health:
        """Probe the provider and refuse incompatible retained ciphertext.

        Every carrier counts: secret versions and the backend credential, run
        redaction keys and sealed repeat requests.

        The local provider reads its key once. After restart, a valid but
        different key can round-trip a fresh canary while every old value is
        unreadable. Include inert candidates and private backend credentials;
        no activation or current-version filter may hide retained ciphertext.
        A KMS provider cannot open local ciphertext either. Local providers
        also refuse KMS rows; KMS-to-KMS identifiers retain the provider's own
        decrypt semantics (a configured alias need not equal its returned ARN).
        """
        providers = [p for p in (self._current, self._previous) if p is not None]
        # The previous key only opens what it wrapped; it is never asked to seal.
        try:
            await asyncio.to_thread(seal_canary, self._current)
        except CustodyUnavailable as exc:
            return Health(ok=False, reason=str(exc))
        if not all(isinstance(p, (LocalKeyFileProvider, AwsKmsProvider)) for p in providers):
            return Health(ok=True)
        local_keys = [p.key_id for p in providers if isinstance(p, LocalKeyFileProvider)]
        kms = any(isinstance(p, AwsKmsProvider) for p in providers)
        for table in await self._carriers():
            if await self._db.fetch_value(
                f"SELECT EXISTS (SELECT 1 FROM {{{{tables.{table}}}}} "
                "WHERE NOT (key_id = ANY($1::text[]) OR ($2 AND key_id NOT LIKE 'local:%')))",
                local_keys,
                kms,
            ):
                return Health(ok=False, reason="retained ciphertext requires another custody key")
        return Health(ok=True)

    async def rotate(self, *, batch: int = 200) -> int:
        """Rewrap every carrier's data keys from the previous key to the
        current one; the number rewrapped. Values already under the current
        key, and rows changed or erased meanwhile, are left as they are."""
        if self._previous is None:
            return 0
        current = self._current
        if isinstance(current, AwsKmsProvider):
            arn = await asyncio.to_thread(lambda: current.arn)
            stale, argument = "(key_id LIKE 'local:%' OR key_id <> $1)", arn
        else:
            stale, argument = "key_id <> $1", current.key_id
        carriers = await self._carriers()
        if not await self._report_rotation(carriers, stale, argument):
            return 0
        moved = 0
        for carrier in carriers:
            select, key, context = _ROTATION[carrier]
            after: tuple[Any, ...] = ()
            while True:
                columns = [c.strip() for c in key.split(",")]
                resume = ""
                if after:
                    marks = ", ".join(f"${i}" for i in range(2, 2 + len(after)))
                    resume = f" AND ({key}) > ({marks})"
                rows = await self._db.fetch_all(
                    f"{select} WHERE {stale}{resume} ORDER BY {key} LIMIT {batch}",
                    argument,
                    *after,
                )
                for row in rows:
                    moved += await self._rewrap_row(carrier, columns, row, context(row))
                if len(rows) < batch:
                    break
                after = tuple(rows[-1][c] for c in columns)
        await self._report_rotation(carriers, stale, argument)
        return moved

    async def _report_rotation(self, carriers: list[str], stale: str, argument: str) -> int:
        """Log, value-free, how many rows still name another key, by carrier;
        and once, that none does. Returns how many do."""
        counts = {}
        for carrier in carriers:
            select = _ROTATION[carrier][0]
            counts[carrier] = await self._db.fetch_value(
                f"SELECT count(*) FROM ({select} WHERE {stale}) AS pending", argument
            )
        pending = sum(counts.values())
        if pending:
            by_carrier = ", ".join(f"{c} {n}" for c, n in counts.items() if n)
            _LOG.info("custody rotation pending: %d rows (%s)", pending, by_carrier)
        elif not self._rotation_complete:
            self._rotation_complete = True
            _LOG.info("custody rotation complete: no stored row names the previous key")
        return pending

    async def _rewrap_row(
        self, carrier: str, columns: list[str], row: Any, context: SealContext
    ) -> int:
        assert isinstance(self._provider, RotatingProvider)
        sealed = SealedValue(
            key_id=row["key_id"],
            wrapped_key=bytes(row["wrapped_key"]),
            nonce=bytes(row["nonce"]),
            ciphertext=bytes(row["ciphertext"]),
        )
        try:
            source = self._provider.opening(sealed.key_id)
        except ValueError:
            raise CustodyUnavailable("retained ciphertext requires another custody key") from None
        moved = await asyncio.to_thread(rewrap, source, self._current, context, sealed)
        where = " AND ".join(f"{c} = ${i}" for i, c in enumerate(columns, start=5))
        updated = await self._db.fetch_value(
            f"UPDATE {{{{tables.{carrier}}}}} SET key_id = $1, wrapped_key = $2"
            f" WHERE key_id = $3 AND wrapped_key = $4 AND {where} RETURNING 1",
            moved.key_id,
            moved.wrapped_key,
            sealed.key_id,
            sealed.wrapped_key,
            *(row[c] for c in columns),
        )
        return 1 if updated else 0

    async def _carriers(self) -> list[str]:
        """Every table holding ciphertext under the custody key (design §5.2).

        The sealed requests' table belongs to the dispatch migrations; a
        database without it holds none."""
        carriers = ["sealed_versions", "run_redaction_pins"]
        if await self._db.fetch_value(
            "SELECT to_regclass($1) IS NOT NULL",
            self._db.prepare_query("{{tables.broker_repeat_requests}}"),
        ):
            carriers.append("broker_repeat_requests")
        return carriers



async def active_onepassword_version(
    tx: TransactionManager, installation_id: str, team_id: str
) -> int | None:
    """The version of the team's confirmed 1Password token, or None while the
    team has connected none. An unlocked read: a writer locks the row itself."""
    return await tx.fetch_value(
        "SELECT active_version FROM {{tables.onepassword_credentials}}"
        " WHERE installation_id=$1 AND team_id=$2",
        installation_id,
        team_id,
    )


async def destroy_rows(tx: TransactionManager, context: SealContext) -> None:
    """Delete one version's custody rows: its pins, its sealed value, and a
    reference's binding. Applied again, it changes nothing."""
    await run_pin_store.discard_secret(
        tx,
        installation_id=context.installation_id,
        team_id=context.team_id,
        secret_id=context.secret_id,
        version=context.version,
        backend_credential=context.secret_id == BACKEND_CREDENTIAL_ID,
    )
    await tx.execute(
        "DELETE FROM {{tables.sealed_versions}}"
        " WHERE installation_id = $1 AND team_id = $2 AND secret_id = $3 AND version = $4",
        context.installation_id,
        context.team_id,
        context.secret_id,
        context.version,
    )
    await tx.execute(
        "UPDATE {{tables.onepassword_versions}} SET binding=NULL,"
        " destroyed_at=COALESCE(destroyed_at,NOW())"
        " WHERE installation_id=$1 AND team_id=$2 AND secret_id=$3 AND version=$4",
        context.installation_id,
        context.team_id,
        context.secret_id,
        context.version,
    )

def _sealed_context(row: Any) -> SealContext:
    return SealContext(row["installation_id"], row["team_id"], row["secret_id"], row["version"])


# Each carrier's rows, the columns that identify one, and the context its
# data key is bound to (design §5.2).
_ROTATION: dict[str, tuple[str, str, Any]] = {
    "sealed_versions": (
        "SELECT installation_id, team_id, secret_id, version, key_id, wrapped_key, nonce,"
        " ciphertext FROM {{tables.sealed_versions}}",
        "installation_id, team_id, secret_id, version",
        _sealed_context,
    ),
    "run_redaction_pins": (
        "SELECT installation_id, team_id, secret_id, version, dispatch_id, key_id, wrapped_key,"
        " nonce, ciphertext FROM {{tables.run_redaction_pins}}",
        "dispatch_id, secret_id",
        lambda row: key_context(_sealed_context(row), row["dispatch_id"]),
    ),
    "broker_repeat_requests": (
        "SELECT * FROM (SELECT r.dispatch_id, u.installation_id, u.team_id, r.key_id,"
        " r.wrapped_key, r.nonce, r.ciphertext FROM {{tables.broker_repeat_requests}} r"
        " JOIN {{tables.use_contexts}} u USING (dispatch_id)) AS carrier",
        "dispatch_id",
        lambda row: request_context(row["installation_id"], row["team_id"], row["dispatch_id"]),
    ),
}
