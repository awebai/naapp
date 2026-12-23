"""Key-encryption-key providers: protected local key files and AWS KMS."""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from aweb_naapp.key_file import KeyFileError, read_key_file
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .sealing import (
    CustodyUnavailable,
    DataKey,
    KeyProvider,
    SealContext,
    SealedValue,
    additional_data,
)

_KEY_HEX = re.compile(rb"[0-9a-fA-F]{64}\n?")
_NONCE_BYTES = 12


class LocalKeyFileProvider:
    """A key-encryption key held in a local key file: 32 bytes as 64 hex characters.

    The file is read once, when the provider is made, through the shared key
    file checks: it must be a regular file that neither group nor others can
    write. Anything else refuses with :class:`KeyFileError`, so a service
    configured with a bad key file fails at startup."""

    def __init__(self, path: Path) -> None:
        content = read_key_file(path)
        if not _KEY_HEX.fullmatch(content):
            raise KeyFileError(
                f"key file {path} must hold 64 hex characters, optionally newline-terminated"
            )
        self._kek = AESGCM(bytes.fromhex(content.rstrip(b"\n").decode()))
        self.key_id = "local:" + hashlib.sha256(content.rstrip(b"\n").lower()).hexdigest()[:16]

    def __repr__(self) -> str:
        return f"LocalKeyFileProvider(key_id={self.key_id!r})"

    def generate_data_key(self, context: Mapping[str, str]) -> DataKey:
        data_key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(_NONCE_BYTES)
        wrapped = nonce + self._kek.encrypt(nonce, data_key, additional_data(context))
        return DataKey(plaintext=data_key, wrapped=wrapped, key_id=self.key_id)

    def decrypt_data_key(self, wrapped: bytes, key_id: str, context: Mapping[str, str]) -> bytes:
        if key_id != self.key_id:
            raise ValueError("sealed under another key-encryption key")
        nonce, ciphertext = wrapped[:_NONCE_BYTES], wrapped[_NONCE_BYTES:]
        return self._kek.decrypt(nonce, ciphertext, additional_data(context))

    def wrap_data_key(self, data_key: bytes, context: Mapping[str, str]) -> tuple[bytes, str]:
        nonce = os.urandom(_NONCE_BYTES)
        return nonce + self._kek.encrypt(nonce, data_key, additional_data(context)), self.key_id


class AwsKmsProvider:
    """A key-encryption key in AWS KMS, used through GenerateDataKey and Decrypt.

    The bound context is the KMS encryption context, so KMS itself refuses to
    unwrap a data key under any other context, and its audit trail records
    the context of every unwrap."""

    def __init__(
        self, key_id: str, client: Any | None = None, region_name: str | None = None
    ) -> None:
        if client is None:
            import boto3
            from botocore.config import Config

            # Sealing runs while the ingest transaction holds a row lock, so every
            # KMS call is bounded: one attempt plus at most two retries.
            client = boto3.client(
                "kms",
                region_name=region_name,
                config=Config(
                    connect_timeout=2,
                    read_timeout=5,
                    retries={"total_max_attempts": 3, "mode": "standard"},
                ),
            )
        self.key_id = key_id
        self.client = client
        self._arn: str | None = None

    @property
    def arn(self) -> str:
        """The key's ARN, which KMS records as the key id of what it wraps;
        the configured id may be an alias."""
        if self._arn is None:
            self._arn = self.client.describe_key(KeyId=self.key_id)["KeyMetadata"]["Arn"]
        return self._arn

    def __repr__(self) -> str:
        return f"AwsKmsProvider(key_id={self.key_id!r})"

    def generate_data_key(self, context: Mapping[str, str]) -> DataKey:
        response = self.client.generate_data_key(
            KeyId=self.key_id, KeySpec="AES_256", EncryptionContext=dict(context)
        )
        return DataKey(
            plaintext=response["Plaintext"],
            wrapped=response["CiphertextBlob"],
            key_id=response["KeyId"],
        )

    def decrypt_data_key(self, wrapped: bytes, key_id: str, context: Mapping[str, str]) -> bytes:
        response = self.client.decrypt(
            CiphertextBlob=wrapped, KeyId=key_id, EncryptionContext=dict(context)
        )
        return bytes(response["Plaintext"])

    def wrap_data_key(self, data_key: bytes, context: Mapping[str, str]) -> tuple[bytes, str]:
        response = self.client.encrypt(
            KeyId=self.key_id, Plaintext=data_key, EncryptionContext=dict(context)
        )
        return response["CiphertextBlob"], response["KeyId"]

    def re_encrypt(self, wrapped: bytes, key_id: str, context: Mapping[str, str]) -> tuple[bytes, str]:
        """A data key wrapped by another KMS key, wrapped by this one inside KMS:
        the data key never leaves KMS, and the context binds both sides."""
        response = self.client.re_encrypt(
            CiphertextBlob=wrapped,
            SourceKeyId=key_id,
            SourceEncryptionContext=dict(context),
            DestinationKeyId=self.key_id,
            DestinationEncryptionContext=dict(context),
        )
        return response["CiphertextBlob"], response["KeyId"]


def rewrap(
    source: KeyProvider, target: KeyProvider, context: SealContext, sealed: SealedValue
) -> SealedValue:
    """``sealed`` with its data key wrapped by ``target`` in place of ``source``.

    The value's nonce and ciphertext are unchanged, and the data key stays
    bound to ``context``. Between two KMS keys KMS re-encrypts it itself;
    otherwise the data key is unwrapped here for the one call, as for an open."""
    bound = context.bound()
    try:
        if isinstance(source, AwsKmsProvider) and isinstance(target, AwsKmsProvider):
            wrapped, key_id = target.re_encrypt(sealed.wrapped_key, sealed.key_id, bound)
        else:
            data_key = source.decrypt_data_key(sealed.wrapped_key, sealed.key_id, bound)
            wrapped, key_id = target.wrap_data_key(data_key, bound)
    except Exception as exc:
        raise CustodyUnavailable(f"rewrapping failed: {type(exc).__name__}") from None
    return SealedValue(
        key_id=key_id, wrapped_key=wrapped, nonce=sealed.nonce, ciphertext=sealed.ciphertext
    )


class RotatingProvider:
    """The new key-encryption key, with the previous one kept to open what it
    wrapped until every carrier is rewrapped (aweb-acyp).

    New data keys are wrapped by ``current``. A wrapped data key opens under
    the provider it names: a local key by its own id, a KMS key by any KMS
    provider, since KMS reads the key from the ciphertext's key id."""

    def __init__(self, current: KeyProvider, previous: KeyProvider) -> None:
        self.current, self.previous = current, previous
        self.key_id = current.key_id

    def __repr__(self) -> str:
        return f"RotatingProvider(current={self.current!r}, previous={self.previous!r})"

    def generate_data_key(self, context: Mapping[str, str]) -> DataKey:
        return self.current.generate_data_key(context)

    def wrap_data_key(self, data_key: bytes, context: Mapping[str, str]) -> tuple[bytes, str]:
        return self.current.wrap_data_key(data_key, context)

    def decrypt_data_key(self, wrapped: bytes, key_id: str, context: Mapping[str, str]) -> bytes:
        return self.opening(key_id).decrypt_data_key(wrapped, key_id, context)

    def opening(self, key_id: str) -> KeyProvider:
        for provider in (self.current, self.previous):
            if isinstance(provider, LocalKeyFileProvider) and provider.key_id == key_id:
                return provider
        if not key_id.startswith("local:"):
            for provider in (self.current, self.previous):
                if isinstance(provider, AwsKmsProvider):
                    return provider
        raise ValueError("sealed under a key-encryption key this service does not hold")
