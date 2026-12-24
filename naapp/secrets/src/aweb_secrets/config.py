"""secrets' configuration: the shared naapp settings under the ``SECRETS_`` prefix,
plus the console's own origin."""

from __future__ import annotations

from pathlib import Path
from typing import Literal, Self

from aweb_naapp.egress import InternalDestinations
from aweb_naapp.runtime.settings import NaappSettings
from pydantic import Field, field_validator, model_validator
from pydantic_settings import SettingsConfigDict

from aweb_secrets.response_capacity import (
    DEFAULT_RESPONSE_BUDGET_BYTES,
    DEFAULT_TEAM_RESPONSE_BUDGET_BYTES,
)
from aweb_secrets.response_limits import MAX_RESPONSE_BYTES


class SecretsSettings(NaappSettings):
    model_config = SettingsConfigDict(env_prefix="SECRETS_", env_file=None, extra="ignore")

    database_url: str = Field(default="postgresql://localhost/secrets")
    # The agent API origin: team-auth only, no cookies.
    public_origin: str = Field(default="http://127.0.0.1:8770")
    # The human console origin: passkey sessions only, never team-auth. The
    # WebAuthn relying party is this exact host.
    console_origin: str = Field(default="http://127.0.0.1:8771")
    # Configure only a header overwritten by the deployment's trusted proxy.
    # Unset keeps the login limiter keyed on the TCP peer.
    client_address_header: str | None = None
    app_id: str = Field(default="secrets")

    # Applied both when recording a child and at every later authority fence.
    derived_max_ttl_s: int = Field(default=3600, gt=0)
    internal_destinations: InternalDestinations = InternalDestinations.DISABLED

    @field_validator("derived_max_ttl_s", mode="before")
    @classmethod
    def positive_integer_cap(cls, value):
        if isinstance(value, str) and value.isascii() and value.isdecimal():
            value = int(value)
        if type(value) is not int:
            raise ValueError("derived_max_ttl_s must be a positive integer")
        return value


class ServiceSettings(SecretsSettings):
    """Inputs to the production root; private material is supplied only by file."""

    custody_key_file: Path | None = None
    kms_key_id: str | None = None
    kms_region: str | None = None
    # A custody-key rotation's previous key-encryption key (aweb-acyp): it
    # only opens what it wrapped until every carrier is rewrapped.
    previous_custody_key_file: Path | None = None
    previous_kms_key_id: str | None = None
    # The custody restore ledger's database (aweb-acyp): every allocated and
    # destroyed version, reapplied before a restored database serves. It must
    # be a database of its own, never restored from a content backup.
    custody_ledger_database_url: str = Field(repr=False)
    # The longest a content backup is kept. A ledger entry is pruned once it
    # is this old; a content database older than the pruning is refused.
    max_backup_age_seconds: int = Field(gt=0)
    secret_request_key_file: Path
    secret_params_key_file: Path
    response_key_file: Path
    runner_service_key_file: Path
    # Mail is optional: with none of host, username, password file and sender
    # set, Secrets runs without mail and refuses, by name, every act that
    # owes some (aweb-aekf). Half-set mail still refuses at start.
    email_smtp_host: str | None = None
    email_smtp_port: int = Field(default=587, gt=0, le=65535)
    email_tls: Literal["starttls", "implicit"] = "starttls"
    email_username: str | None = None
    email_password_file: Path | None = None
    email_from: str | None = None
    email_ca_file: Path | None = None
    egress_ca_file: Path | None = None
    broker_max_dispatch_seconds: int = Field(default=30, gt=0)
    broker_response_budget_bytes: int = Field(
        default=DEFAULT_RESPONSE_BUDGET_BYTES, ge=MAX_RESPONSE_BYTES
    )
    broker_team_response_budget_bytes: int = Field(
        default=DEFAULT_TEAM_RESPONSE_BUDGET_BYTES, ge=MAX_RESPONSE_BYTES
    )
    sweep_margin_seconds: int = Field(default=5, gt=0)
    sweep_interval_seconds: int = Field(default=15, gt=0)
    # How long after the original call its sealed request is kept for the one
    # automatic repeat (design/secrets.md §11.4). Past it nothing is repeated.
    broker_repeat_ceiling_seconds: int = Field(default=300, ge=60, le=900)
    runner_assignment_ttl_seconds: int = Field(default=60, ge=1, le=300)
    runner_claim_wait_seconds: int = Field(default=1, ge=0, le=30)
    # How long an admitted run waits for a runner's claim before recovery
    # closes it. The floor is above the runner's longest retry backoff (30 s)
    # plus the longest claim wait (30 s).
    run_claim_ttl_seconds: int = Field(default=900, ge=60, le=86400)

    @model_validator(mode="after")
    def team_share_within_the_process_budget(self) -> Self:
        if self.broker_team_response_budget_bytes > self.broker_response_budget_bytes:
            raise ValueError(
                "broker_team_response_budget_bytes must not exceed broker_response_budget_bytes"
            )
        return self

    @model_validator(mode="after")
    def repeat_ceiling_reaches_the_longest_delay(self) -> Self:
        # The original can be swept unknown at max dispatch plus the margin,
        # waits up to 60 s, and the repeat runs on the next recovery pass.
        reach = (
            self.broker_max_dispatch_seconds
            + self.sweep_margin_seconds
            + 60
            + self.sweep_interval_seconds
        )
        if self.broker_repeat_ceiling_seconds <= reach:
            raise ValueError(
                "broker_repeat_ceiling_seconds must exceed broker_max_dispatch_seconds"
                " + sweep_margin_seconds + 60 + sweep_interval_seconds"
            )
        return self

    @model_validator(mode="after")
    def one_custody_provider(self) -> Self:
        if (self.custody_key_file is None) == (self.kms_key_id is None):
            raise ValueError("configure exactly one of custody_key_file and kms_key_id")
        if self.previous_custody_key_file is not None and self.previous_kms_key_id is not None:
            raise ValueError(
                "configure at most one of previous_custody_key_file and previous_kms_key_id"
            )
        return self
