from __future__ import annotations

import secrets

import pytest
from awid.did import did_key_from_signing_key
from awid.federation_errors import FederationAuthorityError
from pydantic import Field, ValidationError
from pydantic_settings import SettingsConfigDict

from aweb_naapp.runtime.settings import NaappSettings
from aweb_naapp.runtime.team_auth import (
    MAX_TEAM_FACTS_TTL_SECONDS,
    MAX_TIMESTAMP_SKEW_SECONDS,
    DidAwProfile,
)


class ExampleSettings(NaappSettings):
    model_config = SettingsConfigDict(env_prefix="EXAMPLE_")
    awid_registry_url: str = Field(default="https://registry.example.test")

    database_url: str = Field(default="postgresql://localhost/example")
    public_origin: str = Field(default="https://example.test")
    app_id: str = Field(default="example")


def _settings(**values: object) -> ExampleSettings:
    return ExampleSettings(_env_file=None, **values)


def test_app_subclass_supplies_its_own_defaults() -> None:
    settings = _settings()
    assert settings.app_id == "example"
    assert settings.database_url == "postgresql://localhost/example"
    assert settings.public_origin == "https://example.test"


def test_app_subclass_reads_its_own_env_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXAMPLE_PUBLIC_ORIGIN", "https://example.example.test")
    monkeypatch.setenv("EXAMPLE_APP_EMIT_KID", "example:emit-1")
    monkeypatch.setenv("EXAMPLE_DB_POOL_MIN_CONNECTIONS", "2")
    monkeypatch.setenv("EXAMPLE_DB_POOL_MAX_CONNECTIONS", "4")
    monkeypatch.setenv("PUBLIC_ORIGIN", "https://unprefixed.test")
    settings = _settings()
    assert settings.public_origin == "https://example.example.test"
    assert settings.app_emit_kid == "example:emit-1"
    assert (settings.db_pool_min_connections, settings.db_pool_max_connections) == (2, 4)


def test_shared_settings_need_the_app_specific_values(monkeypatch: pytest.MonkeyPatch) -> None:
    # The base has no env_prefix, so it would read these bare names.
    for name in ("DATABASE_URL", "PUBLIC_ORIGIN", "APP_ID", "AWID_REGISTRY_URL"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ValidationError) as caught:
        NaappSettings(_env_file=None)
    missing = {error["loc"][0] for error in caught.value.errors()}
    # No default registry: an app that names none would silently trust one it
    # never chose.
    assert missing == {"database_url", "public_origin", "app_id", "awid_registry_url"}


def test_the_did_aw_current_key_is_required_unless_the_app_observes(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _settings().did_aw_profile is DidAwProfile.REQUIRE
    monkeypatch.setenv("EXAMPLE_DID_AW_PROFILE", "observe")
    assert _settings().did_aw_profile is DidAwProfile.OBSERVE
    with pytest.raises(ValidationError):
        _settings(did_aw_profile="certificate")


def test_standing_key_pins_require_canonical_https_registry_origins() -> None:
    key = did_key_from_signing_key(bytes(32))
    pins = {"https://api.awdid.org": key}
    assert _settings(AWEB_STANDING_KEY_PINS=pins).standing_key_pins == pins

    with pytest.raises(ValidationError, match="canonical HTTPS registry origins"):
        _settings(AWEB_STANDING_KEY_PINS={"https://*.registry.example.test": key})
    with pytest.raises(ValidationError, match="Ed25519 did:key"):
        _settings(AWEB_STANDING_KEY_PINS={"https://api.awdid.org": "not a did:key"})


def test_standing_key_pins_keep_the_registry_literal_address_restriction() -> None:
    key = did_key_from_signing_key(bytes(32))
    with pytest.raises(FederationAuthorityError):
        _settings(AWEB_STANDING_KEY_PINS={"https://192.0.2.5": key})


def test_db_pool_is_modest_by_default() -> None:
    settings = _settings()
    assert settings.db_pool_min_connections == 1
    assert settings.db_pool_max_connections == 5
    assert settings.db_statement_cache_size == 0


def test_db_pool_rejects_max_below_min() -> None:
    with pytest.raises(ValidationError):
        _settings(db_pool_min_connections=5, db_pool_max_connections=4)


def test_emit_is_disabled_by_default() -> None:
    settings = _settings()
    assert settings.app_events_origin is None
    assert settings.app_emit_kid is None
    assert settings.app_emit_key_seed_hex is None


def test_service_token_is_trimmed_and_blank_means_none(monkeypatch: pytest.MonkeyPatch) -> None:
    token = secrets.token_urlsafe(24)
    monkeypatch.setenv("EXAMPLE_AWID_SERVICE_TOKEN", "  " + token + "  ")
    assert _settings().awid_service_token == token
    monkeypatch.setenv("EXAMPLE_AWID_SERVICE_TOKEN", "  ")
    assert _settings().awid_service_token is None


def test_service_token_shorter_than_32_bytes_is_rejected() -> None:
    with pytest.raises(ValidationError):
        _settings(awid_service_token=secrets.token_hex(15) + "a")
    assert _settings(awid_service_token="x" * 32).awid_service_token == "x" * 32


def test_credentials_are_kept_out_of_repr() -> None:
    token = secrets.token_urlsafe(24)
    seed_hex = secrets.token_hex(32)
    text = repr(_settings(awid_service_token=token, app_emit_key_seed_hex=seed_hex))
    assert token not in text
    assert seed_hex not in text


def test_auth_cache_ttl_defaults_to_the_verifier_limit_and_cannot_exceed_it() -> None:
    assert _settings().auth_cache_ttl_seconds == MAX_TEAM_FACTS_TTL_SECONDS
    assert _settings(auth_cache_ttl_seconds=1).auth_cache_ttl_seconds == 1
    with pytest.raises(ValidationError):
        _settings(auth_cache_ttl_seconds=MAX_TEAM_FACTS_TTL_SECONDS + 1)


def test_timestamp_skew_cannot_exceed_the_verifier_limit() -> None:
    assert (
        _settings(timestamp_skew_seconds=MAX_TIMESTAMP_SKEW_SECONDS).timestamp_skew_seconds == 300
    )
    with pytest.raises(ValidationError):
        _settings(timestamp_skew_seconds=MAX_TIMESTAMP_SKEW_SECONDS + 1)


def test_signed_body_bound_defaults_to_eight_mib() -> None:
    assert _settings().team_auth_max_request_bytes == 8 << 20


@pytest.mark.parametrize("bound", [0, -1])
def test_signed_body_bound_must_be_positive(bound: int) -> None:
    with pytest.raises(ValidationError):
        _settings(team_auth_max_request_bytes=bound)


def test_an_env_file_in_the_working_directory_is_not_an_apps_configuration(
    tmp_path, monkeypatch
) -> None:
    # Apps build on these settings, some when they are imported: a .env in
    # whatever directory the process starts in must not configure them.
    from pydantic_settings import SettingsConfigDict

    from aweb_naapp.runtime.settings import NaappSettings

    class ProbeSettings(NaappSettings):
        model_config = SettingsConfigDict(env_prefix="PROBE_")

    (tmp_path / ".env").write_text("PROBE_AWID_REGISTRY_URL=https://planted.example\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("PROBE_AWID_REGISTRY_URL", raising=False)

    with pytest.raises(ValidationError) as caught:
        ProbeSettings(database_url="postgresql://localhost/probe", public_origin="https://probe.test", app_id="probe")

    assert {error["loc"][0] for error in caught.value.errors()} == {"awid_registry_url"}
