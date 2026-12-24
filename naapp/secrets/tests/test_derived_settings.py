"""Deployment bounds do not silently admit a fractional or boolean lifetime."""

import pytest
from aweb_naapp.egress import InternalDestinations
from pydantic import ValidationError

from aweb_secrets.config import SecretsSettings

# The settings each test builds name their registry: the app has no default one.
REGISTRY = {"awid_registry_url": "https://registry.example.test"}


def test_default_lifetime_and_network_policy_are_bounded():
    settings = SecretsSettings(_env_file=None, **REGISTRY)
    assert settings.derived_max_ttl_s == 3600
    assert settings.internal_destinations is InternalDestinations.DISABLED


def test_deployment_can_tighten_lifetime_and_explicitly_enable_internal_destinations(monkeypatch):
    monkeypatch.setenv("SECRETS_DERIVED_MAX_TTL_S", "60")
    monkeypatch.setenv("SECRETS_INTERNAL_DESTINATIONS", "allowed")
    settings = SecretsSettings(_env_file=None, **REGISTRY)
    assert settings.derived_max_ttl_s == 60
    assert settings.internal_destinations is InternalDestinations.ALLOWED


@pytest.mark.parametrize("cap", [True, False, 0, -1, 1.5, "1.5", "1.0", "invalid"])
def test_invalid_lifetime_fails_configuration(cap):
    with pytest.raises(ValidationError):
        SecretsSettings(derived_max_ttl_s=cap, _env_file=None, **REGISTRY)


def test_an_env_file_in_the_working_directory_is_not_configuration(tmp_path, monkeypatch) -> None:
    # Only the environment configures the app: a .env in whatever directory the
    # process starts in (a developer's, another app's) does not.
    from aweb_secrets.config import SecretsSettings

    (tmp_path / ".env").write_text("SECRETS_AWID_REGISTRY_URL=https://planted.example\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("SECRETS_AWID_REGISTRY_URL", raising=False)

    with pytest.raises(ValidationError) as caught:
        SecretsSettings()
    assert {error["loc"][0] for error in caught.value.errors()} == {"awid_registry_url"}
