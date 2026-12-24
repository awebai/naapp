"""The owner picks a 1Password vault, item and fields from lists (aweb-aejy, head A).

Design-credentials-in-one-organisation.md s.6: "pick vault, item and fields from
lists; today the owner types 26-character IDs". The lists are read with the
team's confirmed service-account token; only names and IDs reach the browser,
never a field value or the token.

The production root runs unchanged; only 1Password's Client boundary is a
double that returns SDK types. This is not a live-vault proof: that waits for
the real test vault.
"""

import secrets
from datetime import UTC, datetime

from onepassword import (
    Client,
    ItemCategory,
    ItemField,
    ItemFieldType,
    ItemOverview,
    ItemState,
    VaultOverview,
    VaultType,
)

from aweb_secrets.custody import Custody, LocalKeyFileProvider, encode_value
from tests.custody.test_onepassword import ITEM, VAULT, sdk_item
from tests.test_production_bootstrap import enrolled_owner
from tests.test_production_bootstrap import root as root

OTHER_VAULT = "c" * 26
OTHER_ITEM = "d" * 26


def _now() -> str:
    # The SDK parses RFC 3339 strings, as 1Password returns them.
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _vault(vault_id, title):
    now = _now()
    return VaultOverview(
        id=vault_id, title=title, description="", vault_type=VaultType.USERCREATED,
        active_item_count=1, content_version=1, attribute_version=1,
        created_at=now, updated_at=now,
    )


def _item(item_id, title, vault_id=VAULT):
    now = _now()
    return ItemOverview(
        id=item_id, title=title, category=ItemCategory.APICREDENTIALS, vault_id=vault_id,
        websites=[], tags=[], created_at=now, updated_at=now, state=ItemState.ACTIVE,
    )


class Vault:
    """1Password's Client boundary: two vaults, one item with three fields."""

    def __init__(self, token):
        self.token = token
        self.value = secrets.token_urlsafe(32)
        self.vaults = self
        self.items = Items(self)

    async def authenticate(self, *, auth, integration_name, integration_version):
        if auth != self.token:
            raise AssertionError("the picker did not use the team's confirmed token")
        return self

    async def list(self, params=None):
        return [_vault(VAULT, "Agents"), _vault(OTHER_VAULT, "Finance")]


class Items:
    def __init__(self, vault):
        self.vault = vault

    async def list(self, vault_id, *filters):
        assert vault_id == VAULT
        return [_item(ITEM, "Payments API"), _item(OTHER_ITEM, "Search API")]

    async def get(self, vault_id, item_id):
        assert (vault_id, item_id) == (VAULT, ITEM)
        return sdk_item(
            [
                ItemField(
                    id="credential", title="API key", field_type=ItemFieldType.CONCEALED,
                    value=self.vault.value,
                ),
                ItemField(
                    id="username", title="Account", field_type=ItemFieldType.TEXT,
                    value="payments-bot",
                ),
            ]
        )


async def _connected(root) -> str:
    """The team's 1Password token, confirmed (fixture state, as approval_request seeds it)."""
    service, _, configured, member, installed, *_ = root
    token = secrets.token_hex(16)
    db = service.runtime.db()
    custody = Custody(LocalKeyFileProvider(configured.custody_key_file), db)
    async with db.transaction() as tx:
        staged = await custody.stage_backend_credential(
            tx, installation_id=installed["installation_id"], team_id=member.team_id,
            value=encode_value("bearer", {"value": token}),
        )
        await tx.execute(
            "UPDATE {{tables.onepassword_credentials}} SET active_version=$3"
            " WHERE installation_id=$1 AND team_id=$2",
            installed["installation_id"], member.team_id, staged.version,
        )
    return token


def _browse(root) -> str:
    _, _, configured, _, installed, *_ = root
    return configured.console_origin + (
        f"/installations/{installed['installation_id']}/onepassword/browse"
    )


async def test_the_owner_picks_vault_then_item_then_fields_by_name(root, monkeypatch):
    _, client, *_ = root
    vault = Vault(await _connected(root))
    monkeypatch.setattr(Client, "authenticate", vault.authenticate)
    owner = await enrolled_owner(root)
    headers = {"X-CSRF-Token": owner.csrf_token}

    vaults = await client.post(_browse(root), json={}, headers=headers)
    items = await client.post(_browse(root), json={"vault_id": VAULT}, headers=headers)
    fields = await client.post(
        _browse(root), json={"vault_id": VAULT, "item_id": ITEM}, headers=headers
    )

    assert vaults.status_code == 200, vaults.text
    assert vaults.json() == {
        "vaults": [{"id": VAULT, "title": "Agents"}, {"id": OTHER_VAULT, "title": "Finance"}]
    }
    assert items.json() == {
        "items": [{"id": ITEM, "title": "Payments API"}, {"id": OTHER_ITEM, "title": "Search API"}]
    }
    assert fields.json() == {
        "fields": [{"id": "credential", "title": "API key"}, {"id": "username", "title": "Account"}]
    }
    for response in (vaults, items, fields):
        if vault.value in response.text or "payments-bot" in response.text:
            raise AssertionError("a 1Password field value reached the browser")
        if vault.token in response.text:
            raise AssertionError("the service-account token reached the browser")


async def test_a_token_retired_between_the_read_and_the_open_is_never_used(root, monkeypatch):
    # A rotation lands after the owner's transaction read the active version
    # and before the token is opened. The retired token must be refused at the
    # open itself; the owner retries and gets the new one.
    from contextlib import asynccontextmanager

    service, client, configured, member, installed, *_ = root
    retired = await _connected(root)
    vault = Vault(retired)
    used = []

    async def recorded(*, auth, integration_name, integration_version):
        used.append(auth)
        return vault

    monkeypatch.setattr(Client, "authenticate", recorded)
    owner = await enrolled_owner(root)
    db = service.runtime.db()
    original = db.transaction
    state = {"read": False, "rotated": False, "current": None}

    async def rotate():
        custody = Custody(LocalKeyFileProvider(configured.custody_key_file), db)
        state["current"] = secrets.token_hex(16)
        async with original() as tx:
            staged = await custody.stage_backend_credential(
                tx, installation_id=installed["installation_id"], team_id=member.team_id,
                value=encode_value("bearer", {"value": state["current"]}),
            )
            await tx.execute(
                "UPDATE {{tables.onepassword_credentials}} SET active_version=$3"
                " WHERE installation_id=$1 AND team_id=$2",
                installed["installation_id"], member.team_id, staged.version,
            )

    @asynccontextmanager
    async def transaction(*args, **kwargs):
        async with original(*args, **kwargs) as tx:
            fetch_value = tx.fetch_value

            async def watched(query, *params, **options):
                if "active_version FROM" in query and "onepassword_credentials" in query:
                    state["read"] = True
                return await fetch_value(query, *params, **options)

            tx.fetch_value = watched
            yield tx
        if state["read"] and not state["rotated"]:
            state["rotated"] = True
            await rotate()

    monkeypatch.setattr(db, "transaction", transaction)
    headers = {"X-CSRF-Token": owner.csrf_token}

    first = await client.post(_browse(root), json={}, headers=headers)
    monkeypatch.setattr(db, "transaction", original)
    again = await client.post(_browse(root), json={}, headers=headers)

    assert state["rotated"]
    assert retired not in used
    assert first.status_code == 503 and first.json() == {"detail": "onepassword_unavailable"}
    assert again.status_code == 200 and used == [state["current"]]


async def test_the_picker_needs_a_confirmed_token(root, monkeypatch):
    _, client, *_ = root
    owner = await enrolled_owner(root)

    refused = await client.post(
        _browse(root), json={}, headers={"X-CSRF-Token": owner.csrf_token}
    )

    assert refused.status_code == 409
    assert refused.json() == {"detail": "onepassword_not_connected"}


async def test_the_picker_is_for_a_signed_in_owner_only(root, monkeypatch):
    _, client, *_ = root
    vault = Vault(await _connected(root))
    monkeypatch.setattr(Client, "authenticate", vault.authenticate)

    refused = await client.post(_browse(root), json={})

    assert refused.status_code in (401, 403)
    assert "Agents" not in refused.text


async def test_a_malformed_id_is_refused_before_1password_is_called(root, monkeypatch):
    _, client, *_ = root
    vault = Vault(await _connected(root))
    calls = []

    async def counted(**kwargs):
        calls.append(kwargs)
        return await vault.authenticate(**kwargs)

    monkeypatch.setattr(Client, "authenticate", counted)
    owner = await enrolled_owner(root)

    refused = await client.post(
        _browse(root), json={"vault_id": "not-a-vault"}, headers={"X-CSRF-Token": owner.csrf_token}
    )

    assert refused.status_code == 400
    assert refused.json()["detail"]["field"] == "vault_id"
    assert "not-a-vault" not in refused.text
    assert calls == []
