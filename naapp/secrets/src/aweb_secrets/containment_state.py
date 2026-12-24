"""Local kill switch checked under the shared installation fence."""

from uuid import UUID

from pgdbm.core import TransactionManager

from aweb_secrets import run_pin_store


class ContainmentRefused(Exception):
    def __init__(self, code: str, status: int = 403) -> None:
        super().__init__(code)
        self.code = code
        self.status = status


async def require_enabled(tx: TransactionManager, installation_id: str, team_id: str) -> None:
    """Called under the installation fence at admission and dispatch."""
    disabled = await tx.fetch_value(
        "SELECT disabled_at IS NOT NULL FROM {{tables.containment_installations}}"
        " WHERE installation_id=$1 AND team_id=$2 FOR SHARE",
        installation_id,
        team_id,
    )
    if disabled:
        raise ContainmentRefused("installation_disabled")


async def end_installation_period(
    tx: TransactionManager,
    installation_id: str,
    team_id: str,
    *,
    enabled_id: UUID | None = None,
) -> UUID | None:
    """What disabling an installation is, for the act and for its restore
    reducer alike: its disabled row written and its pins discarded. Returns
    the id of the enabled period it ended, None, touching nothing, when the
    installation was already disabled.

    A row is made at the first disable, with the id migration 012 derives for
    the installation's first enabled period. With ``enabled_id``, the restore
    reducer's call, a row in another period is left untouched, and a missing
    row is made disabled under that id: closed, even for an installation the
    restored content does not hold."""
    ended = await tx.fetch_value(
        "INSERT INTO {{tables.containment_installations}} AS c"
        " (installation_id, team_id, disabled_at, enabled_id) VALUES ($1, $2, NOW(), $3)"
        " ON CONFLICT (installation_id, team_id) DO UPDATE SET disabled_at = NOW()"
        " WHERE c.disabled_at IS NULL AND ($3::uuid IS NULL OR c.enabled_id = $3)"
        " RETURNING enabled_id",
        installation_id,
        team_id,
        enabled_id,
    )
    if ended is not None:
        await run_pin_store.discard_installation(
            tx, installation_id=installation_id, team_id=team_id
        )
    return ended
