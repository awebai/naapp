"""The member check runs before commit and a refusal rolls the write back."""

import pytest
from fastapi import HTTPException

from aweb_naapp.runtime.member_standing import member_write


@pytest.mark.parametrize("allowed", [True, False])
async def test_member_write_verifies_standing_before_commit(test_db_factory, allowed):
    db = await test_db_factory.create_db(suffix="member_write")
    await db.execute("CREATE TABLE {{tables.effects}} (id int PRIMARY KEY)")
    steps = []

    def check_standing():
        assert steps == ["write"]
        steps.append("checked")
        if not allowed:
            raise HTTPException(status_code=403, detail={"code": "standing_denied"})

    async def write():
        async with member_write(db, check_standing) as tx:
            await tx.execute("INSERT INTO {{tables.effects}} VALUES (1)")
            steps.append("write")

    if allowed:
        await write()
    else:
        with pytest.raises(HTTPException) as refusal:
            await write()
        assert refusal.value.detail == {"code": "standing_denied"}

    assert steps == ["write", "checked"]
    assert await db.fetch_value("SELECT count(*) FROM {{tables.effects}}") == int(allowed)
