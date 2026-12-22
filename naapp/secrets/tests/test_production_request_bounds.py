"""The production root bounds a tool request's body before it checks the signature.

An unauthenticated caller can't make the service hold an arbitrarily large
body in memory: an oversized body is refused while it is still being read.
"""

from tests.test_production_bootstrap import root as root

CHUNK = 64 * 1024
OFFERED = 32 * 1024 * 1024


async def test_an_oversized_body_is_refused_before_it_is_read_whole(root):
    _, client, configured, member, *_ = root
    origin = configured.public_origin
    path = "/v1/secrets/any/requests"
    # Correctly shaped team-auth headers, signed over a different body.
    headers = member.headers(aud=origin, method="POST", path=path, body=b"{}")
    consumed = 0

    async def body():
        nonlocal consumed
        while consumed < OFFERED:
            consumed += CHUNK
            yield b" " * CHUNK

    response = await client.post(
        origin + path,
        content=body(),
        headers=headers | {"Content-Type": "application/json"},
    )

    assert response.status_code == 413, response.text
    assert consumed < OFFERED
