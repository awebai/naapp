"""The production root advertises only tools it answers.

Every tool in the manifest the production root serves, called by an
installed member through the dashboard (which reaches every declared tool,
whatever its invocation contexts), reaches a handler: none answers 501.
"""

from aweb_naapp_testing import attested
from nacl.signing import SigningKey

from tests.test_production_bootstrap import root as root


async def test_every_tool_the_production_root_advertises_is_answered(root, registry):
    _, client, configured, member, *_ = root
    origin = configured.public_origin
    issuer, custodian = SigningKey.generate(), "console.secrets.test"
    await registry.add_custody(member, custodian_id=custodian, issuer=issuer)
    served = await client.get(origin + "/aweb-app.json")
    assert served.status_code == 200
    tools = served.json()["tools"]
    assert tools

    unanswered = []
    for tool in tools:
        path = tool["path"]
        while "{" in path:
            start = path.index("{")
            path = path[:start] + "0" * 32 + path[path.index("}", start) + 1 :]
        body = b"" if tool["method"] == "GET" else b"{}"
        headers = attested(
            member,
            member.headers(aud=origin, method=tool["method"], path=path, body=body),
            issuer=issuer,
            custodian_id=custodian,
            channel="dashboard",
        )
        if body:
            headers |= {"Content-Type": "application/json"}
        response = await client.request(
            tool["method"], origin + path, content=body, headers=headers
        )
        # Team-auth admitted the call, so a 501 below is the tool's own answer.
        assert response.status_code != 401, (tool["name"], response.text)
        detail = response.json().get("detail")
        assert not (isinstance(detail, dict) and detail.get("code") == "tool_context_denied")
        if response.status_code == 501:
            unanswered.append(tool["name"])

    assert unanswered == []
