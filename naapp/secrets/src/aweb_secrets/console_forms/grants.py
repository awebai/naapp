"""Owner HTTP access drafts; the existing change writer owns all effects."""

from html import escape
from pathlib import Path
from typing import Any

from aweb_naapp.console import ConsoleRoute
from aweb_naapp.egress import CanonicalURL, EgressRefused, InternalDestinations, canonical_url
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response

from aweb_secrets import records
from aweb_secrets.console import _body, _require_json, _text
from aweb_secrets.console_changes import ConsoleChanges, _errors
from aweb_secrets.destination import DestinationInvalid, DestinationRecord, mint_destination_id
from aweb_secrets.grant import GrantRecord, is_secrets_role, mint_grant_id
from aweb_secrets.graph_mailbox import mailbox_changes
from aweb_secrets.operation import MAX_RESPONSE_BYTES, METHODS, SIDE_EFFECTS, OperationTemplate
from aweb_secrets.policy import APPROVALS, IDENTIFIER, Policy
from aweb_secrets.principal import is_did_aw
from aweb_secrets.principal_display import SeenAgent, permanent_agents, principal_html
from aweb_secrets.response_limits import DEFAULT_RESPONSE_BYTES
from aweb_secrets.secret import SecretRecord

# Who may use a credential and where: shared by this form and the one page.
ACCESS_FIELDS = frozenset({
    "who",
    "agents",
    "role",
    "access",
    "destinations",
    "operation_id",
    "method",
    "url",
    "projection",
    "max_bytes",
    "side_effect",
    "approval",
    "capacity",
    "window_s",
})
_FIELDS = ACCESS_FIELDS | {"secret_ref", "reason"}
_MAX_AGENTS = 32
_MAX_DESTINATIONS = 16
_GRAPH_FIELDS = {
    "secret_ref", "mailbox", "mailbox_address", "vault_agents",
    "include_writes", "include_archive", "reason",
}


def access_invalid(field: str, status: int = 400) -> HTTPException:
    # Only emitted before the sole writer is called, never after a commit or delivery.
    return HTTPException(
        status, {"code": "grant_form_invalid", "field": field, "draft_created": False}
    )


def _subjects(body: dict[str, Any], *, team_id: str) -> list[dict[str, str]]:
    """Who may use it (design s.4): the whole team, named permanent agents, or a role."""
    who = body["who"]
    if who == "team":
        return [{"team": team_id}]
    if who == "agents":
        agents = body["agents"]
        if (
            not isinstance(agents, list)
            or not 1 <= len(agents) <= _MAX_AGENTS
            or not all(is_did_aw(agent) for agent in agents)
            or len(set(agents)) != len(agents)
        ):
            raise access_invalid("agents")
        return [{"principal": agent} for agent in agents]
    if who == "role":
        role = body["role"]
        if (
            not isinstance(role, str)
            or not role.startswith("secrets.role.")
            or not is_secrets_role(role)
        ):
            raise access_invalid("role")
        return [{"role": role}]
    raise access_invalid("who")


def _url(value: Any, field: str) -> CanonicalURL:
    try:
        url = canonical_url(value)
    except (ValueError, TypeError, EgressRefused):
        raise access_invalid(field) from None
    if url.query or "*" in url.path:
        raise access_invalid(field)
    return url


def _destination(
    secret_id: str, url: CanonicalURL, path: str, methods: list[str], *, max_bytes: int,
    header_allow: list[str], field: str,
) -> dict[str, Any]:
    destination = {
        "v": 1,
        "destination_id": mint_destination_id(),
        "secret_id": secret_id,
        "scheme": "https",
        "host": url.host,
        "port": url.port,
        "path": path,
        "methods": methods,
        "query_rules": {},
        "header_allow": header_allow,
        "network": "public",
        "cidr": None,
        "response_max_bytes": max_bytes,
    }
    try:
        DestinationRecord.from_after(
            destination, internal_destinations=InternalDestinations.ALLOWED
        )
    except DestinationInvalid:
        raise access_invalid(field) from None
    return destination


def _open_destinations(body: dict[str, Any], *, secret_id: str) -> list[dict[str, Any]]:
    """Hosts and paths an agent's own requests may go to; a path ending in /**
    covers everything below it."""
    entries = body["destinations"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= _MAX_DESTINATIONS:
        raise access_invalid("destinations")
    destinations = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"url", "methods"}:
            raise access_invalid("destinations")
        methods = entry["methods"]
        if (
            not isinstance(methods, list)
            or not methods
            or not all(method in METHODS for method in methods)
            or len(set(methods)) != len(methods)
        ):
            raise access_invalid("destinations")
        value = entry["url"]
        below = isinstance(value, str) and value.endswith("/**")
        url = _url(value[: -len("/**")] if below else value, "destinations")
        path = url.path.rstrip("/") + "/**" if below else url.path
        destinations.append(
            _destination(
                secret_id, url, path, sorted(methods), max_bytes=DEFAULT_RESPONSE_BYTES,
                header_allow=["content-type"], field="destinations",
            )
        )
    return destinations


def access_changes(
    body: dict[str, Any], *, secret: SecretRecord, team_id: str, owner: str
) -> list[dict[str, Any]]:
    """Translate the form into existing, validated creation projections.

    Who: the whole team, named permanent agents or a role. Where: any request
    to the declared hosts and paths, or one fixed HTTP operation at its exact
    destination; a sensitive credential takes the operation only. Digests use
    the domain models; the browser does not author pins.
    """
    subjects = _subjects(body, team_id=team_id)
    access = body["access"]
    if access not in ("requests", "operation"):
        raise access_invalid("access")
    if access == "requests" and secret.sensitivity == "sensitive":
        raise access_invalid("access")
    if body["approval"] not in APPROVALS:
        raise access_invalid("approval")
    for field in ("capacity", "window_s"):
        if type(body[field]) is not int or body[field] < 1:
            raise access_invalid(field)
    secret_id = secret.secret_id
    operation = None
    if access == "requests":
        destinations = _open_destinations(body, secret_id=secret_id)
        pins: list[dict[str, str]] = []
        result_bytes = DEFAULT_RESPONSE_BYTES
    else:
        url = _url(body["url"], "url")
        if not isinstance(body["operation_id"], str) or not IDENTIFIER.fullmatch(
            body["operation_id"]
        ):
            raise access_invalid("operation_id")
        if body["method"] not in METHODS:
            raise access_invalid("method")
        if body["side_effect"] not in SIDE_EFFECTS:
            raise access_invalid("side_effect")
        if type(body["max_bytes"]) is not int or not 1 <= body["max_bytes"] <= MAX_RESPONSE_BYTES:
            raise access_invalid("max_bytes")
        if not isinstance(body["projection"], list):
            raise access_invalid("projection")
        try:
            operation = OperationTemplate.from_after(
                {
                    "v": 1,
                    "secret_id": secret_id,
                    "operation_id": _text(body, "operation_id"),
                    "method": body["method"],
                    "url": {"host": url.host, "port": url.port, "path": url.path},
                    "params": {},
                    "body": None,
                    "headers": {"fixed": {}, "allowed": []},
                    "response": {
                        "projection": body["projection"],
                        "max_bytes": body["max_bytes"],
                        "content_types": ["application/json"],
                    },
                    "side_effect": body["side_effect"],
                    "token_issuing": False,
                    "result_handling": "deny",
                    "store_as_secret": None,
                    "idempotency": None,
                    "reconcile": None,
                    "timeout_s": 10,
                }
            )
        except (ValueError, TypeError):
            raise access_invalid("projection") from None
        pins = [{"operation_id": operation.operation_id, "digest": operation.digest}]
        result_bytes = body["max_bytes"]
        destinations = [
            _destination(
                secret_id, url, url.path, [body["method"]], max_bytes=body["max_bytes"],
                header_allow=[], field="url",
            )
        ]
    open_request = access == "requests"
    # The whole team's agents may be new on every run, so their uses are
    # bounded together; a named agent or a role member is bounded on its own.
    per = "secret" if "team" in subjects[0] else "principal_secret"
    try:
        policy = Policy.from_body(
            {
                "approval": body["approval"],
                # The secret can independently require approval, now or after a
                # confirmed change. Keep its owner approval route available.
                "approvers": ["owner:" + owner],
                "approval_ttl_s": 900,
                "rate": [{"per": per, "capacity": body["capacity"], "window_s": body["window_s"]}],
                "windows": None,
                "operations": pins,
                "open_request": open_request,
                "request": {"max_bytes": 65536},
                "result": {"max_bytes": result_bytes},
                "requires_attestation": None,
                "distinct_approver": "required",
            }
        )
        grants = [
            GrantRecord.from_after(
                {
                    "v": 1,
                    "grant_id": mint_grant_id(),
                    "secret_id": secret_id,
                    "subject": subject,
                    "capability": "use",
                    "operations": pins,
                    "open_request": open_request,
                    "jobs": [],
                    "policy_digest": policy.digest,
                }
            )
            for subject in subjects
        ]
    except (ValueError, TypeError):
        raise access_invalid("projection") from None
    return (
        [
            {"kind": "destination", "op": "create", "ref": d["destination_id"], "after": d}
            for d in destinations
        ]
        + (
            []
            if operation is None
            else [
                {
                    "kind": "operation",
                    "op": "create",
                    "ref": operation.operation_id,
                    "after": dict(operation.after),
                }
            ]
        )
        + [{"kind": "policy", "op": "create", "ref": policy.digest, "after": {"v": 1, **policy.body}}]
        + [
            {"kind": "grant", "op": "create", "ref": grant.grant_id, "after": grant.after}
            for grant in grants
        ]
    )


def _input(name: str, label: str, *, kind: str = "text", extra: str = "", required: bool = True) -> str:
    return (
        f'<p><label for="grant-{name}">{label}</label><br>'
        f'<input id="grant-{name}" name="{name}" type="{kind}" size="24"'
        f'{" required" if required else ""} {extra}></p>'
    )


def _radio(name: str, value: str, label: str, *, checked: bool = False) -> str:
    return (
        f'<p><label><input type="radio" name="{name}" value="{value}"'
        f'{" checked" if checked else ""}> {label}</label></p>'
    )


def _picked(agent: SeenAgent, team_id: str) -> str:
    did = escape(agent.principal_did, quote=True)
    return (
        f'<li><label><input type="checkbox" name="agents" value="{did}"> '
        + principal_html(principal_did=agent.principal_did, alias=agent.alias, team_id=team_id)
        + "</label></li>"
    )


def _role_fields() -> str:
    return (
        _radio("who", "role", "A Secrets role")
        + _input(
            "role",
            "Role",
            required=False,
            extra='pattern="secrets\\.role\\.[a-z0-9][a-z0-9_-]*" '
            'placeholder="secrets.role.deployers" autocomplete="off"',
        )
        + "<p>Every member of the role receives this grant. Role membership is managed separately.</p>"
    )


def who_fields(team_id: str, agents: list[SeenAgent], *, roles: bool) -> str:
    """Who may use it: the whole team (the default), named permanent agents, and,
    on the grant form only, a Secrets role."""
    seen = (
        '<ul class="agents" aria-label="Members seen by this installation">'
        + "".join(_picked(agent, team_id) for agent in agents)
        + "</ul>"
        if agents
        else "<p>No member of this team with a permanent id has used Secrets yet.</p>"
    )
    return (
        '<fieldset class="card"><legend>Who may use it</legend>'
        + _radio("who", "team", "The whole team", checked=True)
        + f"<p>Any member of {escape(team_id)} with a current certificate, people and "
        "agents, including agents started for a single task. It can be used from every "
        "machine any member runs agents on.</p>"
        + _radio("who", "agents", "Named members")
        + "<p>A named member’s credential can be used from wherever that member’s key is, "
        "and by anything with access to that key.</p>"
        + "<p>Picked from the members this installation has seen:</p>"
        + seen
        + '<p><label for="grant-agent_entered">Or enter member ids (did:aw), '
        'one per line</label><br><textarea id="grant-agent_entered" name="agent_entered" '
        'cols="24" rows="2" autocomplete="off" aria-describedby="grant-agent-entered-help">'
        "</textarea></p>"
        + '<p id="grant-agent-entered-help">An entered id names a member this installation '
        "has not seen yet; check it before you confirm.</p>"
        + (_role_fields() if roles else "")
        + "</fieldset>"
    )


def where_fields() -> str:
    """Where it may be used: hosts and paths (the default), or one exact operation."""
    return (
        '<fieldset class="card"><legend>Where it may be used</legend>'
        + _radio("access", "requests", "Any request to these hosts and paths", checked=True)
        + '<p><label for="grant-destinations">Hosts and paths, one per line</label><br>'
        '<textarea id="grant-destinations" name="destinations" cols="24" rows="3" '
        'placeholder="https://api.example.com/v1/**" aria-describedby="grant-destinations-help">'
        "</textarea></p>"
        '<p id="grant-destinations-help">HTTPS only. End a path with /** to allow everything '
        "below it. Not available for a sensitive credential: use one exact operation.</p>"
        '<fieldset><legend>Methods</legend>'
        + "".join(
            f'<label><input type="checkbox" name="destination_methods" value="{method}"'
            f'{" checked" if method == "GET" else ""}> {method}</label> '
            for method in METHODS
        )
        + "</fieldset>"
        + _radio("access", "operation", "One exact operation")
        + _input(
            "operation_id",
            "Operation name",
            required=False,
            extra='pattern="[a-z0-9][a-z0-9_-]{0,63}" maxlength="64" autocomplete="off"',
        )
        + '<p><label for="grant-method">Method</label><br><select id="grant-method" name="method">'
        + "".join(f"<option>{method}</option>" for method in METHODS)
        + "</select></p>"
        + _input(
            "url",
            "Destination URL",
            kind="url",
            required=False,
            extra='placeholder="https://api.example.com/status" '
            'autocomplete="off" aria-describedby="grant-url-help"',
        )
        + '<p id="grant-url-help">An exact HTTPS URL, without query parameters or wildcards. '
        "This request has no body or agent-supplied parameters.</p>"
        '<p><label for="grant-projection">Response fields</label><br>'
        '<textarea id="grant-projection" name="projection" cols="24" rows="3" '
        'aria-describedby="grant-projection-help">/status</textarea></p>'
        '<p id="grant-projection-help">One JSON pointer per line, such as /status. '
        "Only these fields are returned from the JSON response.</p>"
        + _input(
            "max_bytes",
            "Maximum response bytes",
            kind="number",
            required=False,
            extra='min="1" max="67108864" value="16777216"',
        )
        + '<p><label for="grant-side-effect">Side effect</label><br>'
        '<select id="grant-side-effect" name="side_effect">'
        '<option value="none">None</option><option value="reversible">Reversible change</option>'
        '<option value="irreversible">Irreversible change</option></select></p>'
        + "<p>Requests are not automatically repeated after an uncertain outcome.</p></fieldset>"
    )


def policy_fields() -> str:
    """Whether a person approves each use, and the use rate."""
    return (
        '<fieldset class="card"><legend>Use policy</legend>'
        '<p><label for="grant-approval">Approval</label><br><select id="grant-approval" name="approval">'
        '<option value="none">No additional approval</option>'
        '<option value="per_use">My passkey approval for every use</option></select></p>'
        "<p>The secret’s own approval requirements still apply; you approve those uses with your passkey. A use approval expires after 15 minutes.</p>"
        + _input("capacity", "Uses per window", kind="number", extra='min="1" value="30"')
        + "<p>For the whole team, this bounds all its members’ uses together; "
        "otherwise each member’s own.</p>"
        + _input("window_s", "Rate window in seconds", kind="number", extra='min="1" value="3600"')
        + "</fieldset>"
    )


def _form(installation_id: str, team_id: str, agents: list[SeenAgent]) -> str:
    action = "/installations/" + installation_id + "/grants/drafts"
    return (
        "<h1>Grant access to a credential</h1>"
        '<p><a href="/grants/graph-mailbox/new">Grant access to a Microsoft 365 mailbox</a></p>'
        "<p>Choose an existing credential, who may use it and where. "
        "Access stays unchanged until you review the draft and confirm with your passkey.</p>"
        f'<form id="role-grant" class="form" method="post" action="{escape(action, quote=True)}" '
        f'data-installation="{escape(installation_id, quote=True)}">'
        '<fieldset class="card"><legend>Credential</legend>'
        + _input("secret_ref", "Secret name", extra='maxlength="64" autocomplete="off"')
        + "</fieldset>"
        + who_fields(team_id, agents, roles=True)
        + where_fields()
        + policy_fields()
        + '<p><label for="grant-reason">Reason for this change (optional)</label><br>'
        '<textarea id="grant-reason" name="reason" cols="24" rows="2" maxlength="512"></textarea></p>'
        '<button class="btn primary" type="submit">Save a draft for review</button></form>'
        '<p id="form-status" role="status" aria-live="polite"></p>'
        '<script src="/console-forms/grants.js" defer></script>'
    )


def _graph_form(installation_id: str) -> str:
    installation = escape(installation_id, quote=True)
    return (
        "<h1>Grant access to a Microsoft 365 mailbox</h1>"
        "<p>Choose an active Graph certificate secret with no prior grants. "
        "This setup grants read-only mailbox access to the listed vault-team identities by default. "
        "Later grants require a separate owner confirmation. "
        "You approve each send, reply and archive with your passkey.</p>"
        f'<form id="graph-mailbox" class="form" method="post" data-installation="{installation}" '
        f'action="/installations/{installation}/grants/graph-mailbox/drafts">'
        + _input("secret_ref", "Certificate secret name", extra='maxlength="64" autocomplete="off"')
        + _input("mailbox", "Mailbox object ID", extra='maxlength="36" autocomplete="off"')
        + _input(
            "mailbox_address", "Mailbox email address", kind="email",
            extra='maxlength="254" autocomplete="off"',
        )
        + '<p><label for="graph-vault-agents">Vault member DIDs, one per line</label><br>'
        '<textarea id="graph-vault-agents" name="vault_agents" rows="4" required></textarea></p>'
        '<p><label><input type="checkbox" name="include_writes"> Allow sending and replying</label></p>'
        '<p><label><input type="checkbox" name="include_archive"> Allow moving to Archive</label></p>'
        "<p>Archive requires Exchange mailbox-scoped Mail.ReadWrite permission.</p>"
        '<p><label for="graph-reason">Reason for this change (optional)</label><br>'
        '<textarea id="graph-reason" name="reason" rows="2" maxlength="512"></textarea></p>'
        '<button class="btn primary" type="submit">Save a draft for review</button></form>'
        '<p id="form-status" role="status" aria-live="polite"></p>'
        '<script src="/console-forms/grants.js" defer></script>'
    )


def grant_forms_router(*, changes: ConsoleChanges) -> APIRouter:
    shell = changes.console.shell
    router = APIRouter(route_class=ConsoleRoute)

    async def grant_page(request: Request, *, graph: bool) -> Response:
        try:
            current = await changes.console.sessions.current(request)
        except HTTPException as refused:
            return shell.refused_page(refused)
        async with _errors(changes.console, current):
            installation_id = await changes.installation_for_session(current)
            admitted = await changes._installation(current, installation_id)
            async with changes.console.db.transaction() as tx:
                await changes._owner(tx, current, admitted)
                await changes.console.fence.check(tx, admitted)
                changes._unexpired(current)
                agents = [] if graph else await permanent_agents(tx, team_id=admitted.team_id)
        title = "Grant mailbox access" if graph else "Grant access"
        body_html = (
            _graph_form(installation_id) if graph
            else _form(installation_id, admitted.team_id, agents)
        )
        return shell.console_page(title=title, body_html=body_html, session=current)

    @router.get("/grants/new")
    async def page(request: Request) -> Response:
        return await grant_page(request, graph=False)

    @router.get("/grants/graph-mailbox/new")
    async def graph_page(request: Request) -> Response:
        return await grant_page(request, graph=True)

    async def grant_draft(installation_id: str, request: Request, *, graph: bool) -> dict[str, Any]:
        current = await changes.console.sessions.current(request)
        body = await _body(request, _GRAPH_FIELDS if graph else _FIELDS)
        async with _errors(changes.console, current):
            admitted = await changes._installation(current, installation_id)
            async with changes.console.db.transaction() as tx:
                await changes._owner(tx, current, admitted)
                stored = await records.secret_by_ref(
                    tx, installation_id, admitted.team_id, _text(body, "secret_ref"), lock=False
                )
                if stored is None or stored.state != "active":
                    raise access_invalid("secret_ref", 404)
                owner = await changes.console.directory.owner_of(tx, current.scope)
                if owner is None:
                    raise HTTPException(403, "owner_required")
                if graph:
                    if not isinstance(body["vault_agents"], list):
                        raise access_invalid("vault_agents")
                    for field in ("include_writes", "include_archive"):
                        if type(body[field]) is not bool:
                            raise access_invalid(field)
                    try:
                        items = mailbox_changes(
                            stored.record,
                            mailbox=_text(body, "mailbox"),
                            mailbox_address=_text(body, "mailbox_address"),
                            vault_agents=body["vault_agents"],
                            approver=owner.principal_did,
                            include_writes=body["include_writes"],
                            include_archive=body["include_archive"],
                        )
                    except ValueError:
                        raise access_invalid("mailbox") from None
                else:
                    items = access_changes(
                        body, secret=stored.record, team_id=admitted.team_id,
                        owner=owner.principal_did,
                    )
                await changes.console.fence.check(tx, admitted)
                changes._unexpired(current)
            return await changes.draft(
                current, installation_id, {"changes": items, "sealed": [], "reason": body["reason"]},
                require_unused_broker_secret=stored.record.secret_id if graph else None,
            )

    @router.post(
        "/installations/{installation_id}/grants/drafts",
        status_code=201,
        dependencies=[Depends(_require_json)],
    )
    async def draft(installation_id: str, request: Request) -> dict[str, Any]:
        return await grant_draft(installation_id, request, graph=False)

    @router.post(
        "/installations/{installation_id}/grants/graph-mailbox/drafts",
        status_code=201,
        dependencies=[Depends(_require_json)],
    )
    async def graph_draft(installation_id: str, request: Request) -> dict[str, Any]:
        return await grant_draft(installation_id, request, graph=True)

    @router.get("/console-forms/grants.js")
    async def script() -> Response:
        return Response(
            Path(__file__).with_name("grants.js").read_text(), media_type="text/javascript"
        )

    return router
