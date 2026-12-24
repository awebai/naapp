"""Every act that owes mail checks that mail is configured (aweb-aekf).

Derived from the code, not from a list: the values the delivery protocols send
are their parameters (a link token, a proof token, a notice). Every place in the
apps and the shared library that builds a value carrying one of them for later
delivery must call ``require_mail`` before it, in the same function. A new act
that owes mail fails here until it has that check.

What it proves is line order only: some ``require_mail`` call comes earlier in
the function. It does not prove that the check is on every path to the
construction (a conditional check passes), and it does not see a token carried
in a tuple or through ``dataclasses.replace``. A missed check is still caught
at delivery, which raises MailNotConfigured rather than recording a failure.
"""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

from aweb_naapp.runtime.approvals import ApprovalDelivery
from aweb_naapp.runtime.passkeys import PasskeyDelivery

REPO = Path(__file__).resolve().parents[3]
SOURCES = [REPO / "naapp-lib" / "src", *sorted((REPO / "naapp").glob("*/src"))]
NOT_SENT = {"self", "approver", "approval", "contact"}


def _sent_values() -> tuple[set[str], set[str]]:
    """The parameter names the delivery protocols send, and the classes they annotate."""
    names: set[str] = set()
    classes: set[str] = set()
    for protocol in (ApprovalDelivery, PasskeyDelivery):
        for _, method in inspect.getmembers(protocol, inspect.isfunction):
            if not method.__name__.startswith("deliver_"):
                continue
            for name, parameter in inspect.signature(method).parameters.items():
                if name in NOT_SENT:
                    continue
                names.add(name)
                annotation = parameter.annotation
                if isinstance(annotation, str) and annotation != "str":
                    classes.add(annotation)
    return names, classes


def _modules() -> list[tuple[Path, ast.Module]]:
    return [
        (path, ast.parse(path.read_text(), filename=str(path)))
        for root in SOURCES
        for path in sorted(root.rglob("*.py"))
    ]


def _fields(modules: list[tuple[Path, ast.Module]]) -> dict[str, list[str]]:
    """Each class's annotated fields, in order, as a dataclass takes them."""
    return {
        node.name: [
            item.target.id
            for item in node.body
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name)
        ]
        for _, module in modules
        for node in ast.walk(module)
        if isinstance(node, ast.ClassDef)
    }


def _name(call: ast.Call) -> str | None:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return None


def _is_none(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


def _owes_mail(call: ast.Call, names: set[str], classes: set[str], fields) -> bool:
    name = _name(call)
    if name in classes:
        return True
    if name not in fields:
        return False  # a call of a function or method, not a value being built
    order = fields[name]
    given = {k.arg: k.value for k in call.keywords if k.arg}
    given.update(zip(order, call.args, strict=False))
    return any(field in names and not _is_none(value) for field, value in given.items())


def _mail_owing_sites() -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef, ast.Call]]:
    names, classes = _sent_values()
    modules = _modules()
    fields = _fields(modules)
    sites = []
    for path, module in modules:
        for function in ast.walk(module):
            if not isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for call in ast.walk(function):
                if isinstance(call, ast.Call) and _owes_mail(call, names, classes, fields):
                    sites.append((f"{path.relative_to(REPO)}:{call.lineno}", function, call))
    return sites


def test_the_delivery_protocols_name_what_they_send() -> None:
    names, classes = _sent_values()
    assert {"link_token", "proof_token", "notice"} <= names
    assert "Notice" in classes


def test_every_act_that_owes_mail_requires_it_first() -> None:
    sites = _mail_owing_sites()
    assert sites, "no act builds a value for delivery: the scan is broken"
    unguarded = []
    for where, function, call in sites:
        checks = [
            node.lineno
            for node in ast.walk(function)
            if isinstance(node, ast.Call) and _name(node) == "require_mail"
        ]
        if not checks or min(checks) > call.lineno:
            unguarded.append(f"{where} in {function.name}")
    assert unguarded == []
