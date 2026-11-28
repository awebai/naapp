"""DIAGNOSTIC ONLY (aweb-aebn), never merged: time each layer of the grant and
hook reads, and record the failure chain of any refused one, to
$DIAG_READS_OUT. It finds which step stalls ~5 s on CI's runners."""

import os
import time

import pytest

_PATH = os.environ.get("DIAG_READS_OUT")
SLOW_SECONDS = 0.8


def _chain(exc: BaseException | None) -> str:
    out = []
    while exc is not None:
        out.append(f"{type(exc).__module__}.{type(exc).__name__}: {exc}")
        exc = exc.__cause__ or exc.__context__
    return " <- ".join(out)


@pytest.fixture(autouse=True)
def _diag_reads(monkeypatch, request):
    if not _PATH:
        yield
        return
    from aweb_naapp.egress import send as egress_send
    from aweb_naapp.runtime import hook_resolver, team_grants, team_server

    os.makedirs(os.path.dirname(_PATH), exist_ok=True)

    def note(line: str) -> None:
        with open(_PATH, "a") as out:
            out.write(f"{time.strftime('%H:%M:%S')} {request.node.nodeid} {line}\n")

    def wrap(owner, name, label):
        original = getattr(owner, name)

        async def timed(self, *args, **kwargs):
            started = time.monotonic()
            try:
                return await original(self, *args, **kwargs)
            except BaseException as exc:
                note(f"{label} FAILED after {time.monotonic() - started:.2f}s: {_chain(exc)}")
                raise
            finally:
                elapsed = time.monotonic() - started
                if elapsed > SLOW_SECONDS:
                    note(f"{label} SLOW {elapsed:.2f}s")

        monkeypatch.setattr(owner, name, timed)

    wrap(team_grants.TeamGrantSource, "_status_for", "grant._status_for")
    wrap(team_server.TeamServerDirectory, "resolve", "directory.resolve")
    wrap(team_server.TeamServerReach, "get", "reach.get")
    wrap(hook_resolver.HookResolver, "_resolve", "hook._resolve")
    wrap(egress_send.DnsResolver, "resolve", "dns.resolve")
    wrap(egress_send.Egress, "send", "egress.send")
    yield
