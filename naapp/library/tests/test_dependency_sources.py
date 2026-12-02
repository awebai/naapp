"""Library builds and tests against the naapp-lib of the checkout it lives in and the aweb commit its lock pins for awid."""

from __future__ import annotations

import tomllib
from importlib.metadata import version
from pathlib import Path

_LIBRARY_ROOT = Path(__file__).resolve().parents[1]
_REPO_ROOT = _LIBRARY_ROOT.parents[1]


def _imported_from(module_file: str | None, source: Path) -> bool:
    assert module_file is not None
    return Path(module_file).resolve().is_relative_to(source.resolve())


def test_aweb_naapp_imports_from_this_checkouts_naapp_lib() -> None:
    import aweb_naapp

    source = _REPO_ROOT / "naapp-lib" / "src"
    assert _imported_from(aweb_naapp.__file__, source), (
        f"aweb_naapp was imported from {aweb_naapp.__file__}, not from {source}"
    )


def test_awid_is_the_aweb_commit_naapp_lib_pins() -> None:
    """awid comes from git at the one aweb one-organisation commit every naapp
    project pins, the same as naapp-lib's lock, so no project mixes awid."""
    lock = tomllib.loads((_LIBRARY_ROOT / "uv.lock").read_text(encoding="utf-8"))
    lib_lock = tomllib.loads(
        (_REPO_ROOT / "naapp-lib" / "uv.lock").read_text(encoding="utf-8")
    )

    def awid(locked_file: dict) -> dict:
        (package,) = [p for p in locked_file["package"] if p["name"] == "awid-service"]
        return package

    locked = awid(lock)
    assert set(locked["source"]) == {"git"}
    assert locked["source"]["git"].startswith("https://github.com/awebai/aweb?subdirectory=awid&rev=")
    assert locked["source"] == awid(lib_lock)["source"]
    assert version("awid-service") == locked["version"]


def test_the_lock_fetches_nothing_but_awid_from_git() -> None:
    lock = tomllib.loads((_LIBRARY_ROOT / "uv.lock").read_text(encoding="utf-8"))
    from_git = sorted(p["name"] for p in lock["package"] if "git" in p.get("source", {}))
    assert from_git == ["awid-service"], from_git


def test_the_source_check_rejects_a_module_from_elsewhere(tmp_path: Path) -> None:
    source = tmp_path / "naapp-lib" / "src"
    inside = source / "aweb_naapp" / "__init__.py"
    outside = tmp_path / "site-packages" / "aweb_naapp" / "__init__.py"
    for path in (inside, outside):
        path.parent.mkdir(parents=True)
        path.write_text("")

    assert _imported_from(str(inside), source)
    assert not _imported_from(str(outside), source)
