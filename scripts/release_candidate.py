#!/usr/bin/env python3
"""Tag a commit of main that the full check passed on merak, with the requested local tags.

The commit qualifies by Dispatch's receipt of that run (docs/release.md): the
commit, its tree and the sha256 of the archive the run tested, which each tag's
annotated message cites. A PyPI tag also locks, in its message, the sha256 of
each release file built from that commit, and keeps those files for the tag's
GitHub release."""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

from release_files import lane_files, read_sums, tag_lines
from release_versions import (
    PYPI_LANES,
    VersionRefusal as CandidateRefusal,
    manifest_version_at,
    require_runner_values,
    tag_parts,
)

MANIFESTS = {
    "aweb-naapp-v": "naapp-lib/pyproject.toml",
    "secrets-v": "naapp/secrets/pyproject.toml",
    "logs-v": "naapp/logs/pyproject.toml",
    "folio-v": "naapp/folio/pyproject.toml",
    "library-v": "naapp/library/pyproject.toml",
    "tasks-v": "naapp/tasks/pyproject.toml",
    "aweb-secrets-runner-v": "naapp/secrets/runner/pyproject.toml",
}
# Packages a tag lane publishes together with its manifest's, at the same version.
LOCKSTEP = {
    "aweb-naapp-v": ["naapp-lib/testing/pyproject.toml"],
    "aweb-secrets-runner-v": ["naapp/secrets/values/pyproject.toml"],
    "secrets-v": ["naapp/secrets/e2e/pyproject.toml"],
}


def run(
    root: Path,
    *argv: str,
    capture: bool = True,
    env: dict[str, str] | None = None,
    timeout: int = 7200,
) -> str:
    completed = subprocess.run(
        argv,
        cwd=root,
        text=True,
        capture_output=capture,
        env=env,
        timeout=timeout,
        check=False,
    )
    if completed.returncode:
        detail = (completed.stderr or completed.stdout or "").strip()
        raise CandidateRefusal(f"{' '.join(argv)} failed: {detail}")
    return completed.stdout.strip() if capture else ""


# Dispatch's receipt of a full-check run: each field's name and its length in
# lowercase hex digits.
RECEIPT_FIELDS = (("commit", 40), ("tree", 40), ("archive sha256", 64))


def validate_tags(root: Path, tags: list[str], source: str = "HEAD") -> tuple[str, dict[str, str]]:
    if not tags:
        raise CandidateRefusal("at least one release tag is required")
    if len(tags) != len(set(tags)):
        raise CandidateRefusal("release tags contain a duplicate")
    source_sha = run(root, "git", "rev-parse", "--verify", "--quiet", f"{source}^{{commit}}")
    if not re.fullmatch(r"[0-9a-f]{40}", source_sha):
        raise CandidateRefusal("git did not return a full source SHA")
    versions: dict[str, str] = {}
    for tag in tags:
        prefix, version = tag_parts(tag)
        if prefix in versions:
            raise CandidateRefusal(f"more than one {prefix} tag was requested")
        versions[prefix] = version
        for manifest in [MANIFESTS[prefix], *LOCKSTEP.get(prefix, [])]:
            if manifest_version_at(root, source_sha, manifest) != version:
                raise CandidateRefusal(
                    f"{tag} does not match {manifest} version "
                    f"{manifest_version_at(root, source_sha, manifest)}"
                )
        if prefix == "aweb-secrets-runner-v":
            require_runner_values(root, source_sha)
        if run(root, "git", "tag", "--list", tag):
            raise CandidateRefusal(f"local tag {tag} already exists; tags are never moved")
    return source_sha, versions


def receipt_of(root: Path, source_sha: str, fields: list[str]) -> dict[str, str]:
    """Dispatch's receipt of the full check, as given, if it names ``source_sha`` and its tree."""
    if len(fields) != len(RECEIPT_FIELDS):
        raise CandidateRefusal("a receipt is the commit, the tree and the archive sha256 of the full-check run")
    for (name, length), value in zip(RECEIPT_FIELDS, fields):
        if not re.fullmatch(f"[0-9a-f]{{{length}}}", value):
            raise CandidateRefusal(f"the receipt's {name} {value!r} is not {length} lowercase hex digits")
    commit, tree, archive = fields
    if commit != source_sha:
        raise CandidateRefusal(f"the receipt is for {commit}, not {source_sha}")
    source_tree = run(root, "git", "rev-parse", f"{source_sha}^{{tree}}")
    if tree != source_tree:
        raise CandidateRefusal(f"the receipt's tree {tree} is not {source_sha}'s tree {source_tree}")
    return {"commit": commit, "tree": tree, "archive": archive}


def build_release_files(root: Path, source_sha: str, directory: Path) -> None:
    """Build, lock and install-check the release files of ``source_sha`` into ``directory``,
    with that commit's own scripts/release_files.py in a detached checkout of it."""
    with tempfile.TemporaryDirectory(prefix="naapp-release-source-") as temporary:
        checkout = Path(temporary) / "source"
        run(root, "git", "worktree", "add", "--quiet", "--detach", str(checkout), source_sha, timeout=120)
        try:
            run(checkout, sys.executable, str(checkout / "scripts/release_files.py"), "build",
                "--out", str(directory))
        finally:
            run(root, "git", "worktree", "remove", "--force", str(checkout), timeout=120)


def lock_release_files(
    root: Path,
    tags: list[str],
    source_sha: str,
    files: Path,
    build: Callable[[Path, str, Path], None],
) -> dict[str, dict[str, str]]:
    """Copy each PyPI tag's lane files, built from ``source_sha``, into ``files/<tag>``; return their sha256s."""
    locked: dict[str, dict[str, str]] = {}
    with tempfile.TemporaryDirectory(prefix="naapp-release-files-") as temporary:
        built = Path(temporary)
        build(root, source_sha, built)
        sums = read_sums(built)
        for tag in tags:
            prefix, version = tag_parts(tag)
            names = lane_files(built, prefix, version)
            locked[tag] = {name: sums[name] for name in names}
        for tag in locked:
            if (files / tag).exists():
                raise CandidateRefusal(f"{files / tag} already exists")
        for tag, lane in locked.items():
            target = files / tag
            target.mkdir(parents=True)
            for name in lane:
                shutil.copyfile(built / name, target / name)
    return locked


def create_candidate(
    root: Path,
    tags: list[str],
    receipt: list[str],
    source: str = "HEAD",
    files: Path | None = None,
    build: Callable[[Path, str, Path], None] = build_release_files,
) -> str:
    run(root, "git", "fetch", "--quiet", "origin", "main", "+refs/tags/*:refs/tags/*")
    source_sha, _versions = validate_tags(root, tags, source)
    pypi_tags = [tag for tag in tags if tag_parts(tag)[0] in PYPI_LANES]
    if pypi_tags and files is None:
        raise CandidateRefusal(
            f"{', '.join(pypi_tags)} upload their release files to PyPI: pass --files <directory> to keep them"
        )
    on_main = subprocess.run(["git", "merge-base", "--is-ancestor", source_sha, "origin/main"],
                             cwd=root, capture_output=True, check=False)
    if on_main.returncode:
        raise CandidateRefusal(f"{source_sha} is not on origin/main")
    cited = receipt_of(root, source_sha, receipt)
    locked = lock_release_files(root, pypi_tags, source_sha, files, build) if pypi_tags else {}
    for tag in tags:
        message = (f"naapp {tag}\n\nThe full check (make release-checks) passed on merak for {source_sha}.\n"
                   f"Dispatch receipt: commit {cited['commit']}, tree {cited['tree']}, "
                   f"archive sha256 {cited['archive']}.")
        if tag in locked:
            message += f"\n\nRelease files built from that commit:\n{tag_lines(locked[tag])}"
        run(root, "git", "tag", "-a", tag, source_sha, "-m", message)
    print(f"candidate PASSED: {source_sha}")
    for tag in tags:
        print(f"  {tag}")
    print("publish each tag separately:")
    for tag in tags:
        print(f"  git push origin refs/tags/{tag}")
        if tag in locked:
            names = " ".join(str(files / tag / name) for name in locked[tag])
            print(f"  gh release create {tag} --verify-tag --notes-from-tag {names}")
    return source_sha


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default="HEAD", help="the commit of main to tag (default HEAD)")
    parser.add_argument("--receipt", nargs=3, required=True, metavar=("COMMIT", "TREE", "ARCHIVE_SHA256"),
                        help="Dispatch's receipt of the full check on merak for that commit")
    parser.add_argument("--files", type=Path,
                        help="where to keep each PyPI tag's release files, in <files>/<tag>")
    parser.add_argument("tags", nargs="+")
    arguments = parser.parse_args(argv)
    try:
        create_candidate(Path.cwd().resolve(), arguments.tags, arguments.receipt, arguments.source,
                         files=arguments.files)
    except (
        CandidateRefusal,
        OSError,
        KeyError,
        TypeError,
        subprocess.TimeoutExpired,
    ) as error:
        print(f"candidate refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
