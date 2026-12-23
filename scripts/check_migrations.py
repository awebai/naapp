#!/usr/bin/env python3
"""A released migration never changes (adapted from aweb-cloud's scripts/check_migrations.py).

Migrations apply forward at startup, and pgdbm refuses to start a store whose
applied file's checksum changed. So once a release tag carries a migration,
every later head must carry that file unchanged; a change is a new migration.

For each package below, the released migrations are the .sql files under its
directory at its latest release tag. The check refuses one that is gone or whose
checksum, as pgdbm records it, differs on the head. Every package listed has
been released, so a missing tag means the clone lacks the tags, and the check
refuses rather than pass on what it cannot see. A package joins the list with
its first release tag.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

from release_versions import TAG_PATTERN, python_version_key, tag_parts

ROOT = Path(__file__).resolve().parents[1]

# Each released package's tag prefix and the directory its migrations live under.
# Each has a release tag (aweb-naapp-v0.6.0, secrets-v0.1.0, logs-v0.1.0).
RELEASED = (
    ("aweb-naapp-v", "naapp-lib/src"),
    ("secrets-v", "naapp/secrets/src"),
    ("logs-v", "naapp/logs/src"),
)


def checksum(content: str) -> str:
    """The checksum the migration tool records (pgdbm): sha256 of the content with LF line ends, stripped."""
    return hashlib.sha256(content.replace("\r\n", "\n").strip().encode()).hexdigest()


def git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True).stdout


def latest_tag(root: Path, prefix: str) -> str | None:
    """The package's highest release tag, release candidates included: a published rc is released."""
    tags = [
        tag
        for tag in git(root, "tag", "--list", f"{prefix}*").split()
        if TAG_PATTERN.fullmatch(tag) and tag_parts(tag)[0] == prefix
    ]
    return max(tags, key=lambda tag: python_version_key(tag_parts(tag)[1]), default=None)


def released(root: Path, tag: str, directory: str) -> dict[str, str]:
    """path: checksum, for every migration under the directory at the tag."""
    paths = git(root, "ls-tree", "-r", "--name-only", tag, "--", directory).splitlines()
    return {path: checksum(git(root, "show", f"{tag}:{path}")) for path in paths if path.endswith(".sql")}


def violations(root: Path) -> list[str]:
    found = []
    for prefix, directory in RELEASED:
        tag = latest_tag(root, prefix)
        if tag is None:
            found.append(
                f"no {prefix} release tag in this clone; the release tags are needed (git fetch --tags)"
            )
            continue
        for path, recorded in sorted(released(root, tag, directory).items()):
            file = root / path
            if not file.is_file():
                found.append(f"{path} was released in {tag} and is gone; a released migration is never removed")
            elif checksum(file.read_text()) != recorded:
                found.append(f"{path} was released in {tag} and has changed; write the change as a new migration")
    return found


def main() -> int:
    try:
        found = violations(ROOT)
    except subprocess.CalledProcessError as error:
        found = [f"The migrations could not be checked: {error}: {error.stderr.strip()}"]
    for line in found:
        print(line)
    if found:
        return 1
    print("No migration released at a package's latest release tag has changed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
