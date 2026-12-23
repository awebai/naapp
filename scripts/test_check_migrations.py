"""check_migrations.py against real git repositories, with negative controls."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import check_migrations
from fixture_repo import init_fixture_repo
from pgdbm import AsyncMigrationManager

LIB = "naapp-lib/src/aweb_naapp/outbox/migrations"
SECRETS = "naapp/secrets/src/aweb_secrets/migrations"
LOGS = "naapp/logs/src/aweb_logs/migrations"


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


class Repository:
    """A naapp tree with one migration per released package, each package tagged."""

    def __init__(self, root: Path) -> None:
        self.root = root
        init_fixture_repo(root)
        git(root, "config", "user.email", "release@example.invalid")
        git(root, "config", "user.name", "release")
        for directory in (LIB, SECRETS, LOGS):
            self.write(directory, "001_initial.sql", "CREATE TABLE {{tables.one}} (id INT);\n")
        self.commit()
        for tag in ("aweb-naapp-v0.6.0", "secrets-v0.1.0", "logs-v0.1.0"):
            self.tag(tag)

    def write(self, directory: str, name: str, content: str) -> None:
        (self.root / directory).mkdir(parents=True, exist_ok=True)
        (self.root / directory / name).write_text(content)

    def commit(self) -> None:
        git(self.root, "add", "-A")
        git(self.root, "commit", "--quiet", "--allow-empty", "-m", "land")

    def tag(self, name: str) -> None:
        git(self.root, "tag", name)

    def untag(self, name: str) -> None:
        git(self.root, "tag", "--delete", name)

    def violations(self) -> list[str]:
        return check_migrations.violations(self.root)


class ReleasedMigrationTests(unittest.TestCase):
    def setUp(self) -> None:
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work)
        self.repository = Repository(work)

    def test_the_checksum_is_the_one_the_migration_tool_records(self) -> None:
        content = "CREATE TABLE x (id INT);\r\n\r\n  "
        self.assertEqual(
            check_migrations.checksum(content),
            AsyncMigrationManager._calculate_checksum(None, content),  # type: ignore[arg-type]
        )

    def test_the_released_tree_unchanged_is_accepted(self) -> None:
        self.assertEqual(self.repository.violations(), [])

    def test_a_clone_without_a_packages_release_tag_is_refused(self) -> None:
        """A clone made without tags cannot see what was released, so it never passes."""
        self.repository.untag("logs-v0.1.0")
        self.repository.write(LOGS, "001_initial.sql", "CREATE TABLE {{tables.one}} (id TEXT);\n")
        [found] = self.repository.violations()
        self.assertIn("no logs-v release tag in this clone", found)

    def test_a_released_migration_edited_in_place_is_refused(self) -> None:
        self.repository.write(SECRETS, "001_initial.sql", "CREATE TABLE {{tables.one}} (id TEXT);\n")
        [found] = self.repository.violations()
        self.assertIn(f"{SECRETS}/001_initial.sql was released in secrets-v0.1.0 and has changed", found)

    def test_a_released_migration_removed_is_refused(self) -> None:
        (self.repository.root / LOGS / "001_initial.sql").unlink()
        [found] = self.repository.violations()
        self.assertIn(f"{LOGS}/001_initial.sql was released in logs-v0.1.0 and is gone", found)

    def test_a_new_migration_and_a_line_end_change_are_accepted(self) -> None:
        self.repository.write(LIB, "002_more.sql", "CREATE TABLE {{tables.two}} (id INT);\n")
        self.repository.write(LIB, "001_initial.sql", "CREATE TABLE {{tables.one}} (id INT);\r\n\r\n")
        self.assertEqual(self.repository.violations(), [])

    def test_the_latest_release_is_the_one_checked(self) -> None:
        """A file added after the first release is released by the next one, rc included."""
        self.repository.write(LIB, "002_more.sql", "CREATE TABLE {{tables.two}} (id INT);\n")
        self.repository.commit()
        self.repository.tag("aweb-naapp-v0.10.0rc1")
        self.repository.write(LIB, "002_more.sql", "CREATE TABLE {{tables.two}} (id TEXT);\n")
        [found] = self.repository.violations()
        self.assertIn(f"{LIB}/002_more.sql was released in aweb-naapp-v0.10.0rc1 and has changed", found)

    def test_an_edit_after_the_tag_is_refused_even_once_committed(self) -> None:
        self.repository.write(SECRETS, "001_initial.sql", "CREATE TABLE {{tables.one}} (id BIGINT);\n")
        self.repository.commit()
        self.assertEqual(len(self.repository.violations()), 1)

    def test_another_packages_tag_does_not_release_these_files(self) -> None:
        """Secrets keeps its own tag; a later Folio or Tasks tag releases none of its files."""
        self.repository.write(SECRETS, "002_more.sql", "CREATE TABLE {{tables.two}} (id INT);\n")
        self.repository.commit()
        self.repository.tag("folio-v0.2.0")
        self.repository.tag("tasks-v0.1.1")
        self.repository.write(SECRETS, "002_more.sql", "CREATE TABLE {{tables.two}} (id TEXT);\n")
        self.assertEqual(self.repository.violations(), [])


if __name__ == "__main__":
    unittest.main()
