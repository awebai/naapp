#!/usr/bin/env python3
"""Source contract for naapp images; runtime identity is proved by package_lab."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class NaappImageUsers(unittest.TestCase):
    def test_every_naapp_image_declares_numeric_nonroot_uid_and_gid(self):
        dockerfiles = sorted(
            path
            for path in (ROOT / "naapp").rglob("*Dockerfile*")
            if path.is_file() and not path.name.endswith(".dockerignore")
        )
        self.assertGreaterEqual(len(dockerfiles), 4)
        for path in dockerfiles:
            with self.subTest(image=str(path.relative_to(ROOT))):
                users = re.findall(r"^USER\s+(\S+)\s*$", path.read_text(), re.MULTILINE)
                self.assertTrue(users, "image must explicitly declare its runtime USER")
                self.assertRegex(
                    users[-1],
                    r"^[1-9][0-9]*:[1-9][0-9]*$",
                    "runAsNonRoot needs a numeric non-root image UID; pin its GID too",
                )


    def test_tasks_image_uses_renders_secret_group_and_compose_keeps_its_user(self):
        tasks = ROOT / "naapp/tasks"
        dockerfile = (tasks / "Dockerfile").read_text()
        users = re.findall(r"^USER\s+(\S+)\s*$", dockerfile, re.MULTILINE)
        self.assertEqual(users[-1], "10001:1000")
        compose = (tasks / "compose.tasks.yaml").read_text()
        self.assertRegex(compose, r'(?m)^    user: "10001:10001"$')


if __name__ == "__main__":
    unittest.main()
