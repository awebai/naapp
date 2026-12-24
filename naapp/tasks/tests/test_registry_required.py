"""Tasks names the registry it trusts: no default, in its settings or its Compose."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

# The image's own start: uvicorn calls this factory.
ENTRY = "from aweb_tasks.app import serve; serve()"
COMPOSE = Path(__file__).resolve().parents[1] / "compose.tasks.yaml"


def test_the_shipped_entry_point_refuses_to_start_without_a_registry() -> None:
    # The image's own start, in a process whose environment names no registry.
    environment = {k: v for k, v in os.environ.items() if not k.endswith("AWID_REGISTRY_URL")}
    started = subprocess.run(
        [sys.executable, "-c", ENTRY], env=environment, capture_output=True, text=True, timeout=120
    )

    assert started.returncode != 0
    assert "awid_registry_url" in started.stderr


def test_a_deployment_names_its_registry_or_compose_refuses() -> None:
    assert "AWID_REGISTRY_URL" in re.findall(r"\$\{([A-Z0-9_]+):\?", COMPOSE.read_text())
