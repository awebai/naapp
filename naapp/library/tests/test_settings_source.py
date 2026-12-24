from __future__ import annotations

import os
import subprocess
import sys

import pytest

# library.api builds its app when imported, as the image's uvicorn does.
ENTRY = "import library.api"


def test_an_env_file_in_the_working_directory_is_not_configuration(tmp_path, monkeypatch) -> None:
    # Only the environment configures the app: a .env in whatever directory the
    # process starts in (a developer's, another app's) does not.
    from library.config import get_settings

    (tmp_path / ".env").write_text("LIBRARY_AWID_REGISTRY_URL=https://planted.example\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("LIBRARY_AWID_REGISTRY_URL", raising=False)

    with pytest.raises(ValueError, match="awid_registry_url"):
        get_settings()


def test_the_shipped_entry_point_refuses_to_start_without_a_registry() -> None:
    # The image's own start, in a process whose environment names no registry.
    environment = {k: v for k, v in os.environ.items() if not k.endswith("AWID_REGISTRY_URL")}
    started = subprocess.run(
        [sys.executable, "-c", ENTRY], env=environment, capture_output=True, text=True, timeout=120
    )

    assert started.returncode != 0
    assert "awid_registry_url" in started.stderr
