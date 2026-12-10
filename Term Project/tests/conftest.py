"""Shared test setup for the code integrity monitor.

Before config is imported, the home folder is pointed at an empty temporary
one, so even code that bypasses the fixtures below can never reach the real
data folder in the user's home.
"""

from __future__ import annotations

import os
import tempfile

os.environ["USERPROFILE"] = os.environ["HOME"] = tempfile.mkdtemp(prefix="cim-test-home-")

from pathlib import Path  # noqa: E402 - the imports below must see the temporary home
from typing import Any  # noqa: E402

import pytest  # noqa: E402
import requests  # noqa: E402

import config  # noqa: E402


@pytest.fixture(autouse=True)
def isolated_defaults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point config's default folders at temporary ones so no test can touch real data."""
    monkeypatch.setattr(config, "DATA_PATHS", config.DataPaths(tmp_path / "default-data"))
    monkeypatch.setattr(config, "WATCHED_DIR", tmp_path / "default-watched")


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make any real HTTP request fail, so tests never call the live services."""

    def blocked(*args: Any, **kwargs: Any) -> None:
        """Refuse the request."""
        raise RuntimeError("Tests must not use the network; pass a fake session instead.")

    monkeypatch.setattr(requests.Session, "request", blocked)
