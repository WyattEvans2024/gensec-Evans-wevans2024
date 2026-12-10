"""Shared test setup for the code integrity monitor."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import requests

import config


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
