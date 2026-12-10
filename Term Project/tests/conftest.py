"""Shared test setup for the code integrity monitor."""

from __future__ import annotations

from pathlib import Path

import pytest

import config


@pytest.fixture(autouse=True)
def isolated_defaults(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point config's default folders at temporary ones so no test can touch real data."""
    monkeypatch.setattr(config, "DATA_PATHS", config.DataPaths(tmp_path / "default-data"))
    monkeypatch.setattr(config, "WATCHED_DIR", tmp_path / "default-watched")
