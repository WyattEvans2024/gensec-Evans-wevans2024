"""Tests for fileutils.py: retried renames and crash-safe JSON writes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import fileutils


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make retries immediate so the tests run fast."""
    monkeypatch.setattr(fileutils, "REPLACE_BACKOFF_SECONDS", 0)


class FlakyReplace:
    """Stands in for os.replace: fails with PermissionError a set number of times."""

    def __init__(self, failures: int) -> None:
        """Set how many calls fail before one succeeds."""
        self.failures = failures
        self.calls = 0
        self.real = fileutils.os.replace

    def __call__(self, source: Path, destination: Path) -> None:
        """Fail while failures remain, then rename for real."""
        self.calls += 1
        if self.calls <= self.failures:
            raise PermissionError("held open by a scanner")
        self.real(source, destination)


def test_replace_file_retries_while_the_file_is_busy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A rename that fails briefly is retried and the new content arrives."""
    source, destination = tmp_path / "new", tmp_path / "old"
    source.write_text("new", encoding="utf-8")
    destination.write_text("old", encoding="utf-8")
    flaky = FlakyReplace(failures=2)
    monkeypatch.setattr(fileutils.os, "replace", flaky)
    fileutils.replace_file(source, destination)
    assert destination.read_text(encoding="utf-8") == "new"
    assert flaky.calls == 3


def test_replace_file_gives_up_loudly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A rename that keeps failing raises instead of pretending it worked."""
    source, destination = tmp_path / "new", tmp_path / "old"
    source.write_text("new", encoding="utf-8")
    destination.write_text("old", encoding="utf-8")
    flaky = FlakyReplace(failures=fileutils.REPLACE_ATTEMPTS)
    monkeypatch.setattr(fileutils.os, "replace", flaky)
    with pytest.raises(PermissionError):
        fileutils.replace_file(source, destination)
    assert destination.read_text(encoding="utf-8") == "old"
    assert flaky.calls == fileutils.REPLACE_ATTEMPTS


def test_a_failed_write_leaves_the_old_file_whole(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """If writing fails part-way, the old file is untouched and no temporary file is left."""
    path = tmp_path / "secrets.json"
    fileutils.write_json_atomic(path, {"hmac_key": "old"})
    real_dump = json.dump

    def crash(data: Any, handle: Any, **options: Any) -> None:
        """Write half a document, then fail as a full disk would."""
        handle.write('{"hmac_key": "ne')
        raise OSError("disk full")

    monkeypatch.setattr(fileutils.json, "dump", crash)
    with pytest.raises(OSError, match="disk full"):
        fileutils.write_json_atomic(path, {"hmac_key": "new"})
    monkeypatch.setattr(fileutils.json, "dump", real_dump)
    assert json.loads(path.read_text(encoding="utf-8")) == {"hmac_key": "old"}
    assert [item.name for item in tmp_path.iterdir()] == ["secrets.json"]


def test_the_lock_is_waited_for_then_given_up(tmp_path: Path) -> None:
    """A second holder waits for the lock and gets an OSError once its timeout passes."""
    path = tmp_path / "engine.lock"
    with fileutils.exclusive_lock(path):
        with pytest.raises(OSError):
            with fileutils.exclusive_lock(path, timeout=0.2):
                pass
    with fileutils.exclusive_lock(path, timeout=0.2):
        pass  # free again once the first holder is done
