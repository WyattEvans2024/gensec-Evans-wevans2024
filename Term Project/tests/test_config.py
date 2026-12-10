"""Tests for config.py: folder layout, secrets storage and key masking."""

from __future__ import annotations

from pathlib import Path

import pytest

import config


def test_default_folders(monkeypatch: pytest.MonkeyPatch) -> None:
    """By default the monitor watches Test Code Base and keeps its data in the home folder."""
    monkeypatch.undo()  # look at config's real values, not the test-isolation ones
    assert config.WATCHED_DIR == config.PROJECT_DIR / "Test Code Base"
    assert config.DATA_DIR == Path.home() / ".code-integrity-monitor"
    assert config.DATA_PATHS.root == config.DATA_DIR


def test_data_folder_is_outside_the_repo() -> None:
    """Nothing the monitor stores can end up inside the repository."""
    repo_root = config.PROJECT_DIR.parent
    assert not config.DATA_DIR.resolve().is_relative_to(repo_root)


def test_every_data_location_is_inside_the_data_folder(tmp_path: Path) -> None:
    """Keys, baseline, caches, vault, quarantine and alert log all live in the data folder."""
    paths = config.DataPaths(tmp_path)
    locations = (
        paths.secrets,
        paths.baseline,
        paths.cache,
        paths.vault,
        paths.quarantine,
        paths.enrichment_cache,
        paths.alert_log,
    )
    assert all(location.parent == tmp_path for location in locations)
    assert len(set(locations)) == len(locations)


def test_timing_defaults() -> None:
    """Checks run every few seconds and every 10th check re-hashes everything."""
    assert config.CHECK_INTERVAL_SECONDS > 0
    assert config.FULL_REHASH_EVERY == 10


def test_missing_secrets_file_means_no_secrets(tmp_path: Path) -> None:
    """Before anything is saved there are simply no secrets."""
    assert config.load_secrets(tmp_path / "secrets.json") == {}


def test_secrets_round_trip(tmp_path: Path) -> None:
    """Saved secrets load back unchanged, and the data folder is created on demand."""
    path = tmp_path / "new-folder" / "secrets.json"
    config.save_secrets({"anthropic_api_key": "sk-ant-example"}, path)
    assert config.load_secrets(path) == {"anthropic_api_key": "sk-ant-example"}
    assert [item.name for item in path.parent.iterdir()] == ["secrets.json"]  # no temp files left


def test_secrets_default_to_the_data_folder() -> None:
    """Without a path, secrets.json is read and written in the data folder."""
    config.save_secrets({"name": "value"})
    assert config.DATA_PATHS.secrets.exists()
    assert config.load_secrets() == {"name": "value"}


@pytest.mark.parametrize("content", ["not json", "[1, 2]", '{"key": 5}'])
def test_unusable_secrets_file_is_an_error(tmp_path: Path, content: str) -> None:
    """A damaged secrets.json is reported instead of being silently replaced."""
    path = tmp_path / "secrets.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(config.ConfigError):
        config.load_secrets(path)
    assert path.read_text(encoding="utf-8") == content


def test_secrets_must_be_text(tmp_path: Path) -> None:
    """Only text names and values can be saved."""
    with pytest.raises(config.ConfigError):
        config.save_secrets({"key": 123}, tmp_path / "secrets.json")  # type: ignore[dict-item]


def test_hmac_key_is_created_once_and_kept(tmp_path: Path) -> None:
    """The signing key is generated on first use, saved, and reused afterwards."""
    path = tmp_path / "secrets.json"
    config.save_secrets({"anthropic_api_key": "sk-ant-example"}, path)
    key = config.get_hmac_key(path)
    assert len(key) == config.HMAC_KEY_BYTES
    assert config.get_hmac_key(path) == key
    saved = config.load_secrets(path)
    assert saved["anthropic_api_key"] == "sk-ant-example"
    assert bytes.fromhex(saved[config.HMAC_KEY_NAME]) == key


@pytest.mark.parametrize("bad_key", ["not hex", "abcd", ""])
def test_invalid_hmac_key_is_an_error(tmp_path: Path, bad_key: str) -> None:
    """A signing key that is not long enough hex is refused, never replaced."""
    path = tmp_path / "secrets.json"
    config.save_secrets({config.HMAC_KEY_NAME: bad_key}, path)
    with pytest.raises(config.ConfigError):
        config.get_hmac_key(path)
    assert config.load_secrets(path) == {config.HMAC_KEY_NAME: bad_key}


@pytest.mark.parametrize(
    ("key", "masked"),
    [
        (None, ""),
        ("", ""),
        ("short", "********"),
        ("x" * 23, "********"),
        ("sk-ant-api03-abcdefghijklmnopWXYZ", "sk-ant-...WXYZ"),
    ],
)
def test_mask_key(key: str | None, masked: str) -> None:
    """Keys are shortened to their first 7 and last 4 characters, or hidden entirely."""
    assert config.mask_key(key) == masked


def test_mask_key_always_hides_most_of_the_key() -> None:
    """Whatever its length, at least 13 characters of a key stay hidden."""
    for length in range(1, 200):
        key = "".join(chr(ord("a") + i % 26) for i in range(length))
        masked = config.mask_key(key)
        shown = len(masked.replace("...", "").replace("*", ""))
        assert length - shown >= 13 or shown == 0
