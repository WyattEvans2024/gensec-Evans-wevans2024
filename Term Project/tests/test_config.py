"""Tests for config.py: folder layout, secrets storage and key masking."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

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
    """Keys, settings, baseline, caches, vault, quarantine and alert log all live in the data folder."""
    paths = config.DataPaths(tmp_path)
    locations = (
        paths.secrets,
        paths.settings,
        paths.baseline,
        paths.cache,
        paths.vault,
        paths.quarantine,
        paths.enrichment_cache,
        paths.lock,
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
        ("abcdefghijklmnopqrstuvwx", "abcdefg...uvwx"),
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


def test_missing_settings_file_means_defaults(tmp_path: Path) -> None:
    """With no settings saved, the agent uses the default Sonnet model."""
    path = tmp_path / "settings.json"
    assert config.load_settings(path) == {}
    assert config.get_agent_model(path) == config.AGENT_MODEL


def test_agent_model_comes_from_settings(tmp_path: Path) -> None:
    """A model saved in settings.json replaces the default."""
    path = tmp_path / "settings.json"
    config.save_settings({config.AGENT_MODEL_SETTING: " claude-opus-5-5 "}, path)
    assert config.get_agent_model(path) == "claude-opus-5-5"


def test_settings_default_to_the_data_folder() -> None:
    """Without a path, settings are read from and written to the data folder."""
    config.save_settings({config.AGENT_MODEL_SETTING: "claude-haiku-5-5"})
    assert config.DATA_PATHS.settings.is_file()
    assert config.get_agent_model() == "claude-haiku-5-5"


@pytest.mark.parametrize("content", ["not json", "[1, 2]"])
def test_unusable_settings_file_is_an_error(tmp_path: Path, content: str) -> None:
    """A settings file that is not a JSON object is reported, not ignored."""
    path = tmp_path / "settings.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(config.ConfigError):
        config.load_settings(path)


@pytest.mark.parametrize("model", ["", "   ", 5])
def test_blank_agent_model_is_an_error(tmp_path: Path, model: object) -> None:
    """A model setting that names no model is refused rather than sent to the API."""
    path = tmp_path / "settings.json"
    config.save_settings({config.AGENT_MODEL_SETTING: model}, path)
    with pytest.raises(config.ConfigError):
        config.get_agent_model(path)


def test_saving_secrets_keeps_the_signing_key(tmp_path: Path) -> None:
    """Saving API keys without the signing key keeps the stored one, so the baseline stays valid."""
    path = tmp_path / "secrets.json"
    key = config.get_hmac_key(path)
    config.save_secrets({config.VIRUSTOTAL_KEY_NAME: "vt-key"}, path)
    assert config.get_hmac_key(path) == key
    assert config.load_secrets(path)[config.VIRUSTOTAL_KEY_NAME] == "vt-key"


def test_files_with_a_byte_order_mark_are_read(tmp_path: Path) -> None:
    """Secrets and settings saved by Windows PowerShell 5.1 (UTF-8 with a BOM) still load."""
    secrets_path = tmp_path / "secrets.json"
    secrets_path.write_bytes(b"\xef\xbb\xbf" + json.dumps({"virustotal_api_key": "x"}).encode())
    assert config.load_secrets(secrets_path) == {"virustotal_api_key": "x"}
    settings_path = tmp_path / "settings.json"
    settings_path.write_bytes(b"\xef\xbb\xbf" + json.dumps({config.AGENT_MODEL_SETTING: "m"}).encode())
    assert config.get_agent_model(settings_path) == "m"


@pytest.mark.parametrize("content", [b"\xff\xfe\x00bad", b"[" * 100_000])
def test_undecodable_or_deeply_nested_secrets_are_a_config_error(tmp_path: Path, content: bytes) -> None:
    """Bytes that are not UTF-8, or JSON too deep to parse, give ConfigError instead of a crash."""
    path = tmp_path / "secrets.json"
    path.write_bytes(content)
    with pytest.raises(config.ConfigError):
        config.load_secrets(path)


def test_a_secrets_file_that_cannot_be_read_is_never_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A locked secrets file is an error, not 'no secrets', so the signing key is never overwritten."""
    path = tmp_path / "secrets.json"
    saved = {"anthropic_api_key": "sk-ant-keep", config.HMAC_KEY_NAME: "ab" * 32}
    config.save_secrets(saved, path)
    real_read_text = Path.read_text

    def locked(self: Path, *args: Any, **kwargs: Any) -> str:
        """Pretend secrets.json is locked by another program."""
        if self == path:
            raise PermissionError("locked")
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", locked)
    with pytest.raises(PermissionError):
        config.get_hmac_key(path)
    monkeypatch.setattr(Path, "read_text", real_read_text)
    assert config.load_secrets(path) == saved


def test_check_interval_defaults_and_validates(tmp_path: Path) -> None:
    """The check interval comes from settings when set, and must be a sensible number."""
    path = tmp_path / "settings.json"
    assert config.get_check_interval(path) == config.CHECK_INTERVAL_SECONDS
    config.update_settings({config.CHECK_INTERVAL_SETTING: 30}, path)
    assert config.get_check_interval(path) == 30.0
    for bad in (0, -5, 10_000, "5", True):
        config.save_settings({config.CHECK_INTERVAL_SETTING: bad}, path)
        with pytest.raises(config.ConfigError):
            config.get_check_interval(path)


def test_demo_mode_is_off_unless_switched_on(tmp_path: Path) -> None:
    """Only an explicit true turns demo speed on."""
    path = tmp_path / "settings.json"
    assert config.get_demo_mode(path) is False
    config.update_settings({config.DEMO_MODE_SETTING: "yes"}, path)
    assert config.get_demo_mode(path) is False
    config.update_settings({config.DEMO_MODE_SETTING: True}, path)
    assert config.get_demo_mode(path) is True


def test_update_settings_keeps_other_settings(tmp_path: Path) -> None:
    """Saving one setting does not drop the others."""
    path = tmp_path / "settings.json"
    config.update_settings({config.AGENT_MODEL_SETTING: "claude-opus-5-5"}, path)
    config.update_settings({config.DEMO_MODE_SETTING: True}, path)
    assert config.load_settings(path) == {config.AGENT_MODEL_SETTING: "claude-opus-5-5", config.DEMO_MODE_SETTING: True}
