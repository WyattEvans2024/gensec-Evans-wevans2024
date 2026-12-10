"""Settings for the code integrity monitor: folders, timing and secrets.

Everything private to the monitor lives in a data folder in the user's home
directory, outside the repository: API keys and the baseline signing key
(secrets.json), the user's settings (settings.json), the baseline, the vault
of known-good files, the hash cache, quarantined files and the alert log.
Nothing secret is stored in the repo.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from secrets import token_hex
from typing import Any

from fileutils import write_json_atomic

PROJECT_DIR = Path(__file__).resolve().parent
WATCHED_DIR = PROJECT_DIR / "Test Code Base"
DATA_DIR = Path.home() / ".code-integrity-monitor"

CHECK_INTERVAL_SECONDS = 5  # pause between two checks of the watched folder; see settings below
MIN_CHECK_INTERVAL_SECONDS = 1
MAX_CHECK_INTERVAL_SECONDS = 3600
FULL_REHASH_EVERY = 10  # every Nth check re-reads every file instead of trusting size and mtime

RULES_PATH = PROJECT_DIR / "rules" / "intruder.yar"  # YARA rules used by scanner.py

HTTP_TIMEOUT_SECONDS = 10  # longest wait for any threat-intelligence service
ENRICHMENT_CACHE_HOURS = 24  # how long lookup results are reused before asking again
MAX_INDICATOR_LOOKUPS = 25  # most indicators looked up for one file, to spare API quotas
MAX_TOOL_FILE_BYTES = 1_000_000  # largest file whose contents the MCP tools will read
MAX_TOOL_TEXT_CHARS = 15_000  # longest file text one MCP tool sends back; fits the agent's limit below

# The investigating agent. The model can be changed in settings.json ("agent_model").
AGENT_MODEL = "claude-sonnet-5-5"
AGENT_MODEL_SETTING = "agent_model"
# Models offered in the GUI's model picker, with the name shown for each.
MODEL_CHOICES = {
    "claude-sonnet-5-5": "Claude Sonnet 5.5 (default)",
    "claude-opus-5-5": "Claude Opus 5.5",
    "claude-haiku-5-5": "Claude Haiku 5.5",
}
AGENT_EFFORT = "medium"  # how hard the model thinks: low, medium, high, xhigh or max
AGENT_MAX_TOKENS = 32_000  # longest single model reply
MAX_AGENT_TURNS = 20  # most model replies in one investigation before a verdict is demanded
MAX_TOOL_RESULT_CHARS = 20_000  # longest tool result the agent passes back to the model

# Entries in secrets.json. A lookup whose key is missing reports "not configured".
HMAC_KEY_NAME = "hmac_key"  # the baseline signing key, created automatically
HMAC_KEY_BYTES = 32
VIRUSTOTAL_KEY_NAME = "virustotal_api_key"
ABUSEIPDB_KEY_NAME = "abuseipdb_api_key"
URLHAUS_KEY_NAME = "urlhaus_auth_key"
ANTHROPIC_KEY_NAME = "anthropic_api_key"  # optional; else the SDK's own sign-in is used

# Entries in settings.json besides the agent's model.
CHECK_INTERVAL_SETTING = "check_interval_seconds"
DEMO_MODE_SETTING = "demo_mode"  # true slows every step down so it can be followed on screen


class ConfigError(Exception):
    """Secrets or settings are malformed, in their file or in values passed to be saved."""


@dataclass(frozen=True)
class DataPaths:
    """Where each piece of monitor data lives inside one data folder."""

    root: Path

    @property
    def secrets(self) -> Path:
        """API keys for the lookup services and the baseline signing key."""
        return self.root / "secrets.json"

    @property
    def settings(self) -> Path:
        """User preferences that are not secret, such as the agent's model."""
        return self.root / "settings.json"

    @property
    def baseline(self) -> Path:
        """HMAC-signed record of every file's known-good SHA-256."""
        return self.root / "baseline.json"

    @property
    def cache(self) -> Path:
        """Signed size, modification time and hash of each file at its last check."""
        return self.root / "cache.json"

    @property
    def vault(self) -> Path:
        """Folder of known-good file copies, each named by its SHA-256."""
        return self.root / "vault"

    @property
    def quarantine(self) -> Path:
        """Folder that receives files taken out of the watched folder."""
        return self.root / "quarantine"

    @property
    def enrichment_cache(self) -> Path:
        """Recent threat-intelligence lookup results, so the same question isn't asked twice."""
        return self.root / "enrichment_cache.json"

    @property
    def lock(self) -> Path:
        """Lock file that keeps two parts of the monitor from changing the data at once."""
        return self.root / "engine.lock"

    @property
    def alert_log(self) -> Path:
        """Log of the monitor's alerts and actions, one JSON object per line."""
        return self.root / "alerts.log"


DATA_PATHS = DataPaths(DATA_DIR)


def load_secrets(path: Path | None = None) -> dict[str, str]:
    """Return the saved secrets, or an empty dict if none have been saved yet.

    Raises ConfigError if the file is not a JSON object of text values, rather
    than guessing and risking overwriting keys the user saved.
    """
    path = path or DATA_PATHS.secrets
    try:
        values = _read_json(path)
    except FileNotFoundError:
        return {}
    if not _is_text_map(values):
        raise ConfigError(f"{path} must hold a JSON object of text values; fix or delete it.")
    return values


def save_secrets(values: Mapping[str, str], path: Path | None = None) -> None:
    """Replace the saved secrets with values, a map of names to text.

    The baseline signing key is kept even when values leaves it out, because
    losing it would make the intact baseline look tampered with.
    """
    if not _is_text_map(values):
        raise ConfigError("Secrets must map text names to text values.")
    path = path or DATA_PATHS.secrets
    values = dict(values)
    if HMAC_KEY_NAME not in values:
        stored = load_secrets(path).get(HMAC_KEY_NAME)
        if stored is not None:
            values[HMAC_KEY_NAME] = stored
    write_json_atomic(path, values)


def get_hmac_key(path: Path | None = None) -> bytes:
    """Return the baseline signing key, creating and saving a random one on first use."""
    path = path or DATA_PATHS.secrets
    values = load_secrets(path)
    if HMAC_KEY_NAME not in values:
        values[HMAC_KEY_NAME] = token_hex(HMAC_KEY_BYTES)
        save_secrets(values, path)
    try:
        key = bytes.fromhex(values[HMAC_KEY_NAME])
    except ValueError:
        key = b""
    if len(key) < HMAC_KEY_BYTES:
        raise ConfigError(
            f"{HMAC_KEY_NAME} in {path} must be at least {HMAC_KEY_BYTES * 2} hex characters."
        )
    return key


def load_settings(path: Path | None = None) -> dict[str, Any]:
    """Return the saved settings, or an empty dict if none have been saved yet.

    Raises ConfigError if the file is not a JSON object.
    """
    path = path or DATA_PATHS.settings
    try:
        values = _read_json(path)
    except FileNotFoundError:
        return {}
    if not isinstance(values, dict):
        raise ConfigError(f"{path} must hold a JSON object; fix or delete it.")
    return values


def save_settings(values: Mapping[str, Any], path: Path | None = None) -> None:
    """Replace the saved settings with values, a JSON-compatible map."""
    write_json_atomic(path or DATA_PATHS.settings, dict(values))


def get_agent_model(path: Path | None = None) -> str:
    """Return the model the agent uses: the saved setting, or AGENT_MODEL if none is set."""
    model = load_settings(path).get(AGENT_MODEL_SETTING)
    if model is None:
        return AGENT_MODEL
    if not isinstance(model, str) or not model.strip():
        raise ConfigError(f"{AGENT_MODEL_SETTING} in settings.json must be a model name.")
    return model.strip()


def get_check_interval(path: Path | None = None) -> float:
    """Return the seconds between checks: the saved setting, or CHECK_INTERVAL_SECONDS.

    Raises ConfigError if the saved value is not a number within the allowed range.
    """
    value = load_settings(path).get(CHECK_INTERVAL_SETTING)
    if value is None:
        return float(CHECK_INTERVAL_SECONDS)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not (
        MIN_CHECK_INTERVAL_SECONDS <= value <= MAX_CHECK_INTERVAL_SECONDS
    ):
        raise ConfigError(
            f"{CHECK_INTERVAL_SETTING} in settings.json must be a number of seconds from "
            f"{MIN_CHECK_INTERVAL_SECONDS} to {MAX_CHECK_INTERVAL_SECONDS}."
        )
    return float(value)


def get_demo_mode(path: Path | None = None) -> bool:
    """Return True if demo speed (every step slowed down) is switched on in the settings."""
    return load_settings(path).get(DEMO_MODE_SETTING) is True


def update_settings(changes: Mapping[str, Any], path: Path | None = None) -> None:
    """Save some settings, keeping every other saved setting as it is."""
    values = load_settings(path)
    values.update(changes)
    save_settings(values, path)


def mask_key(key: str | None) -> str:
    """Return a key that is safe to show on screen, such as 'sk-ant-...wxyz'.

    Only the first 7 and last 4 characters are kept. Keys shorter than 24
    characters are hidden completely, so at least 13 characters of a key are
    never shown. An empty key gives an empty string.
    """
    if not key:
        return ""
    if len(key) < 24:
        return "*" * 8
    return f"{key[:7]}...{key[-4:]}"


def _read_json(path: Path) -> Any:
    """Read a JSON file, allowing the byte-order mark some Windows editors add.

    Raises FileNotFoundError if it is missing and ConfigError if it cannot be
    read as JSON.
    """
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (ValueError, RecursionError) as exc:  # ValueError covers undecodable bytes too
        raise ConfigError(f"{path} is not valid JSON ({exc}); fix or delete it.") from None


def _is_text_map(values: object) -> bool:
    """True if values is a mapping whose keys and values are all strings."""
    return isinstance(values, Mapping) and all(
        isinstance(name, str) and isinstance(value, str) for name, value in values.items()
    )
