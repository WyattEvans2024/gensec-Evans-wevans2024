"""Settings for the code integrity monitor: folders, timing and secrets.

Everything private to the monitor lives in a data folder in the user's home
directory, outside the repository: API keys and the baseline signing key
(secrets.json), the baseline, the vault of known-good files, the hash cache,
quarantined files and the alert log. Nothing secret is stored in the repo.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from secrets import token_hex

from fileutils import write_json_atomic

PROJECT_DIR = Path(__file__).resolve().parent
WATCHED_DIR = PROJECT_DIR / "Test Code Base"
DATA_DIR = Path.home() / ".code-integrity-monitor"

CHECK_INTERVAL_SECONDS = 5  # pause between two checks of the watched folder
FULL_REHASH_EVERY = 10  # every Nth check re-reads every file instead of trusting size and mtime

RULES_PATH = PROJECT_DIR / "rules" / "intruder.yar"  # YARA rules used by scanner.py

HTTP_TIMEOUT_SECONDS = 10  # longest wait for any threat-intelligence service
ENRICHMENT_CACHE_HOURS = 24  # how long lookup results are reused before asking again
MAX_INDICATOR_LOOKUPS = 25  # most indicators looked up for one file, to spare API quotas
MAX_TOOL_FILE_BYTES = 1_000_000  # largest file whose contents the MCP tools will read
MAX_TOOL_TEXT_CHARS = 60_000  # longest text one MCP tool sends back to the model

# Entries in secrets.json. A lookup whose key is missing reports "not configured".
HMAC_KEY_NAME = "hmac_key"  # the baseline signing key, created automatically
HMAC_KEY_BYTES = 32
VIRUSTOTAL_KEY_NAME = "virustotal_api_key"
ABUSEIPDB_KEY_NAME = "abuseipdb_api_key"
URLHAUS_KEY_NAME = "urlhaus_auth_key"


class ConfigError(Exception):
    """secrets.json exists but cannot be used as it is."""


@dataclass(frozen=True)
class DataPaths:
    """Where each piece of monitor data lives inside one data folder."""

    root: Path

    @property
    def secrets(self) -> Path:
        """API keys for the lookup services and the baseline signing key."""
        return self.root / "secrets.json"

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
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    try:
        values = json.loads(text)
    except ValueError as exc:
        raise ConfigError(f"{path} is not valid JSON ({exc}); fix or delete it.") from None
    if not _is_text_map(values):
        raise ConfigError(f"{path} must hold a JSON object of text values; fix or delete it.")
    return values


def save_secrets(values: Mapping[str, str], path: Path | None = None) -> None:
    """Replace the saved secrets with values, a map of names to text."""
    if not _is_text_map(values):
        raise ConfigError("Secrets must map text names to text values.")
    write_json_atomic(path or DATA_PATHS.secrets, dict(values))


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


def _is_text_map(values: object) -> bool:
    """True if values is a mapping whose keys and values are all strings."""
    return isinstance(values, Mapping) and all(
        isinstance(name, str) and isinstance(value, str) for name, value in values.items()
    )
