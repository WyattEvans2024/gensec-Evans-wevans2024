"""Checks that each key the monitor uses works, for the Test buttons in the settings tab.

Each check sends one small, harmless request to the service: the EICAR test
file's hash to VirusTotal, a public DNS server's address to AbuseIPDB,
example.com to URLhaus, and a model lookup to Anthropic. A check never raises;
it returns a KeyCheck saying whether the key works and why. Keys are never
logged or put into a message.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import anthropic
import requests

import config
from enrichment import ABUSEIPDB_CHECK_URL, URLHAUS_HOST_LOOKUP, USER_AGENT, VIRUSTOTAL_FILE_URL

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
TEST_IP = "8.8.8.8"  # a well-known public address, so the lookup is harmless
TEST_HOST = "example.com"
ANTHROPIC_TIMEOUT_SECONDS = 20
NO_KEY = "No key entered or saved."


@dataclass(frozen=True)
class KeyCheck:
    """The outcome of testing one key."""

    ok: bool
    message: str


def check_anthropic(
    key: str, model: str, client_factory: Callable[..., Any] = anthropic.Anthropic
) -> KeyCheck:
    """Look up the chosen model with the key.

    An empty key tests the SDK's own credentials instead (ANTHROPIC_API_KEY or
    `ant auth login`), which the agent also falls back to.
    """
    options: dict[str, Any] = {"max_retries": 0, "timeout": ANTHROPIC_TIMEOUT_SECONDS}
    if key:
        options["api_key"] = key
    source = "The key" if key else "Your SDK sign-in"
    try:
        info = client_factory(**options).models.retrieve(model)
    except anthropic.AuthenticationError:
        return KeyCheck(False, f"{source} was rejected by Anthropic.")
    except anthropic.PermissionDeniedError:
        return KeyCheck(False, f"{source} is not allowed to use the API.")
    except anthropic.NotFoundError:
        return KeyCheck(False, f"{source} works, but {model} is not available to it.")
    except anthropic.APIConnectionError:
        return KeyCheck(False, "Could not reach the Anthropic API; check the network.")
    except anthropic.AnthropicError as exc:  # missing credentials, rate limits and the like
        return KeyCheck(False, f"Anthropic check failed: {type(exc).__name__}: {exc}")
    name = getattr(info, "display_name", None) or model
    return KeyCheck(True, f"{source} works; {name} is available.")


def check_virustotal(key: str, session: requests.Session | None = None) -> KeyCheck:
    """Ask VirusTotal about the EICAR test file."""
    if not key:
        return KeyCheck(False, NO_KEY)
    return _http_check(
        "VirusTotal",
        session,
        "GET",
        VIRUSTOTAL_FILE_URL.format(EICAR_SHA256),
        headers={"x-apikey": key},
        ok_statuses=(200, 404),  # 404: the key works, the hash is just unknown
    )


def check_abuseipdb(key: str, session: requests.Session | None = None) -> KeyCheck:
    """Ask AbuseIPDB about a public DNS server's address."""
    if not key:
        return KeyCheck(False, NO_KEY)
    return _http_check(
        "AbuseIPDB",
        session,
        "GET",
        ABUSEIPDB_CHECK_URL,
        headers={"Key": key, "Accept": "application/json"},
        params={"ipAddress": TEST_IP, "maxAgeInDays": "90"},
    )


def check_urlhaus(key: str, session: requests.Session | None = None) -> KeyCheck:
    """Ask URLhaus about example.com."""
    if not key:
        return KeyCheck(False, NO_KEY)
    return _http_check(
        "URLhaus",
        session,
        "POST",
        URLHAUS_HOST_LOOKUP,
        headers={"Auth-Key": key},
        data={"host": TEST_HOST},
    )


def check_hmac_format(key: str) -> KeyCheck:
    """Check that a signing key is hex text of at least 32 bytes."""
    if not key:
        return KeyCheck(False, NO_KEY)
    try:
        size = len(bytes.fromhex(key))
    except ValueError:
        return KeyCheck(False, "The signing key must contain only hex characters (0-9, a-f).")
    if size < config.HMAC_KEY_BYTES:
        return KeyCheck(False, f"The signing key must be at least {config.HMAC_KEY_BYTES * 2} hex characters.")
    return KeyCheck(True, f"A valid {size * 8}-bit signing key.")


def _http_check(
    service: str,
    session: requests.Session | None,
    method: str,
    url: str,
    ok_statuses: tuple[int, ...] = (200,),
    **request: Any,
) -> KeyCheck:
    """Send one request and turn its HTTP status into a KeyCheck."""
    session = session or requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    try:
        response = session.request(method, url, timeout=config.HTTP_TIMEOUT_SECONDS, **request)
    except requests.RequestException as exc:
        return KeyCheck(False, f"Could not reach {service}: {type(exc).__name__}.")
    status = response.status_code
    if status in ok_statuses:
        return KeyCheck(True, f"{service} accepted the key.")
    if status in (401, 403):
        return KeyCheck(False, f"{service} rejected the key (HTTP {status}).")
    if status == 429:
        return KeyCheck(True, f"{service} accepted the key, but its rate limit is used up for now.")
    return KeyCheck(False, f"{service} answered with HTTP {status}.")
