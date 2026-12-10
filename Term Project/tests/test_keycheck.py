"""Tests for keycheck.py: the settings tab's Test buttons, with fake services."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import anthropic
import httpx2
import pytest
import requests

import keycheck
from keycheck import KeyCheck


class FakeSession:
    """Stands in for requests.Session: records the request and answers with a fixed status."""

    def __init__(self, status: int = 200, error: Exception | None = None) -> None:
        """Set the status to answer with, or an error to raise."""
        self.status = status
        self.error = error
        self.headers: dict[str, str] = {}
        self.calls: list[dict[str, Any]] = []

    def request(self, method: str, url: str, **options: Any) -> SimpleNamespace:
        """Record the request and answer it."""
        self.calls.append({"method": method, "url": url, **options})
        if self.error is not None:
            raise self.error
        return SimpleNamespace(status_code=self.status)


CHECKS = [keycheck.check_virustotal, keycheck.check_abuseipdb, keycheck.check_urlhaus]


@pytest.mark.parametrize("check", CHECKS)
def test_a_working_key_is_reported_ok(check: Any) -> None:
    """HTTP 200 means the key works; the key goes in a header with a timeout, never in the message."""
    session = FakeSession(200)
    result = check("secret-key-123", session)
    assert result.ok
    call = session.calls[0]
    assert "secret-key-123" in call["headers"].values() and call["timeout"] > 0
    assert "secret-key-123" not in result.message


@pytest.mark.parametrize("check", CHECKS)
@pytest.mark.parametrize("status", [401, 403])
def test_a_rejected_key_fails(check: Any, status: int) -> None:
    """401 and 403 mean the service refused the key."""
    result = check("bad", FakeSession(status))
    assert not result.ok and "rejected" in result.message


@pytest.mark.parametrize("check", CHECKS)
def test_rate_limited_and_broken_answers(check: Any) -> None:
    """A rate limit still proves the key; other errors and network failures do not."""
    assert check("k", FakeSession(429)).ok
    assert not check("k", FakeSession(500)).ok
    offline = check("k", FakeSession(error=requests.ConnectionError("down")))
    assert not offline.ok and "Could not reach" in offline.message


@pytest.mark.parametrize("check", CHECKS)
def test_no_key_sends_nothing(check: Any) -> None:
    """Without a key nothing is sent."""
    session = FakeSession()
    assert check("", session) == KeyCheck(False, keycheck.NO_KEY)
    assert session.calls == []


def test_virustotal_unknown_hash_still_means_the_key_works() -> None:
    """VirusTotal's 404 for an unknown file proves the key was accepted."""
    session = FakeSession(404)
    assert keycheck.check_virustotal("k", session).ok
    assert keycheck.EICAR_SHA256 in session.calls[0]["url"]


def test_service_requests_are_harmless() -> None:
    """Each test asks about a public, harmless value."""
    session = FakeSession()
    keycheck.check_abuseipdb("k", session)
    keycheck.check_urlhaus("k", session)
    assert session.calls[0]["params"]["ipAddress"] == keycheck.TEST_IP
    assert session.calls[1]["data"] == {"host": keycheck.TEST_HOST} and session.calls[1]["method"] == "POST"


class FakeAnthropic:
    """Stands in for anthropic.Anthropic: records its options and answers a model lookup."""

    created: list[dict[str, Any]] = []
    error: Exception | None = None

    def __init__(self, **options: Any) -> None:
        """Record the client options."""
        FakeAnthropic.created.append(options)
        self.models = SimpleNamespace(retrieve=self.retrieve)

    def retrieve(self, model: str) -> SimpleNamespace:
        """Return the model, or raise the configured error."""
        if FakeAnthropic.error is not None:
            raise FakeAnthropic.error
        return SimpleNamespace(display_name=f"Model {model}")


@pytest.fixture(autouse=True)
def reset_fake_anthropic() -> None:
    """Start every test with a fresh fake client."""
    FakeAnthropic.created = []
    FakeAnthropic.error = None


def status_error(error_type: type[anthropic.APIStatusError], status: int) -> anthropic.APIStatusError:
    """Build an SDK status error as the client would raise it."""
    request = httpx2.Request("GET", "https://api.anthropic.com/v1/models/x")
    return error_type("refused", response=httpx2.Response(status, request=request), body=None)


def test_anthropic_key_works() -> None:
    """A model lookup that succeeds means the key works; retries are off so the test is quick."""
    result = keycheck.check_anthropic("sk-ant-key", "claude-sonnet-5-5", FakeAnthropic)
    assert result.ok and "Model claude-sonnet-5-5" in result.message
    assert FakeAnthropic.created[0]["api_key"] == "sk-ant-key" and FakeAnthropic.created[0]["max_retries"] == 0


def test_anthropic_without_a_key_tests_the_sdk_sign_in() -> None:
    """An empty field tests the SDK's own credentials, which the agent also falls back to."""
    result = keycheck.check_anthropic("", "claude-sonnet-5-5", FakeAnthropic)
    assert "api_key" not in FakeAnthropic.created[0]
    assert result.message.startswith("Your SDK sign-in works")


@pytest.mark.parametrize(
    ("error_type", "status", "words"),
    [
        (anthropic.AuthenticationError, 401, "rejected"),
        (anthropic.PermissionDeniedError, 403, "not allowed"),
        (anthropic.NotFoundError, 404, "not available"),
    ],
)
def test_anthropic_failures_are_explained(error_type: type[anthropic.APIStatusError], status: int, words: str) -> None:
    """Each kind of refusal gets its own explanation."""
    FakeAnthropic.error = status_error(error_type, status)
    result = keycheck.check_anthropic("k", "claude-sonnet-5-5", FakeAnthropic)
    assert not result.ok and words in result.message


def test_anthropic_unreachable_and_other_errors() -> None:
    """Network failures and other SDK errors are reported, never raised."""
    FakeAnthropic.error = anthropic.APIConnectionError(request=httpx2.Request("GET", "https://api.anthropic.com"))
    assert "Could not reach" in keycheck.check_anthropic("k", "m", FakeAnthropic).message
    FakeAnthropic.error = anthropic.AnthropicError("no credentials")
    result = keycheck.check_anthropic("", "m", FakeAnthropic)
    assert not result.ok and "no credentials" in result.message


@pytest.mark.parametrize(
    ("key", "ok"),
    [("", False), ("xyz", False), ("ab" * 31, False), ("ab" * 32, True), ("AB" * 40, True)],
)
def test_signing_key_format(key: str, ok: bool) -> None:
    """A signing key must be hex of at least 32 bytes."""
    assert keycheck.check_hmac_format(key).ok is ok
