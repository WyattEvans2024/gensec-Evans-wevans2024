"""Tests for enrichment.py: what is sent to each service, how answers are read, and caching.

A fake HTTP session stands in for the real services; conftest.py blocks
real network access.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from typing import Any

import pytest
import requests

import config
from enrichment import HIDDEN, Enricher, extract_indicators

SHA256 = hashlib.sha256(b"sample").hexdigest()


class FakeResponse:
    """Just enough of requests.Response for the enricher."""

    def __init__(self, status_code: int = 200, body: Any = None, text: str = "") -> None:
        """Store the status code, JSON body and text to hand back."""
        self.status_code = status_code
        self._body = body
        self.text = text

    def json(self) -> Any:
        """Return the JSON body."""
        return self._body

    def raise_for_status(self) -> None:
        """Raise like requests does for error status codes."""
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} error")


class FakeSession:
    """Records every request and answers it with a handler chosen by the test."""

    def __init__(self, handler: Callable[..., FakeResponse]) -> None:
        """Answer requests with handler(method, url, **kwargs)."""
        self.headers: dict[str, str] = {}
        self.calls: list[dict[str, Any]] = []
        self._handler = handler

    def get(self, url: str, **kwargs: Any) -> FakeResponse:
        """Record and answer a GET request."""
        return self._answer("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> FakeResponse:
        """Record and answer a POST request."""
        return self._answer("POST", url, **kwargs)

    def _answer(self, method: str, url: str, **kwargs: Any) -> FakeResponse:
        """Record a request and return the handler's response."""
        self.calls.append({"method": method, "url": url, **kwargs})
        return self._handler(method, url, **kwargs)


def answer(response: FakeResponse) -> Callable[..., FakeResponse]:
    """Return a handler that always gives the same response."""

    def handler(method: str, url: str, **kwargs: Any) -> FakeResponse:
        """Give the fixed response."""
        return response

    return handler


def failing(method: str, url: str, **kwargs: Any) -> FakeResponse:
    """Handler that simulates a network timeout."""
    raise requests.Timeout("timed out")


@pytest.fixture
def keys() -> None:
    """Save an API key for every keyed service."""
    config.save_secrets(
        {
            config.VIRUSTOTAL_KEY_NAME: "vt-key",
            config.ABUSEIPDB_KEY_NAME: "abuse-key",
            config.URLHAUS_KEY_NAME: "urlhaus-key",
        }
    )


def enricher_with(handler: Callable[..., FakeResponse]) -> tuple[Enricher, FakeSession]:
    """Return an enricher whose requests go to handler, and its fake session."""
    session = FakeSession(handler)
    return Enricher(session=session, timeout=3), session


# ------------------------------------------------------------- VirusTotal


def test_virustotal_sends_only_the_hash_with_a_get(keys: None) -> None:
    """The lookup is a GET for the hash with the API key in a header; nothing is uploaded."""
    body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 3, "harmless": 60}, "reputation": -10}}}
    enricher, session = enricher_with(answer(FakeResponse(200, body)))
    result = enricher.lookup_file_hash(SHA256)
    assert result["status"] == "found"
    assert (result["malicious"], result["harmless"], result["reputation"]) == (3, 60, -10)
    [call] = session.calls
    assert call["method"] == "GET"
    assert call["url"].endswith("/files/" + SHA256)
    assert call["headers"] == {"x-apikey": "vt-key"}
    assert call["timeout"] == 3
    assert "data" not in call and "files" not in call


def test_virustotal_404_means_unknown_not_clean(keys: None) -> None:
    """A hash VirusTotal has never seen is reported as unknown."""
    enricher, _ = enricher_with(answer(FakeResponse(404)))
    result = enricher.lookup_file_hash(SHA256)
    assert result["status"] == "unknown"
    assert "not mean it is clean" in result["note"]


def test_lookups_without_keys_are_not_configured() -> None:
    """Missing API keys give "not configured" without any request."""
    enricher, session = enricher_with(failing)
    assert enricher.lookup_file_hash(SHA256)["status"] == "not configured"
    assert enricher.check_ip("8.8.8.8")["status"] == "not configured"
    assert enricher.check_url("http://example.test/")["status"] == "not configured"
    assert enricher.check_host("example.test")["status"] == "not configured"
    assert session.calls == []


def test_virustotal_rejects_something_that_is_not_a_hash(keys: None) -> None:
    """Only SHA-256 digests are looked up."""
    enricher, _ = enricher_with(failing)
    with pytest.raises(ValueError):
        enricher.lookup_file_hash("../../etc/passwd")


# --------------------------------------------------------- Pwned Passwords


def test_pwned_passwords_sends_only_five_hash_characters() -> None:
    """Only the 5-character SHA-1 prefix is sent; the suffix is matched locally."""
    digest = hashlib.sha1(b"password123").hexdigest().upper()
    body = f"0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{digest[5:]}:251682\r\nFFFF0000000000000000000000000000000:0\r\n"
    enricher, session = enricher_with(answer(FakeResponse(200, text=body)))
    result = enricher.check_password("password123")
    assert (result["status"], result["count"]) == ("breached", 251682)
    [call] = session.calls
    assert call["url"].endswith("/range/" + digest[:5])
    assert call["headers"] == {"Add-Padding": "true"}
    assert "password123" not in json.dumps(session.calls) + json.dumps(result)
    assert digest[5:] not in json.dumps(session.calls)


def test_padding_rows_are_not_breaches() -> None:
    """A padding row (count 0) that happens to match is not a breach."""
    digest = hashlib.sha1(b"unique-pass").hexdigest().upper()
    enricher, _ = enricher_with(answer(FakeResponse(200, text=f"{digest[5:]}:0\r\n")))
    assert enricher.check_password("unique-pass")["status"] == "not breached"


def test_password_cache_never_holds_the_password_or_its_hash() -> None:
    """The cache file is keyed so the password cannot be recovered from it."""
    digest = hashlib.sha1(b"hunter22").hexdigest().upper()
    enricher, _ = enricher_with(answer(FakeResponse(200, text=f"{digest[5:]}:9\r\n")))
    enricher.check_password("hunter22")
    cached = config.DATA_PATHS.enrichment_cache.read_text(encoding="utf-8")
    assert "hunter22" not in cached and digest not in cached and digest[5:] not in cached


# ---------------------------------------------------------------- AbuseIPDB


def test_abuseipdb_reports_the_score(keys: None) -> None:
    """The IP and key are sent and the report is summarised."""
    body = {"data": {"abuseConfidenceScore": 97, "totalReports": 40, "countryCode": "NL", "isp": "x", "usageType": "y"}}
    enricher, session = enricher_with(answer(FakeResponse(200, body)))
    result = enricher.check_ip("8.8.8.8")
    assert (result["status"], result["abuse_confidence_score"], result["total_reports"]) == ("reported", 97, 40)
    [call] = session.calls
    assert call["params"]["ipAddress"] == "8.8.8.8"
    assert call["headers"]["Key"] == "abuse-key"


@pytest.mark.parametrize("ip", ["10.0.0.1", "192.168.1.5", "127.0.0.1", "::1"])
def test_private_addresses_are_skipped(keys: None, ip: str) -> None:
    """Private and loopback addresses are not sent anywhere."""
    enricher, session = enricher_with(failing)
    assert enricher.check_ip(ip)["status"] == "skipped"
    assert session.calls == []


# ------------------------------------------------------------------ URLhaus


def test_urlhaus_url_and_host_lookups(keys: None) -> None:
    """URLs and hosts go to their own endpoints with the Auth-Key header."""

    def handler(method: str, url: str, **kwargs: Any) -> FakeResponse:
        """Answer the URL endpoint with a listing and the host endpoint with no results."""
        if url.endswith("/url/"):
            return FakeResponse(200, {"query_status": "ok", "threat": "malware_download", "url_status": "online"})
        return FakeResponse(200, {"query_status": "no_results"})

    enricher, session = enricher_with(handler)
    listed = enricher.check_url("http://bad.example.test/a.exe")
    assert (listed["status"], listed["threat"]) == ("listed", "malware_download")
    unknown = enricher.check_host("example.test")
    assert unknown["status"] == "unknown" and "does not mean it is safe" in unknown["note"]
    assert [call["data"] for call in session.calls] == [{"url": "http://bad.example.test/a.exe"}, {"host": "example.test"}]
    assert all(call["headers"] == {"Auth-Key": "urlhaus-key"} for call in session.calls)


def test_unexpected_urlhaus_answer_is_an_error_and_not_cached(keys: None) -> None:
    """An answer other than ok or no_results is reported as an error and asked again next time."""
    enricher, session = enricher_with(answer(FakeResponse(200, {"query_status": "invalid_url"})))
    assert enricher.check_url("http://x.test")["status"] == "error"
    enricher.check_url("http://x.test")
    assert len(session.calls) == 2


# -------------------------------------------------------------------- cache


def test_answers_are_cached_in_the_data_folder(keys: None) -> None:
    """A second lookup within the cache period does not hit the service."""
    enricher, session = enricher_with(answer(FakeResponse(404)))
    first, second = enricher.lookup_file_hash(SHA256), enricher.lookup_file_hash(SHA256)
    assert (first["cached"], second["cached"]) == (False, True)
    assert len(session.calls) == 1
    assert config.DATA_PATHS.enrichment_cache.exists()


def test_expired_answers_are_fetched_again(keys: None, monkeypatch: pytest.MonkeyPatch) -> None:
    """After ENRICHMENT_CACHE_HOURS the service is asked again."""
    enricher, session = enricher_with(answer(FakeResponse(404)))
    enricher.lookup_file_hash(SHA256)
    later = time.time() + config.ENRICHMENT_CACHE_HOURS * 3600 + 1

    def after_expiry() -> float:
        """Pretend the cache period has passed."""
        return later

    monkeypatch.setattr(time, "time", after_expiry)
    enricher.lookup_file_hash(SHA256)
    assert len(session.calls) == 2


def test_network_errors_are_reported_and_not_cached(keys: None) -> None:
    """A timeout gives status "error", and the next call tries again."""
    enricher, session = enricher_with(failing)
    result = enricher.lookup_file_hash(SHA256)
    assert result["status"] == "error" and "timed out" in result["error"]
    enricher.lookup_file_hash(SHA256)
    assert len(session.calls) == 2


def test_corrupt_cache_is_ignored(keys: None) -> None:
    """A damaged cache file is treated as empty."""
    config.DATA_PATHS.root.mkdir(parents=True, exist_ok=True)
    config.DATA_PATHS.enrichment_cache.write_text("{ broken", encoding="utf-8")
    enricher, _ = enricher_with(answer(FakeResponse(404)))
    assert enricher.lookup_file_hash(SHA256)["status"] == "unknown"


def test_default_timeout_comes_from_config(keys: None) -> None:
    """Without an explicit timeout every request uses HTTP_TIMEOUT_SECONDS."""
    session = FakeSession(answer(FakeResponse(404)))
    Enricher(session=session).lookup_file_hash(SHA256)
    assert session.calls[0]["timeout"] == config.HTTP_TIMEOUT_SECONDS


# --------------------------------------------------------------- extraction


def numbered(text: str) -> list[tuple[int, str]]:
    """Number the lines of a text from 1."""
    return list(enumerate(text.splitlines(), start=1))


def test_extract_indicators_finds_each_kind_with_its_line() -> None:
    """IPs, domains, URLs and passwords are found on the lines they appear."""
    code = (
        "import socket\n"
        "HOST = '203.0.113.7'\n"
        "URL = 'https://evil.example.com/payload.sh'\n"
        "C2 = \"c2-server.ru\"\n"
        "db_password = 'Winter2024!'\n"
        "MIRROR = 'ftp://admin:letmein@198.51.100.4/files'\n"
    )
    found = extract_indicators(numbered(code))
    assert found["ips"] == [{"value": "203.0.113.7", "line": 2}, {"value": "198.51.100.4", "line": 6}]
    assert {"value": "evil.example.com", "line": 3} in found["domains"]
    assert {"value": "c2-server.ru", "line": 4} in found["domains"]
    assert found["urls"] == [
        {"value": "https://evil.example.com/payload.sh", "line": 3},
        {"value": "ftp://admin:letmein@198.51.100.4/files", "line": 6},
    ]
    assert found["passwords"] == [{"value": "Winter2024!", "line": 5}, {"value": "letmein", "line": 6}]


def test_public_ipv6_addresses_are_found() -> None:
    """Public IPv6 addresses count as IPs; loopback and link-local ones do not."""
    found = extract_indicators([(1, "A = '2606:4700:4700::1111'"), (2, "B = 'fe80::1:2:3'")])
    assert found["ips"] == [{"value": "2606:4700:4700::1111", "line": 1}]


@pytest.mark.parametrize(
    "line",
    [
        "import os.path",
        "self.app = create_app()",
        "from config import settings.dev",
        "items = values[::2]",
        "version = '1.2.3.4.5'",
        "open('config.py')",
        "password = os.environ['DB_PASSWORD']",
    ],
)
def test_ordinary_code_is_not_an_indicator(line: str) -> None:
    """Attribute access, file names, slices, version strings and env lookups are ignored."""
    assert extract_indicators([(1, line)]) == {"ips": [], "domains": [], "urls": [], "passwords": []}


def test_check_indicators_routes_each_kind_and_hides_passwords(keys: None) -> None:
    """Each indicator type goes to its services, and passwords are never echoed."""
    digest = hashlib.sha1(b"Winter2024!").hexdigest().upper()

    def handler(method: str, url: str, **kwargs: Any) -> FakeResponse:
        """Answer every service with a minimal valid response."""
        if "abuseipdb" in url:
            return FakeResponse(200, {"data": {"abuseConfidenceScore": 0, "totalReports": 0}})
        if "pwnedpasswords" in url:
            return FakeResponse(200, text=f"{digest[5:]}:12\r\n")
        return FakeResponse(200, {"query_status": "no_results"})

    enricher, _ = enricher_with(handler)
    found = extract_indicators(numbered("IP = '203.0.113.7'\nsecret = 'Winter2024!'\n"))
    report = enricher.check_indicators(found)
    by_type = {result["type"]: result for result in report["results"]}
    assert set(by_type["ip"]) >= {"abuseipdb", "urlhaus"}
    assert by_type["password"]["value"] == HIDDEN
    assert by_type["password"]["hibp"]["status"] == "breached"
    assert "Winter2024!" not in json.dumps(report)
    assert report["skipped"] == 0


def test_check_indicators_respects_the_lookup_limit(keys: None) -> None:
    """Indicators beyond the limit are counted as skipped, not looked up."""
    enricher, session = enricher_with(answer(FakeResponse(200, {"query_status": "no_results"})))
    found = extract_indicators(numbered("\n".join(f"U{i} = 'http://h{i}.example.test/'" for i in range(5))))
    report = enricher.check_indicators(found, max_lookups=2)
    assert len(report["results"]) == 2
    assert report["skipped"] == len(found["urls"]) + len(found["domains"]) - 2
