"""Threat-intelligence lookups for the code integrity monitor.

Services used, and what each one is sent:

* VirusTotal: a file's SHA-256 only. Files are never uploaded. A 404 means
  VirusTotal has never seen the file, which is "unknown", not "clean".
* Have I Been Pwned (Pwned Passwords range API): only the first 5 characters
  of the password's SHA-1 (k-anonymity). The password never leaves the machine.
* AbuseIPDB: public IP addresses (private and reserved ones are skipped).
* URLhaus: URLs (without any user name or password in them) and host names
  (private and reserved IP addresses are skipped).

Indicators (IPs, domains, URLs and hardcoded passwords) are pulled from the
changed lines of a file. Results are cached in the data folder for a while,
every request has a timeout, and a service whose API key is missing from
secrets.json reports "not configured" instead of failing.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import time
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import requests

import config
from fileutils import write_json_atomic

VIRUSTOTAL_FILE_URL = "https://www.virustotal.com/api/v3/files/{}"
HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{}"
ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
URLHAUS_URL_LOOKUP = "https://urlhaus-api.abuse.ch/v1/url/"
URLHAUS_HOST_LOOKUP = "https://urlhaus-api.abuse.ch/v1/host/"
USER_AGENT = "code-integrity-monitor"
ABUSEIPDB_MAX_AGE_DAYS = 90
HIDDEN = "********"  # shown instead of a hardcoded password

SHA256_HEX = re.compile(r"[0-9a-fA-F]{64}")
URL_PATTERN = re.compile(r"\b(?:https?|ftp)://[^\s'\"<>`)\]}]+", re.IGNORECASE)
IPV4_PATTERN = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# At least three colons, so slices such as "[::2]" (a valid address) are not picked up.
IPV6_PATTERN = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){3,7}[0-9A-Fa-f]{0,4}(?![\w:])")
STRING_LITERAL = re.compile(r"""(['"])(.*?)\1""")
# Bare domains are looked for inside string literals and in a few host
# settings and commands (HOST_CONTEXT_PATTERN), and only with common
# top-level domains, so code such as "self.app" or "config.py" is not
# mistaken for a domain. A match may not start inside a label, which
# keeps long dotted strings from making the search slow; labels that cannot
# be part of a host name ("*." and "_dmarc.") are blanked out first by
# NON_HOST_LABEL so the domain after them is still found.
DOMAIN_PATTERN = re.compile(
    r"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|info|biz|io|co|me|xyz|top|online|site|club|live|app|dev|cloud|pro|"
    r"tk|ml|ga|cf|gq|pw|cc|su|ru|cn|uk|de|fr|nl|in|br|jp|kr|ir|kp|onion|ws|to|us|ca|eu|"
    r"tech|store|icu|buzz|shop|link|click|work|cyou|rest|monster|lol)\b",
    re.IGNORECASE,
)
# A dotted label holding "_" or "*", which no host name has ("*.", "_dmarc.",
# "a_b."). It may only start where a run of such characters starts, so every
# character is looked at a bounded number of times.
NON_HOST_LABEL = re.compile(r"(?<![\w*-])[\w*-]*+\.")
# Top-level domains that are also common file extensions or module names
# ("main.cc", "flask.app", "settings.dev"): a two-label name ending in one of
# them counts as a domain only if its first label has a digit or hyphen
# ("evil-c2.cc"), and a longer one only if it is not a settings or config
# module path.
AMBIGUOUS_TLDS = frozenset({"app", "dev", "cc"})
PLAIN_WORD = re.compile(r"[a-z_]+")
MODULE_WORDS = frozenset({"settings", "config", "conf", "configs"})
# Reverse-DNS package and bundle IDs such as "com.example.app".
REVERSE_DNS_FIRST_LABELS = frozenset({"com", "org", "net"})
# Hosts written outside string literals: /dev/tcp/HOST, nc HOST PORT and
# "host: HOST" style settings. Every quantifier is possessive, so the
# search cannot backtrack; the host itself is checked with DOMAIN_PATTERN,
# and a host setting also with _looks_like_a_domain ("server = self.app").
HOST_CONTEXT_PATTERN = re.compile(
    r"/dev/(?:tcp|udp)/([\w.-]++)"
    r"|\b(?:nc|ncat|netcat)\b(?:\s++-\w++)*+\s++([\w.-]++)"
    r"|\b(?:host|hostname|server)\s*+[:=]\s*+([\w.-]++)",
    re.IGNORECASE,
)
MAX_DOMAIN_LENGTH = 253
# Version strings such as "1.0.0.1" look like IPv4 addresses. An IPv4
# candidate is skipped when the text just before it ends in a version name
# and its punctuation (__version__ = ', AssemblyVersion(", VERSION: ). The
# word must start a name or be a CamelCase part, so "conversion_server"
# does not count, and the name must end at the word or one of a few version
# suffixes (VERSION_STRING, version_info), so VERSION_SERVER and
# api_version_host do not count either. A comma does not join them, so in
# print(version, "1.2.3.4") the address is kept. Only VERSION_LOOKBACK
# characters are searched.
VERSION_PREFIX = re.compile(
    r"(?:(?<![A-Za-z])[vV][eE][rR][sS][iI][oO][nN]|Version)"
    r"(?:__|_?(?i:string|str|info|number))?+"
    r"[\s'\"=:(\[]*+$"
)
VERSION_LOOKBACK = 64
# name = "value", "name": "value" or name == "value". The name is matched
# possessively (it never gives characters back), so no line can make the
# search backtrack for long; whether the name mentions a password is
# checked afterwards.
NAME_VALUE_PATTERN = re.compile(
    r"""(?<![\w-])([\w-]++)['"]?\s*(?:[=!]==?|[:=])\s*[rbuf]?(['"])([^'"\n]{4,128})\2"""
)
# A whole config line with an unquoted value: .env, INI and YAML files.
# Values with brackets, quotes, $, % or braces are code or references to
# other settings, not passwords. Matched from the start of the line only.
# The second group is the separator with its spacing: " = " reads as code.
CONFIG_VALUE_PATTERN = re.compile(
    r"""\s*+(?:export\s++)?([\w.-]++)(\s*+[:=]\s*+)([^\s'"#$%{}()\[\]<>,;]{4,128})\s*+$"""
)
# "pass" counts only as the last word of a name, as in DB_PASS, not in
# "bypass" or "pass_through".
PASSWORD_NAME = re.compile(r"password|passwd|pwd|passphrase|secret|(?<![a-z])pass$", re.IGNORECASE)
# Names that describe a password rather than hold one: where it is stored
# (PASSWORD_FILE, secret_path, password_reset_url), what kind it is
# (password_type, secret_hash, PASSWORD_HASHER, secret_encoding), how long it
# lasts or how it is checked (password_max_age, secret_ttl,
# password_expires_in, password_min_length) or which object it refers to
# (secretName, secretKeyRef); PWD and OLDPWD are the shell's working folders.
DESCRIPTIVE_NAME = re.compile(
    r"(?i:[_.-](?:file|path|url|uri|dir|name|ref|type|hash|hasher|algorithm|encoding|scheme"
    r"|age|ttl|expiry|expires_in|length|rounds|policy))$"
    r"|(?:File|Path|Url|URL|Uri|Dir|Name|Ref|Type|Hash|Hasher|Algorithm|Encoding|Scheme"
    r"|Age|Ttl|TTL|Expiry|ExpiresIn|Length|Rounds|Policy)$"
    r"|^(?i:(?:old)?pwd)$"
)
# Values that are file or folder paths: absolute, home, relative or drive paths.
PATH_VALUE = re.compile(r"[/~.\\]|[A-Za-z]:|.*[/\\]")
# An identifier or attribute chain; one with "_" or "." in it (hashlib.sha256,
# key_v2) is code rather than a password.
IDENTIFIER = re.compile(r"[A-Za-z_][\w.]*+")
# On a code-style line, a lowercase password word with at most one digit after
# it (password2) is another variable's name; Password1 or password123 is a
# real weak password.
PASSWORD_WORD_VALUE = re.compile(r"(?:password|passwd|pwd|passphrase|secret|pass)\d?")
# An unquoted value counts only under a name that ends with the password word,
# optionally followed by key or token (DB_PASSWORD, ADMIN_PWD, SECRET_KEY);
# names that only describe a password (password_encryption, secret_region)
# are left out.
UNQUOTED_PASSWORD_NAME = re.compile(
    r"(?i:password|passwd|pwd|passphrase|secret|(?<![a-z])pass)(?:[_.-]?(?i:key|token))?$", re.IGNORECASE
)
# In code (name = value) a lowercase word with a one- or two-digit suffix
# (arg1, token1) is a variable, not a password.
NUMBERED_VARIABLE = re.compile(r"[a-z]++\d{1,2}")
# Durations and counts with a unit (180d, 3600s, 90days, 15min).
DURATION_VALUE = re.compile(
    r"\d++(?i:ms|s|m|h|d|w|y|sec|secs|seconds?|min|mins|minutes?|hours?|days?|weeks?|months?|years?)"
)
HAS_LETTER = re.compile(r"[A-Za-z]")
# A digit or a symbol other than "." and "_", which set a password apart
# from identifiers such as None or self.password.
HAS_DIGIT_OR_SYMBOL = re.compile(r"[^A-Za-z._]")


def extract_indicators(lines: Iterable[tuple[int, str]]) -> dict[str, list[dict[str, Any]]]:
    """Pull IPs, domains, URLs and hardcoded passwords out of numbered lines of text.

    Returns {"ips": [...], "domains": [...], "urls": [...], "passwords": [...]},
    each a list of {"value", "line"} for the first line every value appears on.
    """
    found: dict[str, dict[str, int]] = {"ips": {}, "domains": {}, "urls": {}, "passwords": {}}
    for number, line in lines:
        for url in URL_PATTERN.findall(line):
            url = url.rstrip(".,;:'\"")
            try:
                parts = urlsplit(url)
                port = parts.port
            except ValueError:  # such as a port that is not a number
                continue
            if parts.password:
                found["passwords"].setdefault(parts.password, number)
            if parts.username is not None or parts.password is not None:
                # Keep credentials out of lookups, results and the cache.
                netloc = (parts.hostname or "") + (f":{port}" if port else "")
                url = urlunsplit(parts._replace(netloc=netloc))
            found["urls"].setdefault(url, number)
            if parts.hostname:
                _add_host(found, parts.hostname, number)
        for match in IPV4_PATTERN.finditer(line):
            if not VERSION_PREFIX.search(line, max(0, match.start() - VERSION_LOOKBACK), match.start()):
                _add_ip(found, match.group(), number)
        for candidate in IPV6_PATTERN.findall(line):
            _add_ip(found, candidate, number)
        for _, literal in STRING_LITERAL.findall(line):
            for domain in DOMAIN_PATTERN.findall(NON_HOST_LABEL.sub(_blank_non_host_label, literal)):
                if _looks_like_a_domain(domain):
                    found["domains"].setdefault(domain.lower(), number)
        for tcp_host, nc_host, setting_host in HOST_CONTEXT_PATTERN.findall(line):
            host = tcp_host or nc_host or setting_host  # only one of the alternatives matched
            if len(host) > MAX_DOMAIN_LENGTH or not DOMAIN_PATTERN.fullmatch(host):
                continue
            if setting_host and not _looks_like_a_domain(host):
                continue
            found["domains"].setdefault(host.lower(), number)
        for name, _, value in NAME_VALUE_PATTERN.findall(line):
            if _names_a_password(name):
                found["passwords"].setdefault(value, number)
        config_line = CONFIG_VALUE_PATTERN.match(line)
        if config_line and _is_unquoted_password(*config_line.groups()):
            found["passwords"].setdefault(config_line.group(3), number)
    return {
        kind: [{"value": value, "line": number} for value, number in values.items()]
        for kind, values in found.items()
    }


def _blank_non_host_label(match: re.Match[str]) -> str:
    """Replace a dotted label that no host name could have with a space; keep any other."""
    label = match.group()
    return " " if "_" in label or "*" in label else label


def _looks_like_a_domain(domain: str) -> bool:
    """Return False for module names, file names and package IDs that only look like domains."""
    labels = domain.lower().split(".")
    if labels[0] in REVERSE_DNS_FIRST_LABELS:
        return False
    if labels[-1] in AMBIGUOUS_TLDS:
        if len(labels) == 2:
            return not PLAIN_WORD.fullmatch(labels[0])
        return labels[-2] not in MODULE_WORDS
    return True


def _names_a_password(name: str) -> bool:
    """Return whether a setting or variable name holds a password, not something about one."""
    return bool(PASSWORD_NAME.search(name)) and not DESCRIPTIVE_NAME.search(name)


def _is_unquoted_password(name: str, separator: str, value: str) -> bool:
    """Return whether an unquoted config value under name looks like a hardcoded password.

    The value needs a letter and a digit or symbol, so identifiers such as
    None or self.password are not taken for passwords; YAML tags, anchors and
    aliases (!vault, &x, *x) are not values, and neither are file paths,
    attribute chains, snake_case identifiers, durations such as 90days or,
    on a code-style "name = value" line, variable names such as password2
    and arg1. The name must end with the password word (DB_PASSWORD,
    SECRET_KEY), so settings such as password_encryption are skipped.
    """
    code_like = separator.strip() == "=" and separator != "="
    return (
        _names_a_password(name)
        and bool(UNQUOTED_PASSWORD_NAME.search(name))
        and value[0] not in "!&*"
        and not PATH_VALUE.match(value)
        and not (IDENTIFIER.fullmatch(value) and ("_" in value or "." in value))
        and not (code_like and PASSWORD_WORD_VALUE.fullmatch(value))
        and not DURATION_VALUE.fullmatch(value)
        and not (code_like and NUMBERED_VARIABLE.fullmatch(value))
        and bool(HAS_LETTER.search(value))
        and bool(HAS_DIGIT_OR_SYMBOL.search(value))
    )


def _add_ip(found: dict[str, dict[str, int]], candidate: str, number: int) -> bool:
    """Record candidate as an IP if it is a valid address; return whether it was one.

    IPv6 candidates are kept only when they are public: private and special
    IPv6 forms turn up in code far more often by accident than on purpose.
    """
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    if address.version == 6 and not address.is_global:
        return False
    found["ips"].setdefault(str(address), number)
    return True


def _add_host(found: dict[str, dict[str, int]], host: str, number: int) -> None:
    """Record a URL's host as an IP or, failing that, as a domain."""
    if not _add_ip(found, host, number):
        found["domains"].setdefault(host.lower(), number)


def _not_configured(service: str, indicator: str) -> dict[str, Any]:
    """Result for a lookup whose API key is not in secrets.json."""
    return {
        "service": service,
        "indicator": indicator,
        "status": "not configured",
        "note": f"No {service} API key in secrets.json, so this was not checked.",
    }


class Enricher:
    """Looks indicators up in threat-intelligence services, caching the answers."""

    def __init__(
        self,
        data_paths: config.DataPaths | None = None,
        session: requests.Session | None = None,
        timeout: float | None = None,
    ) -> None:
        """Set up lookups; anything left out comes from config.py."""
        self.paths = data_paths or config.DATA_PATHS
        self._session = session or requests.Session()
        self._session.headers["User-Agent"] = USER_AGENT
        self._timeout = config.HTTP_TIMEOUT_SECONDS if timeout is None else timeout

    # ------------------------------------------------------------- lookups

    def lookup_file_hash(self, sha256: str) -> dict[str, Any]:
        """Ask VirusTotal what it knows about a file's SHA-256 (the file is never uploaded)."""
        if not SHA256_HEX.fullmatch(sha256):
            raise ValueError("Expected a SHA-256 hex digest.")
        sha256 = sha256.lower()
        key = self._api_key(config.VIRUSTOTAL_KEY_NAME)
        if not key:
            return _not_configured("virustotal", sha256)
        return self._cached("virustotal", sha256, sha256, self._virustotal, sha256, key)

    def check_password(self, password: str) -> dict[str, Any]:
        """Check a password against Pwned Passwords, sending only 5 characters of its SHA-1."""
        digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        # The cache is keyed by an HMAC of the hash, so it never holds anything
        # that could be turned back into the password without the secret key.
        cache_id = hmac.new(config.get_hmac_key(self.paths.secrets), digest.encode(), "sha256").hexdigest()
        return self._cached("hibp", HIDDEN, cache_id, self._pwned_passwords, digest[:5], digest[5:])

    def check_ip(self, ip: str) -> dict[str, Any]:
        """Look a public IP address up in AbuseIPDB; private and reserved addresses are skipped."""
        address = ipaddress.ip_address(ip)
        if not address.is_global:
            return {
                "service": "abuseipdb",
                "indicator": str(address),
                "status": "skipped",
                "note": "Private or reserved address; there is nothing to look up.",
            }
        key = self._api_key(config.ABUSEIPDB_KEY_NAME)
        if not key:
            return _not_configured("abuseipdb", str(address))
        return self._cached("abuseipdb", str(address), str(address), self._abuseipdb, str(address), key)

    def check_url(self, url: str) -> dict[str, Any]:
        """Look a URL up in URLhaus."""
        return self._urlhaus_lookup("url", url)

    def check_host(self, host: str) -> dict[str, Any]:
        """Look a domain name or IP address up in URLhaus; private and reserved addresses are skipped."""
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None  # a domain name
        if address is not None and not address.is_global:
            return {
                "service": "urlhaus",
                "indicator": str(address),
                "status": "skipped",
                "note": "Private or reserved address; there is nothing to look up.",
            }
        return self._urlhaus_lookup("host", host)

    def check_indicators(
        self, indicators: dict[str, list[dict[str, Any]]], max_lookups: int | None = None
    ) -> dict[str, Any]:
        """Look up every indicator from extract_indicators, up to max_lookups of them.

        IPs go to AbuseIPDB and URLhaus, domains and URLs to URLhaus, and
        passwords to Pwned Passwords (shown hidden in the results). URLs and
        passwords are looked up first, as the most telling. Returns
        {"results": [...], "skipped": [...]}, where skipped names each
        indicator that was over the limit.
        """
        limit = config.MAX_INDICATOR_LOOKUPS if max_lookups is None else max_lookups
        checks: list[tuple[str, dict[str, Any], dict[str, Callable[[str], dict[str, Any]]]]] = []
        checks += [("url", item, {"urlhaus": self.check_url}) for item in indicators["urls"]]
        checks += [("password", item, {"hibp": self.check_password}) for item in indicators["passwords"]]
        checks += [("ip", item, {"abuseipdb": self.check_ip, "urlhaus": self.check_host}) for item in indicators["ips"]]
        checks += [("domain", item, {"urlhaus": self.check_host}) for item in indicators["domains"]]
        results = []
        for kind, item, lookups in checks[:limit]:
            shown = HIDDEN if kind == "password" else item["value"]
            result: dict[str, Any] = {"type": kind, "value": shown, "line": item["line"]}
            for name, lookup in lookups.items():
                result[name] = lookup(item["value"])
            results.append(result)
        skipped = [
            {"type": kind, "value": HIDDEN if kind == "password" else item["value"], "line": item["line"]}
            for kind, item, _ in checks[limit:]
        ]
        return {"results": results, "skipped": skipped}

    # ------------------------------------------------------- service calls

    def _virustotal(self, sha256: str, key: str) -> dict[str, Any]:
        """Fetch VirusTotal's report on a file hash with a GET request."""
        response = self._session.get(
            VIRUSTOTAL_FILE_URL.format(sha256), headers={"x-apikey": key}, timeout=self._timeout
        )
        if response.status_code == 404:
            return {
                "status": "unknown",
                "note": "VirusTotal has never seen this file. That does not mean it is clean.",
            }
        response.raise_for_status()
        attributes = response.json()["data"]["attributes"]
        stats = attributes.get("last_analysis_stats", {})
        return {
            "status": "found",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": attributes.get("reputation"),
            "link": f"https://www.virustotal.com/gui/file/{sha256}",
        }

    def _pwned_passwords(self, prefix: str, suffix: str) -> dict[str, Any]:
        """Fetch the Pwned Passwords range for a 5-character SHA-1 prefix and find the suffix."""
        response = self._session.get(
            HIBP_RANGE_URL.format(prefix), headers={"Add-Padding": "true"}, timeout=self._timeout
        )
        response.raise_for_status()
        for line in response.text.splitlines():
            candidate, _, count = line.partition(":")
            if candidate.strip().upper() == suffix and int(count) > 0:  # padding rows have count 0
                return {"status": "breached", "count": int(count)}
        return {"status": "not breached", "count": 0}

    def _abuseipdb(self, ip: str, key: str) -> dict[str, Any]:
        """Fetch AbuseIPDB's report on an IP address."""
        response = self._session.get(
            ABUSEIPDB_CHECK_URL,
            params={"ipAddress": ip, "maxAgeInDays": ABUSEIPDB_MAX_AGE_DAYS},
            headers={"Key": key, "Accept": "application/json"},
            timeout=self._timeout,
        )
        response.raise_for_status()
        data = response.json()["data"]
        return {
            "status": "reported" if data.get("totalReports") else "no reports",
            "abuse_confidence_score": data.get("abuseConfidenceScore"),
            "total_reports": data.get("totalReports"),
            "country": data.get("countryCode"),
            "isp": data.get("isp"),
            "usage_type": data.get("usageType"),
        }

    def _urlhaus_lookup(self, kind: str, value: str) -> dict[str, Any]:
        """Look a URL or host up in URLhaus, if a key is configured."""
        key = self._api_key(config.URLHAUS_KEY_NAME)
        if not key:
            return _not_configured("urlhaus", value)
        return self._cached("urlhaus", value, f"{kind}:{value}", self._urlhaus, kind, value, key)

    def _urlhaus(self, kind: str, value: str, key: str) -> dict[str, Any]:
        """Fetch URLhaus's record of a URL or host."""
        endpoint = URLHAUS_URL_LOOKUP if kind == "url" else URLHAUS_HOST_LOOKUP
        response = self._session.post(endpoint, data={kind: value}, headers={"Auth-Key": key}, timeout=self._timeout)
        response.raise_for_status()
        body = response.json()
        status = body.get("query_status")
        if status == "no_results":
            return {"status": "unknown", "note": "URLhaus has no record of it. That does not mean it is safe."}
        if status != "ok":
            raise ValueError(f"URLhaus answered {status!r}")
        if kind == "url":
            return {
                "status": "listed",
                "threat": body.get("threat"),
                "url_status": body.get("url_status"),
                "tags": body.get("tags"),
            }
        return {
            "status": "listed",
            "url_count": body.get("url_count"),
            "blacklists": body.get("blacklists"),
        }

    # ---------------------------------------------------------- plumbing

    def _api_key(self, name: str) -> str:
        """Return an API key from secrets.json, or '' when it is not set."""
        return config.load_secrets(self.paths.secrets).get(name, "").strip()

    def _cached(
        self, service: str, indicator: str, cache_id: str, fetch: Callable[..., dict[str, Any]], *args: Any
    ) -> dict[str, Any]:
        """Return a fresh cached answer, or call fetch(*args) and cache what it returns.

        Network and parsing errors are returned as status "error" and are not
        cached, so the next call tries again.
        """
        cache_key = f"{service}:{cache_id}"
        cache = self._load_cache()
        entry = cache.get(cache_key)
        if isinstance(entry, dict) and time.time() - entry.get("time", 0) < config.ENRICHMENT_CACHE_HOURS * 3600:
            return {"service": service, "indicator": indicator, **entry["result"], "cached": True}
        try:
            result = fetch(*args)
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            return {"service": service, "indicator": indicator, "status": "error", "error": str(exc)}
        now = time.time()
        max_age = config.ENRICHMENT_CACHE_HOURS * 3600
        # Expired answers are dropped whenever the cache is written, so it stays small.
        cache = {
            key: value
            for key, value in cache.items()
            if isinstance(value, dict) and now - value.get("time", 0) < max_age
        }
        cache[cache_key] = {"time": now, "result": result}
        write_json_atomic(self.paths.enrichment_cache, cache)
        return {"service": service, "indicator": indicator, **result, "cached": False}

    def _load_cache(self) -> dict[str, Any]:
        """Return the lookup cache, or an empty one if it is missing or unreadable."""
        try:
            cache = json.loads(self.paths.enrichment_cache.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return cache if isinstance(cache, dict) else {}
