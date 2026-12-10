"""Tests for make_demo_files.py: every planted demo file is caught by the monitor's checks.

The samples are scanned in memory; the EICAR string is never written to disk.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import make_demo_files
import scanner
from enrichment import extract_indicators


def rules_hit(text: str) -> set[str]:
    """The YARA rules a text matches."""
    return {match["rule"] for match in scanner.scan_bytes(text.encode("utf-8"))}


def indicators(text: str) -> dict[str, list[str]]:
    """The indicator values found in a text, by type."""
    found = extract_indicators(enumerate(text.splitlines(), start=1))
    return {kind: [item["value"] for item in items] for kind, items in found.items()}


def test_the_eicar_file_is_detected() -> None:
    """The EICAR test string matches its rule."""
    assert "EICAR_Test_String" in rules_hit(make_demo_files.EICAR)


def test_the_planted_reverse_shell_is_detected() -> None:
    """The backdoor matches the reverse shell rule."""
    assert "Reverse_Shell" in rules_hit(make_demo_files.BACKDOOR)


def test_the_hardcoded_password_is_extracted() -> None:
    """password123 in utils.py is found for the breach check."""
    assert "password123" in indicators(make_demo_files.UTILS_WITH_PASSWORD).get("passwords", [])


def test_the_planted_url_is_extracted_and_flagged() -> None:
    """The URL is found for the URLhaus lookup, and download-then-run is a YARA hit."""
    text = make_demo_files.MAIN_WITH_DOWNLOADER.replace("{url}", make_demo_files.DEFAULT_URL)
    assert make_demo_files.DEFAULT_URL in indicators(text).get("urls", [])
    assert "Download_And_Execute" in rules_hit(text)


def test_the_sample_app_itself_is_clean() -> None:
    """The unmodified sample app matches no rule, so only planted changes are flagged."""
    for path in (Path(__file__).resolve().parents[1] / "Test Code Base").glob("*.py"):
        assert rules_hit(path.read_text(encoding="utf-8")) == set(), path.name


def test_files_are_written_with_the_chosen_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The script writes the four files, planting the URL it is given (EICAR swapped for a harmless stand-in)."""
    monkeypatch.setattr(make_demo_files, "EICAR", "stand-in")
    written = make_demo_files.write_demo_files(tmp_path, "http://bad.example/x.exe")
    assert sorted(path.name for path in written) == ["backdoor.py", "eicar_test.txt", "main.py", "utils.py"]
    assert 'UPDATE_URL = "http://bad.example/x.exe"' in (tmp_path / "main.py").read_text(encoding="utf-8")
