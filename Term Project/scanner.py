"""YARA scanning for the code integrity monitor.

Runs the rules in rules/intruder.yar over a file and reports, for each rule
that matched, its name, description, severity and the line numbers where it
matched. The rules are compiled once and reused.
"""

from __future__ import annotations

import bisect
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

import yara

import config

SCAN_TIMEOUT_SECONDS = 30  # longest a single scan may run
SEVERITY_ORDER = ("critical", "high", "medium", "low")  # most serious first


@lru_cache(maxsize=1)
def _compiled_rules() -> yara.Rules:
    """Compile the rules file once; later calls reuse the compiled rules."""
    return yara.compile(filepath=str(config.RULES_PATH))


def _result_order(result: dict[str, Any]) -> tuple[int, str]:
    """Sort key: most serious severity first (unknown ones last), then rule name."""
    severity = result["severity"]
    rank = SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)
    return rank, result["rule"]


def _line_number(newlines: list[int], offset: int) -> int:
    """Return the 1-based line of a byte offset, given the sorted offsets of every line feed."""
    return bisect.bisect_left(newlines, offset) + 1


def scan_bytes(data: bytes) -> list[dict[str, Any]]:
    """Run the YARA rules over some bytes and return one result per matching rule.

    Each result has "rule", "description", "severity" and "lines" (the sorted,
    1-based line numbers where the rule's patterns matched, counting line
    feeds only). Results are ordered from most to least severe.
    """
    rules = _compiled_rules()
    newlines: list[int] | None = None  # offsets of every line feed, found once on the first match
    results = []
    for match in rules.match(data=data, timeout=SCAN_TIMEOUT_SECONDS):
        if newlines is None:
            newlines = [found.start() for found in re.finditer(b"\n", data)]
        offsets = {instance.offset for string in match.strings for instance in string.instances}
        results.append(
            {
                "rule": match.rule,
                "description": match.meta.get("description", ""),
                "severity": match.meta.get("severity", "unknown"),
                "lines": sorted({_line_number(newlines, offset) for offset in offsets}),
            }
        )
    return sorted(results, key=_result_order)


def scan_file(path: Path) -> list[dict[str, Any]]:
    """Run the YARA rules over a file; see scan_bytes for the result format."""
    return scan_bytes(Path(path).read_bytes())
