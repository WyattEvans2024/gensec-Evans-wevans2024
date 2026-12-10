"""YARA scanning for the code integrity monitor.

Runs the rules in rules/intruder.yar over a file and reports, for each rule
that matched, its name, description, severity and the line numbers where it
matched. The rules are compiled once and reused.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yara

import config

SCAN_TIMEOUT_SECONDS = 30  # longest a single scan may run
SEVERITY_ORDER = ("critical", "high", "medium", "low")  # most serious first


@lru_cache(maxsize=None)
def _compiled_rules(rules_path: str) -> yara.Rules:
    """Compile a rules file once; later calls reuse the compiled rules."""
    return yara.compile(filepath=rules_path)


def _result_order(result: dict[str, Any]) -> tuple[int, str]:
    """Sort key: most serious severity first (unknown ones last), then rule name."""
    severity = result["severity"]
    rank = SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)
    return rank, result["rule"]


def scan_bytes(data: bytes, rules_path: Path | None = None) -> list[dict[str, Any]]:
    """Run the YARA rules over some bytes and return one result per matching rule.

    Each result has "rule", "description", "severity" and "lines" (the sorted,
    1-based line numbers where the rule's patterns matched). Results are
    ordered from most to least severe.
    """
    rules = _compiled_rules(str(rules_path or config.RULES_PATH))
    results = []
    for match in rules.match(data=data, timeout=SCAN_TIMEOUT_SECONDS):
        offsets = {instance.offset for string in match.strings for instance in string.instances}
        results.append(
            {
                "rule": match.rule,
                "description": match.meta.get("description", ""),
                "severity": match.meta.get("severity", "unknown"),
                "lines": sorted({data.count(b"\n", 0, offset) + 1 for offset in offsets}),
            }
        )
    return sorted(results, key=_result_order)


def scan_file(path: Path, rules_path: Path | None = None) -> list[dict[str, Any]]:
    """Run the YARA rules over a file; see scan_bytes for the result format."""
    return scan_bytes(Path(path).read_bytes(), rules_path)
