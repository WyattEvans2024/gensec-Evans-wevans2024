"""Alert log for the code integrity monitor.

Alerts and actions are appended to alerts.log in the data folder, one JSON
object per line, so the log can be read back line by line even if a write
was ever cut short.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import config

SEVERITIES = ("info", "low", "medium", "high", "critical")


def log_alert(
    severity: str,
    summary: str,
    details: str = "",
    paths: Iterable[str] = (),
    log_path: Path | None = None,
) -> dict[str, Any]:
    """Append one alert to the alert log and return the entry that was written.

    Raises ValueError for an unknown severity or an empty summary.
    """
    if severity not in SEVERITIES:
        raise ValueError(f"severity must be one of {', '.join(SEVERITIES)}")
    if not summary.strip():
        raise ValueError("summary must not be empty")
    entry = {
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "severity": severity,
        "summary": summary.strip(),
        "details": details,
        "paths": list(paths),
    }
    log_path = log_path or config.DATA_PATHS.alert_log
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")
    return entry
