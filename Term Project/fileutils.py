"""File helpers shared by the code integrity monitor.

Files in the data folder are written atomically: the new contents go to a
temporary file in the same folder, which is then renamed over the old file.
A crash part-way through therefore never leaves a half-written baseline,
cache or secrets file behind.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

# Antivirus scanners, search indexers and sync tools such as OneDrive briefly
# hold newly written files open on Windows, which makes a rename over them
# fail for a moment. Renames are retried a few times before giving up.
REPLACE_ATTEMPTS = 5
REPLACE_BACKOFF_SECONDS = 0.05  # the wait before retry n is n times this


def make_temp_file(folder: Path) -> Path:
    """Create an empty temporary file with a unique name in folder and return its path."""
    handle, name = tempfile.mkstemp(dir=folder, prefix=".cim-", suffix=".tmp")
    os.close(handle)
    return Path(name)


def replace_file(source: Path, destination: Path) -> None:
    """Rename source over destination, retrying briefly while Windows reports it busy."""
    for attempt in range(1, REPLACE_ATTEMPTS + 1):
        try:
            os.replace(source, destination)
            return
        except PermissionError:
            if attempt == REPLACE_ATTEMPTS:
                raise
            time.sleep(REPLACE_BACKOFF_SECONDS * attempt)


def write_json_atomic(path: Path, data: Any) -> None:
    """Write data to path as indented JSON, replacing any old file in one step."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = make_temp_file(path.parent)
    try:
        with temp.open("w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        replace_file(temp, path)
    finally:
        temp.unlink(missing_ok=True)
