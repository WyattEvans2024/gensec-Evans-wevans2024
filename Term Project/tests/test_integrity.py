"""Tests for the integrity engine in integrity.py."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from pathlib import Path

import pytest

import config
import integrity
from integrity import (
    BaselineMissingError,
    BaselineTamperedError,
    Event,
    IntegrityEngine,
    IntegrityError,
    StaleReportError,
    UnsafePathError,
    VaultError,
    compare_snapshots,
    hash_file,
    root_hash,
)

SAMPLE = {
    "main.py": b"from utils import greet\nprint(greet('demo'))\n",
    "utils.py": b"def greet(name):\n    return f'Hello, {name}!'\n",
    "pkg/helpers.py": b"VALUE = 1\n",
}


# ---------------------------------------------------------------- helpers


def sha(data: bytes) -> str:
    """Return the SHA-256 hex digest of some bytes."""
    return hashlib.sha256(data).hexdigest()


def write(path: Path, data: bytes) -> None:
    """Write bytes to path, creating parent folders as needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def modify_keeping_size_and_mtime(path: Path, data: bytes) -> None:
    """Overwrite a file with same-length content, then put its old timestamps back."""
    before = os.stat(path)
    assert len(data) == before.st_size
    path.write_bytes(data)
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))


def make_junction(link: Path, target: Path) -> None:
    """Create a Windows directory junction, skipping the test where that is impossible."""
    try:
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    except (ImportError, AttributeError, OSError) as exc:
        pytest.skip(f"cannot create a junction here: {exc}")


def make_symlink(link: Path, target: Path) -> None:
    """Create a symbolic link, skipping the test where that needs privileges we lack."""
    try:
        os.symlink(target, link)
    except OSError as exc:
        pytest.skip(f"cannot create a symbolic link here: {exc}")


def read_baseline(paths: config.DataPaths) -> dict:
    """Return the saved baseline document."""
    return json.loads(paths.baseline.read_text(encoding="utf-8"))


class EventRecorder:
    """Callable passed as on_event that keeps every event for inspection."""

    def __init__(self) -> None:
        """Start with an empty list of events."""
        self.events: list[tuple[str, dict]] = []

    def __call__(self, event_type: str, data: dict) -> None:
        """Record one event."""
        self.events.append((event_type, data))

    def types(self) -> list[str]:
        """Return the event types in the order they were reported."""
        return [event_type for event_type, _ in self.events]

    def data(self, event_type: str) -> list[dict]:
        """Return the data of every event of one type."""
        return [data for kind, data in self.events if kind == event_type]


# --------------------------------------------------------------- fixtures


@pytest.fixture
def watched(tmp_path: Path) -> Path:
    """A watched folder holding the sample files, one of them in a subfolder."""
    folder = tmp_path / "watched"
    for name, data in SAMPLE.items():
        write(folder / name, data)
    return folder


@pytest.fixture
def data_paths(tmp_path: Path) -> config.DataPaths:
    """A data folder of the test's own."""
    return config.DataPaths(tmp_path / "data")


@pytest.fixture
def recorder() -> EventRecorder:
    """Collects the events reported by the engine fixture."""
    return EventRecorder()


@pytest.fixture
def engine(watched: Path, data_paths: config.DataPaths, recorder: EventRecorder) -> IntegrityEngine:
    """An engine for the sample folder, with no baseline yet."""
    return IntegrityEngine(watched, data_paths, on_event=recorder)


@pytest.fixture
def baselined(engine: IntegrityEngine, recorder: EventRecorder) -> IntegrityEngine:
    """The engine after its baseline has been created, with the events so far cleared."""
    engine.create_baseline()
    recorder.events.clear()
    return engine


# ------------------------------------------------- hashing and comparing


def test_hash_file_reads_in_chunks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """hash_file matches hashlib even when the file spans many read chunks."""
    monkeypatch.setattr(integrity, "CHUNK_SIZE", 7)
    data = bytes(range(256)) * 3
    write(tmp_path / "data.bin", data)
    assert hash_file(tmp_path / "data.bin") == sha(data)


def test_root_hash_depends_only_on_names_and_hashes() -> None:
    """The root hash ignores ordering but changes with any name or file hash."""
    files = {"a.py": sha(b"a"), "b/c.py": sha(b"c")}
    assert root_hash(files) == root_hash(dict(reversed(list(files.items()))))
    assert root_hash(files) != root_hash({**files, "a.py": sha(b"x")})
    assert root_hash(files) != root_hash({"A.py": files["a.py"], "b/c.py": files["b/c.py"]})
    assert root_hash(files) != root_hash({"a.py": files["a.py"]})


def test_compare_snapshots_sorts_changes_into_three_lists() -> None:
    """Added, modified and deleted paths are each reported in sorted order."""
    baseline = {"same.py": "1", "changed.py": "2", "gone.py": "3", "also-gone.py": "4"}
    current = {"same.py": "1", "changed.py": "X", "new.py": "5"}
    assert compare_snapshots(baseline, current) == (["new.py"], ["changed.py"], ["also-gone.py", "gone.py"])


# --------------------------------------------------------------- baseline


def test_create_baseline_signs_hashes_and_vaults_every_file(
    engine: IntegrityEngine, data_paths: config.DataPaths, recorder: EventRecorder
) -> None:
    """The baseline lists each file's SHA-256, is signed, and the vault holds every file."""
    root = engine.create_baseline()
    saved = read_baseline(data_paths)
    assert saved["files"] == {name: sha(data) for name, data in SAMPLE.items()}
    assert saved["root_hash"] == root == root_hash(saved["files"])
    assert len(saved["signature"]) == 64
    for data in SAMPLE.values():
        assert (data_paths.vault / sha(data)).read_bytes() == data
    assert recorder.data(Event.BASELINE_CREATED) == [{"files": 3, "root_hash": root}]


def test_identical_files_share_one_vault_copy(
    engine: IntegrityEngine, watched: Path, data_paths: config.DataPaths
) -> None:
    """The vault stores each distinct content once."""
    write(watched / "copy_of_utils.py", SAMPLE["utils.py"])
    engine.create_baseline()
    assert len(list(data_paths.vault.iterdir())) == 3


def test_check_right_after_baseline_is_clean(baselined: IntegrityEngine) -> None:
    """Nothing is reported when nothing changed."""
    report = baselined.check()
    assert not report.has_changes
    assert report.root_hash == report.baseline_root_hash


def test_check_reports_added_modified_and_deleted(baselined: IntegrityEngine, watched: Path) -> None:
    """Each kind of change is found, including in subfolders."""
    write(watched / "pkg" / "new.py", b"NEW = True\n")
    write(watched / "utils.py", b"def greet(name):\n    return 'pwned'\n")
    (watched / "main.py").unlink()
    report = baselined.check()
    assert report.added == ("pkg/new.py",)
    assert report.modified == ("utils.py",)
    assert report.deleted == ("main.py",)
    assert report.current_hashes == {
        "pkg/new.py": sha(b"NEW = True\n"),
        "utils.py": sha(b"def greet(name):\n    return 'pwned'\n"),
    }
    assert report.has_changes
    assert report.root_hash != report.baseline_root_hash


def test_empty_folder_is_supported(tmp_path: Path, data_paths: config.DataPaths) -> None:
    """An empty folder can be baselined and checked, and new files in it are found."""
    folder = tmp_path / "empty"
    folder.mkdir()
    engine = IntegrityEngine(folder, data_paths)
    assert engine.create_baseline() == root_hash({})
    assert not engine.check().has_changes
    write(folder / "first.py", b"x = 1\n")
    assert engine.check().added == ("first.py",)
    (folder / "first.py").unlink()
    assert not engine.check().has_changes


def test_missing_watched_folder_is_an_error(tmp_path: Path, data_paths: config.DataPaths) -> None:
    """A watched folder that does not exist cannot be baselined."""
    engine = IntegrityEngine(tmp_path / "missing", data_paths)
    with pytest.raises(IntegrityError, match="not found"):
        engine.create_baseline()


def test_deleting_the_whole_watched_folder_is_an_error(baselined: IntegrityEngine, watched: Path) -> None:
    """If the watched folder disappears, the check fails loudly instead of reporting all clear."""
    shutil.rmtree(watched)
    with pytest.raises(IntegrityError, match="not found"):
        baselined.check()


def test_check_without_a_baseline_raises(engine: IntegrityEngine) -> None:
    """Checking before a baseline exists is an error, not an empty report."""
    with pytest.raises(BaselineMissingError):
        engine.check()


def test_baseline_survives_a_restart(baselined: IntegrityEngine, watched: Path, data_paths: config.DataPaths) -> None:
    """A new engine on the same data folder verifies the saved baseline with the saved key."""
    assert not IntegrityEngine(watched, data_paths).check().has_changes


def change_a_hash(document: dict) -> None:
    """Swap in another file hash and fix the root hash, leaving the old signature."""
    document["files"]["utils.py"] = sha(b"evil")
    document["root_hash"] = root_hash(document["files"])


def drop_signature(document: dict) -> None:
    """Remove the signature."""
    del document["signature"]


def forge_signature(document: dict) -> None:
    """Replace the signature with a made-up one."""
    document["signature"] = "0" * 64


def non_ascii_signature(document: dict) -> None:
    """Replace the signature with text hmac.compare_digest cannot compare as str."""
    document["signature"] = "é" * 64


@pytest.mark.parametrize("tamper", [change_a_hash, drop_signature, forge_signature, non_ascii_signature])
def test_tampered_baseline_is_rejected(baselined: IntegrityEngine, data_paths: config.DataPaths, tamper) -> None:
    """Any edit to the signed baseline is detected."""
    document = read_baseline(data_paths)
    tamper(document)
    data_paths.baseline.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(BaselineTamperedError):
        baselined.check()


@pytest.mark.parametrize("content", ["{ not json", "[]", "\xff\xfe"])
def test_corrupt_baseline_is_rejected(baselined: IntegrityEngine, data_paths: config.DataPaths, content: str) -> None:
    """A baseline file that is not a signed JSON object is treated as tampered."""
    data_paths.baseline.write_text(content, encoding="latin-1")
    with pytest.raises(BaselineTamperedError):
        baselined.check()


@pytest.mark.parametrize(
    "change",
    [{"root_hash": "0" * 64}, {"files": {"utils.py": "..\\..\\outside"}}, {"files": []}],
)
def test_signed_but_inconsistent_baseline_is_rejected(
    baselined: IntegrityEngine, data_paths: config.DataPaths, change: dict
) -> None:
    """Even a correctly signed baseline needs well-formed hashes and a matching root hash."""
    document = read_baseline(data_paths)
    del document["signature"]
    document.update(change)
    baselined._write_signed(data_paths.baseline, document)
    with pytest.raises(BaselineTamperedError, match="inconsistent"):
        baselined.check()


def test_baseline_signed_with_another_key_is_rejected(
    baselined: IntegrityEngine, watched: Path, data_paths: config.DataPaths
) -> None:
    """Losing or replacing the signing key invalidates the old baseline."""
    data_paths.secrets.unlink()
    with pytest.raises(BaselineTamperedError):
        IntegrityEngine(watched, data_paths).check()


def test_baseline_belongs_to_its_folder(baselined: IntegrityEngine, tmp_path: Path, data_paths: config.DataPaths) -> None:
    """A baseline made for one folder is not used to check another."""
    other = tmp_path / "other"
    other.mkdir()
    with pytest.raises(IntegrityError, match="made for") as raised:
        IntegrityEngine(other, data_paths).check()
    assert not isinstance(raised.value, BaselineTamperedError)


# ------------------------------------------------------------------ cache


def test_untouched_files_are_not_hashed_again(
    baselined: IntegrityEngine, watched: Path, recorder: EventRecorder
) -> None:
    """Files with unchanged size and mtime are answered from the cache."""
    baselined.check()
    assert recorder.data(Event.SCAN_STARTED)[-1] == {"files": 3, "to_hash": 0, "full_rehash": False}
    write(watched / "utils.py", b"changed\n")
    baselined.check()
    assert recorder.data(Event.SCAN_STARTED)[-1]["to_hash"] == 1
    assert [data["path"] for data in recorder.data(Event.FILE_HASHED)] == ["utils.py"]


def test_full_rehash_catches_a_change_that_kept_size_and_mtime(watched: Path, data_paths: config.DataPaths) -> None:
    """A change hidden from the cache is found on the next scheduled full rehash."""
    engine = IntegrityEngine(watched, data_paths, full_rehash_every=3)
    engine.create_baseline()
    modify_keeping_size_and_mtime(watched / "utils.py", SAMPLE["utils.py"].upper())
    first, second, third = engine.check(), engine.check(), engine.check()
    assert not first.has_changes and not second.has_changes  # hidden by the cache
    assert third.full_rehash
    assert third.modified == ("utils.py",)


def test_every_tenth_check_is_a_full_rehash_by_default(baselined: IntegrityEngine) -> None:
    """With the default settings checks 10, 20, ... re-hash every file."""
    flags = [baselined.check().full_rehash for _ in range(20)]
    assert flags == ([False] * 9 + [True]) * 2


def test_check_count_survives_a_restart(watched: Path, data_paths: config.DataPaths) -> None:
    """The full-rehash schedule carries on across engine restarts."""
    IntegrityEngine(watched, data_paths, full_rehash_every=3).create_baseline()
    IntegrityEngine(watched, data_paths, full_rehash_every=3).check()
    IntegrityEngine(watched, data_paths, full_rehash_every=3).check()
    assert IntegrityEngine(watched, data_paths, full_rehash_every=3).check().full_rehash


def test_tampered_cache_is_discarded(
    baselined: IntegrityEngine, watched: Path, data_paths: config.DataPaths, recorder: EventRecorder
) -> None:
    """Editing the cache cannot hide a change: the cache is thrown away and all files re-read."""
    modify_keeping_size_and_mtime(watched / "utils.py", SAMPLE["utils.py"].upper())
    cache = json.loads(data_paths.cache.read_text(encoding="utf-8"))
    cache["check_count"] = 1  # e.g. an attempt to postpone the next full rehash
    data_paths.cache.write_text(json.dumps(cache), encoding="utf-8")
    report = baselined.check()
    assert recorder.data(Event.CACHE_DISCARDED)
    assert report.modified == ("utils.py",)


def test_unreadable_file_is_reported_not_fatal(
    baselined: IntegrityEngine, watched: Path, recorder: EventRecorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A locked file is flagged as changed, is never cached, and cannot be approved."""
    real_hash_file = integrity.hash_file

    def locked(path: Path) -> str:
        """Pretend utils.py is locked by another program."""
        if path.name == "utils.py":
            raise PermissionError("locked by another program")
        return real_hash_file(path)

    monkeypatch.setattr(integrity, "hash_file", locked)
    write(watched / "utils.py", b"changed\n")
    report = baselined.check()
    assert report.modified == ("utils.py",)
    assert report.current_hashes["utils.py"] == integrity.UNREADABLE
    assert recorder.data(Event.FILE_UNREADABLE)[0]["path"] == "utils.py"
    with pytest.raises(IntegrityError, match="can't be approved"):
        baselined.approve(report)
    monkeypatch.setattr(integrity, "hash_file", real_hash_file)
    assert baselined.check().current_hashes["utils.py"] == sha(b"changed\n")


def test_file_deleted_during_a_check_counts_as_deleted(
    baselined: IntegrityEngine, watched: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file removed between listing and reading is reported as deleted, not as an error."""
    real_hash_file = integrity.hash_file

    def vanish(path: Path) -> str:
        """Delete the file just before it is read."""
        path.unlink()
        return real_hash_file(path)

    monkeypatch.setattr(integrity, "hash_file", vanish)
    write(watched / "utils.py", b"changed\n")
    assert baselined.check().deleted == ("utils.py",)


# ---------------------------------------------------------------- restore


def test_restore_puts_back_a_modified_file_and_keeps_the_bad_copy(
    baselined: IntegrityEngine, watched: Path, data_paths: config.DataPaths, recorder: EventRecorder
) -> None:
    """The baseline version comes back and the replaced version goes to quarantine."""
    write(watched / "utils.py", b"malicious\n")
    kept = baselined.restore("utils.py")
    assert (watched / "utils.py").read_bytes() == SAMPLE["utils.py"]
    assert kept is not None and kept.read_bytes() == b"malicious\n"
    assert kept.is_relative_to(data_paths.quarantine)
    assert recorder.data(Event.FILE_RESTORED) == [{"path": "utils.py", "preserved": str(kept)}]
    assert not baselined.check().has_changes


def test_restore_recreates_a_deleted_file_and_its_folder(baselined: IntegrityEngine, watched: Path) -> None:
    """Deleted files come back, along with any folders that were removed."""
    shutil.rmtree(watched / "pkg")
    assert baselined.restore("pkg/helpers.py") is None
    assert (watched / "pkg" / "helpers.py").read_bytes() == SAMPLE["pkg/helpers.py"]
    assert not baselined.check().has_changes


def test_restore_accepts_windows_separators(baselined: IntegrityEngine, watched: Path) -> None:
    """Paths written with backslashes name the same file."""
    (watched / "pkg" / "helpers.py").unlink()
    baselined.restore("pkg\\helpers.py")
    assert (watched / "pkg" / "helpers.py").read_bytes() == SAMPLE["pkg/helpers.py"]


def test_restore_replaces_a_read_only_file(baselined: IntegrityEngine, watched: Path) -> None:
    """Marking a tampered file read-only does not stop the restore."""
    target = watched / "utils.py"
    write(target, b"tampered\n")
    os.chmod(target, stat.S_IREAD)
    baselined.restore("utils.py")
    assert target.read_bytes() == SAMPLE["utils.py"]


def test_restore_refuses_an_altered_vault_copy(
    baselined: IntegrityEngine, watched: Path, data_paths: config.DataPaths
) -> None:
    """A vault copy that no longer matches its hash is never written back."""
    write(watched / "utils.py", b"tampered\n")
    (data_paths.vault / sha(SAMPLE["utils.py"])).write_bytes(b"also tampered\n")
    with pytest.raises(VaultError, match="altered"):
        baselined.restore("utils.py")
    assert (watched / "utils.py").read_bytes() == b"tampered\n"
    assert sorted(item.name for item in watched.iterdir()) == ["main.py", "pkg", "utils.py"]


def test_restore_refuses_a_missing_vault_copy(
    baselined: IntegrityEngine, watched: Path, data_paths: config.DataPaths
) -> None:
    """Without a vault copy there is nothing safe to restore."""
    (watched / "utils.py").unlink()
    (data_paths.vault / sha(SAMPLE["utils.py"])).unlink()
    with pytest.raises(VaultError, match="no copy"):
        baselined.restore("utils.py")
    assert sorted(item.name for item in watched.iterdir()) == ["main.py", "pkg"]


def test_restore_only_handles_baseline_files(baselined: IntegrityEngine, watched: Path) -> None:
    """Added files are quarantined, not restored."""
    write(watched / "extra.py", b"x = 1\n")
    with pytest.raises(IntegrityError, match="not in the baseline"):
        baselined.restore("extra.py")


def test_restore_after_a_hidden_change_is_not_masked_by_the_cache(watched: Path, data_paths: config.DataPaths) -> None:
    """After a restore the next quick check sees the good file, not a stale cached hash."""
    engine = IntegrityEngine(watched, data_paths, full_rehash_every=2)
    engine.create_baseline()
    modify_keeping_size_and_mtime(watched / "utils.py", SAMPLE["utils.py"].upper())
    engine.check()
    assert engine.check().modified == ("utils.py",)  # found by the full rehash
    engine.restore("utils.py")
    report = engine.check()
    assert not report.full_rehash
    assert not report.has_changes


# ------------------------------------------------------------- quarantine


def test_quarantine_moves_an_added_file_out(
    baselined: IntegrityEngine, watched: Path, data_paths: config.DataPaths, recorder: EventRecorder
) -> None:
    """An added file leaves the watched folder and keeps its relative path in quarantine."""
    write(watched / "pkg" / "evil.py", b"import os\n")
    destination = baselined.quarantine("pkg/evil.py")
    assert not (watched / "pkg" / "evil.py").exists()
    assert destination.read_bytes() == b"import os\n"
    assert destination.is_relative_to(data_paths.quarantine)
    assert destination.as_posix().endswith("/pkg/evil.py")
    assert recorder.data(Event.FILE_QUARANTINED) == [{"path": "pkg/evil.py", "destination": str(destination)}]
    assert not baselined.check().has_changes


def test_quarantine_keeps_every_copy(baselined: IntegrityEngine, watched: Path) -> None:
    """Quarantining a file with the same name twice keeps both versions."""
    write(watched / "evil.py", b"one")
    first = baselined.quarantine("evil.py")
    write(watched / "evil.py", b"two")
    second = baselined.quarantine("evil.py")
    assert first != second
    assert (first.read_bytes(), second.read_bytes()) == (b"one", b"two")


def test_quarantine_refuses_baseline_files(baselined: IntegrityEngine, watched: Path) -> None:
    """Files from the baseline are restored, never quarantined."""
    with pytest.raises(IntegrityError, match="restore it"):
        baselined.quarantine("utils.py")
    assert (watched / "utils.py").read_bytes() == SAMPLE["utils.py"]


def test_quarantine_needs_an_existing_file(baselined: IntegrityEngine) -> None:
    """A name that is not in the folder cannot be quarantined."""
    with pytest.raises(IntegrityError, match="not a file"):
        baselined.quarantine("ghost.py")


@pytest.mark.parametrize("alias", ["utils.py.", "utils.py ", "UTILS.PY", "./utils.py", "pkg"])
def test_quarantine_cannot_reach_baseline_files_through_aliases(
    baselined: IntegrityEngine, watched: Path, alias: str
) -> None:
    """Names Windows would treat as a baseline file (or its folder) are refused."""
    with pytest.raises(IntegrityError):
        baselined.quarantine(alias)
    assert (watched / "utils.py").read_bytes() == SAMPLE["utils.py"]
    assert (watched / "pkg" / "helpers.py").read_bytes() == SAMPLE["pkg/helpers.py"]


# ------------------------------------------------------------ path safety

UNSAFE_PATHS = [
    "../outside.py",
    "..\\outside.py",
    "pkg/../../outside.py",
    "pkg/../utils.py",
    "C:\\Windows\\win.ini",
    "C:outside.py",
    "/etc/passwd",
    "\\\\server\\share\\x.py",
    "//server/share/x.py",
    "",
    ".",
    "utils.py:hidden",
    "bad\0name.py",
]


@pytest.mark.parametrize("bad_path", UNSAFE_PATHS)
def test_unsafe_paths_are_refused(baselined: IntegrityEngine, tmp_path: Path, bad_path: str) -> None:
    """Restore and quarantine only accept plain relative paths inside the watched folder."""
    outside = tmp_path / "outside.py"
    write(outside, b"keep me\n")
    with pytest.raises(UnsafePathError):
        baselined.restore(bad_path)
    with pytest.raises(UnsafePathError):
        baselined.quarantine(bad_path)
    assert outside.read_bytes() == b"keep me\n"


def test_approve_refuses_unsafe_paths(baselined: IntegrityEngine) -> None:
    """Approve applies the same path rules."""
    report = baselined.check()
    with pytest.raises(UnsafePathError):
        baselined.approve(report, ["../outside.py"])


def test_data_folder_inside_the_watched_folder_is_refused(watched: Path) -> None:
    """The engine's own files must never appear in the folder it watches."""
    with pytest.raises(ValueError):
        IntegrityEngine(watched, config.DataPaths(watched / ".monitor"))


def test_watched_folder_inside_the_data_folder_is_refused(tmp_path: Path) -> None:
    """The watched folder may not sit inside the data folder either."""
    (tmp_path / "watched").mkdir()
    with pytest.raises(ValueError):
        IntegrityEngine(tmp_path / "watched", config.DataPaths(tmp_path))


def test_full_rehash_every_must_be_positive(watched: Path, data_paths: config.DataPaths) -> None:
    """A full-rehash interval below 1 makes no sense."""
    with pytest.raises(ValueError):
        IntegrityEngine(watched, data_paths, full_rehash_every=0)


def test_defaults_come_from_config() -> None:
    """Without arguments the engine uses config's folders (temporary ones under test)."""
    write(config.WATCHED_DIR / "a.py", b"a = 1\n")
    engine = IntegrityEngine()
    engine.create_baseline()
    assert config.DATA_PATHS.baseline.exists()
    assert engine.full_rehash_every == config.FULL_REHASH_EVERY
    assert not engine.check().has_changes


# ------------------------------------------------------------------ links


def test_junction_is_reported_but_never_followed(baselined: IntegrityEngine, watched: Path, tmp_path: Path) -> None:
    """A junction shows up as one added entry; the files it points to are not scanned."""
    outside = tmp_path / "outside"
    write(outside / "secret.py", b"secret\n")
    make_junction(watched / "linked", outside)
    report = baselined.check()
    assert report.added == ("linked",)
    assert report.current_hashes["linked"].startswith(integrity.LINK_PREFIX)


def test_baseline_refuses_links(engine: IntegrityEngine, watched: Path, tmp_path: Path) -> None:
    """Links cannot be verified or restored, so they cannot be baselined."""
    (tmp_path / "outside").mkdir()
    make_junction(watched / "linked", tmp_path / "outside")
    with pytest.raises(IntegrityError, match="Links"):
        engine.create_baseline()


def test_quarantine_moves_a_junction_not_its_target(baselined: IntegrityEngine, watched: Path, tmp_path: Path) -> None:
    """Quarantining a junction moves the junction itself and leaves its target alone."""
    outside = tmp_path / "outside"
    write(outside / "secret.py", b"secret\n")
    make_junction(watched / "linked", outside)
    baselined.quarantine("linked")
    assert not os.path.lexists(watched / "linked")
    assert (outside / "secret.py").read_bytes() == b"secret\n"
    assert not baselined.check().has_changes


def test_restore_refuses_to_write_through_a_junction(baselined: IntegrityEngine, watched: Path, tmp_path: Path) -> None:
    """A folder swapped for a junction cannot be used to write outside the watched folder."""
    outside = tmp_path / "outside"
    outside.mkdir()
    shutil.rmtree(watched / "pkg")
    make_junction(watched / "pkg", outside)
    with pytest.raises(UnsafePathError):
        baselined.restore("pkg/helpers.py")
    assert list(outside.iterdir()) == []


def test_restore_moves_a_junction_out_of_the_way(baselined: IntegrityEngine, watched: Path, tmp_path: Path) -> None:
    """A junction where a baseline file belongs goes to quarantine and the file comes back."""
    outside = tmp_path / "outside"
    write(outside / "x.py", b"x = 1\n")
    (watched / "utils.py").unlink()
    make_junction(watched / "utils.py", outside)
    kept = baselined.restore("utils.py")
    assert (watched / "utils.py").read_bytes() == SAMPLE["utils.py"]
    assert (outside / "x.py").read_bytes() == b"x = 1\n"
    assert kept is not None and os.path.lexists(kept)
    assert not baselined.check().has_changes


def test_approve_refuses_links(baselined: IntegrityEngine, watched: Path, tmp_path: Path) -> None:
    """A reported link cannot be approved into the baseline."""
    (tmp_path / "outside").mkdir()
    make_junction(watched / "linked", tmp_path / "outside")
    with pytest.raises(IntegrityError, match="link"):
        baselined.approve(baselined.check())


def test_file_symlink_is_reported_and_moved_as_a_link(baselined: IntegrityEngine, watched: Path, tmp_path: Path) -> None:
    """A symbolic link to a file outside is reported as a link and quarantined without its target."""
    outside = tmp_path / "outside.py"
    write(outside, b"secret\n")
    make_symlink(watched / "linked.py", outside)
    report = baselined.check()
    assert report.current_hashes["linked.py"].startswith(integrity.LINK_PREFIX)
    baselined.quarantine("linked.py")
    assert outside.read_bytes() == b"secret\n"
    assert not os.path.lexists(watched / "linked.py")


# ---------------------------------------------------------------- approve


def test_approve_all_changes_re_signs_the_baseline(
    baselined: IntegrityEngine, watched: Path, data_paths: config.DataPaths, recorder: EventRecorder
) -> None:
    """Approved changes become the new baseline and superseded vault copies are removed."""
    write(watched / "utils.py", b"version 2\n")
    write(watched / "new.py", b"NEW = 1\n")
    (watched / "main.py").unlink()
    root = baselined.approve(baselined.check())
    after = baselined.check()
    assert not after.has_changes
    assert after.baseline_root_hash == root == read_baseline(data_paths)["root_hash"]
    assert (data_paths.vault / sha(b"version 2\n")).read_bytes() == b"version 2\n"
    assert (data_paths.vault / sha(b"NEW = 1\n")).exists()
    assert not (data_paths.vault / sha(SAMPLE["utils.py"])).exists()
    assert not (data_paths.vault / sha(SAMPLE["main.py"])).exists()
    assert recorder.data(Event.CHANGES_APPROVED)[-1] == {
        "paths": ["main.py", "new.py", "utils.py"],
        "root_hash": root,
    }


def test_approve_only_the_selected_paths(baselined: IntegrityEngine, watched: Path) -> None:
    """Changes that were not selected are still reported afterwards."""
    write(watched / "utils.py", b"version 2\n")
    write(watched / "new.py", b"NEW = 1\n")
    baselined.approve(baselined.check(), "utils.py")
    after = baselined.check()
    assert after.modified == ()
    assert after.added == ("new.py",)


def test_approved_version_is_what_restore_brings_back(baselined: IntegrityEngine, watched: Path) -> None:
    """After approval the vault holds the new version, so a restore returns that one."""
    write(watched / "utils.py", b"version 2\n")
    baselined.approve(baselined.check())
    write(watched / "utils.py", b"tampered\n")
    baselined.restore("utils.py")
    assert (watched / "utils.py").read_bytes() == b"version 2\n"


def test_approve_refuses_content_changed_after_the_report(
    baselined: IntegrityEngine, watched: Path, data_paths: config.DataPaths
) -> None:
    """Content swapped in after the review is not approved, and the baseline stays as it was."""
    write(watched / "utils.py", b"reviewed\n")
    report = baselined.check()
    write(watched / "utils.py", b"swapped in after the review\n")
    before = data_paths.baseline.read_bytes()
    with pytest.raises(StaleReportError):
        baselined.approve(report)
    assert data_paths.baseline.read_bytes() == before


def test_approve_refuses_a_deleted_file_that_came_back(baselined: IntegrityEngine, watched: Path) -> None:
    """Approving a deletion fails if the file exists again."""
    (watched / "main.py").unlink()
    report = baselined.check()
    write(watched / "main.py", b"something else\n")
    with pytest.raises(StaleReportError):
        baselined.approve(report)


def test_approve_refuses_an_added_file_that_was_removed(baselined: IntegrityEngine, watched: Path) -> None:
    """Approving an added file fails if it is gone again."""
    write(watched / "new.py", b"NEW = 1\n")
    report = baselined.check()
    (watched / "new.py").unlink()
    with pytest.raises(StaleReportError):
        baselined.approve(report)


def test_approve_refuses_paths_not_in_the_report(baselined: IntegrityEngine, watched: Path) -> None:
    """Only changes the report contains can be approved."""
    write(watched / "utils.py", b"version 2\n")
    with pytest.raises(IntegrityError, match="Not changes"):
        baselined.approve(baselined.check(), ["main.py"])


# ---------------------------------------------------------------- reading


def test_read_current_and_baseline(baselined: IntegrityEngine, watched: Path) -> None:
    """Both versions of a file can be read; missing ones come back as None."""
    write(watched / "utils.py", b"version 2\n")
    write(watched / "new.py", b"x = 1\n")
    assert baselined.read_current("utils.py") == b"version 2\n"
    assert baselined.read_baseline("utils.py") == SAMPLE["utils.py"]
    assert baselined.read_baseline("new.py") is None
    assert baselined.read_current("ghost.py") is None


def test_read_current_refuses_aliases_links_and_big_files(
    baselined: IntegrityEngine, watched: Path, tmp_path: Path
) -> None:
    """Only exact names are read, links are never followed, and the size limit holds."""
    assert baselined.read_current("UTILS.PY") is None
    assert baselined.read_current("utils.py.") is None
    with pytest.raises(UnsafePathError):
        baselined.read_current("../outside.py")
    with pytest.raises(IntegrityError, match="limit"):
        baselined.read_current("utils.py", max_bytes=5)
    write(tmp_path / "outside" / "secret.py", b"secret\n")
    make_junction(watched / "linked", tmp_path / "outside")
    with pytest.raises(IntegrityError, match="link"):
        baselined.read_current("linked")


def test_read_baseline_checks_the_vault_copy(
    baselined: IntegrityEngine, data_paths: config.DataPaths
) -> None:
    """An altered vault copy is never returned as the baseline version."""
    (data_paths.vault / sha(SAMPLE["utils.py"])).write_bytes(b"altered\n")
    with pytest.raises(VaultError, match="altered"):
        baselined.read_baseline("utils.py")


# ----------------------------------------------------------------- events


def test_progress_is_reported_through_events_not_printing(
    engine: IntegrityEngine, watched: Path, recorder: EventRecorder, capsys: pytest.CaptureFixture[str]
) -> None:
    """Every step is reported through on_event as plain strings and JSON-ready data."""
    engine.create_baseline()
    assert recorder.types() == [
        "scan_started",
        "file_hashed",
        "file_hashed",
        "file_hashed",
        "scan_finished",
        "baseline_created",
    ]
    recorder.events.clear()
    write(watched / "utils.py", b"changed\n")
    report = engine.check()
    assert recorder.types() == ["scan_started", "file_hashed", "scan_finished", "check_complete"]
    assert recorder.data(Event.FILE_HASHED) == [{"path": "utils.py", "done": 1, "total": 1}]
    assert recorder.data(Event.CHECK_COMPLETE) == [report.to_dict()]
    assert all(type(event_type) is str for event_type in recorder.types())
    json.dumps(recorder.events)
    assert capsys.readouterr() == ("", "")
