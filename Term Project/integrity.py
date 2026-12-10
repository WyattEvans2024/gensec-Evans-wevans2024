"""Integrity engine for the code integrity monitor.

The engine fingerprints every file in the watched folder with SHA-256 and
combines the fingerprints into a single root hash. It keeps three things in
the data folder:

* an HMAC-signed baseline: the known-good hash of every file,
* a vault: a copy of every known-good file, stored under its hash,
* a signed cache of each file's size, modification time and hash, so a check
  can skip files nobody has touched.

With those it reports what was added, modified or deleted, restores files
from the vault, quarantines files that should not be there, and approves
changes into a new signed baseline.

Safety rules the engine follows:

* Paths from callers must be plain relative paths naming files the engine
  already knows, and every path it touches stays inside the watched folder.
* Symbolic links and Windows junctions are never followed. They are reported
  as entries of their own and can be quarantined, but never baselined.
* Files are hashed while they are copied into the vault, so a vault copy holds
  exactly the bytes that were hashed; it is verified again before a restore.
* A restore keeps whatever it replaces in the quarantine folder.
* Every Nth check (config.FULL_REHASH_EVERY) re-reads every file, so a change
  that kept a file's size and modification time is still caught.

The signing key is kept in secrets.json in the data folder, so the signatures
expose tampering by anything that cannot read that file.

Nothing here prints. Progress is reported through an optional
``on_event(event_type, data)`` callback; :class:`Event` lists the types.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Any, NamedTuple

import config
from fileutils import make_temp_file, replace_file, write_json_atomic

CHUNK_SIZE = 1024 * 1024  # bytes read at a time while hashing or copying
FORMAT_VERSION = 1  # layout version of baseline.json and cache.json
LINK_PREFIX = "link:"  # starts the stand-in hash reported for a link
UNREADABLE = "unreadable"  # stand-in hash reported for a file that could not be read
SHA256_HEX = re.compile(r"[0-9a-f]{64}")

EventCallback = Callable[[str, dict[str, Any]], None]


class Event(StrEnum):
    """Event types sent to ``on_event``, each noted with the keys of its data."""

    SCAN_STARTED = "scan_started"  # files, to_hash, full_rehash
    FILE_HASHED = "file_hashed"  # path, done, total
    FILE_UNREADABLE = "file_unreadable"  # path, error
    SCAN_FINISHED = "scan_finished"  # hashed, reused
    CACHE_DISCARDED = "cache_discarded"  # reason
    BASELINE_CREATED = "baseline_created"  # files, root_hash
    CHECK_COMPLETE = "check_complete"  # the keys of ChangeReport.to_dict()
    FILE_RESTORED = "file_restored"  # path, preserved (quarantine copy or None)
    FILE_QUARANTINED = "file_quarantined"  # path, destination
    CHANGES_APPROVED = "changes_approved"  # paths, root_hash


class IntegrityError(Exception):
    """An integrity operation could not be completed safely."""


class BaselineMissingError(IntegrityError):
    """No baseline has been created yet."""


class BaselineTamperedError(IntegrityError):
    """The baseline is corrupt or its signature does not match its contents."""


class VaultError(IntegrityError):
    """A vault copy is missing or no longer matches its hash."""


class UnsafePathError(IntegrityError):
    """A path is not a plain relative path inside the watched folder."""


class StaleReportError(IntegrityError):
    """A file changed again after the report being approved was made."""


class CacheEntry(NamedTuple):
    """A file's size and modification time when it was hashed, and its hash."""

    size: int
    mtime_ns: int
    sha256: str


@dataclass(frozen=True)
class ChangeReport:
    """How the watched folder differs from the baseline.

    ``current_hashes`` maps every added or modified path to its hash when the
    check ran: a SHA-256 hex digest, ``"link:"`` plus a digest for a link, or
    ``"unreadable"``. :meth:`IntegrityEngine.approve` compares files against
    it, so only the content that was reviewed can be approved.
    """

    added: tuple[str, ...]
    modified: tuple[str, ...]
    deleted: tuple[str, ...]
    current_hashes: dict[str, str]
    root_hash: str
    baseline_root_hash: str
    full_rehash: bool

    @property
    def has_changes(self) -> bool:
        """True when anything was added, modified or deleted."""
        return bool(self.added or self.modified or self.deleted)

    def to_dict(self) -> dict[str, Any]:
        """Return the report as plain JSON-ready data."""
        return {
            "added": list(self.added),
            "modified": list(self.modified),
            "deleted": list(self.deleted),
            "current_hashes": dict(self.current_hashes),
            "root_hash": self.root_hash,
            "baseline_root_hash": self.baseline_root_hash,
            "full_rehash": self.full_rehash,
        }


def hash_file(path: Path) -> str:
    """Return the SHA-256 hex digest of a file, reading it in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def root_hash(files: Mapping[str, str]) -> str:
    """Combine every path and its hash into one SHA-256 for the whole folder.

    The pairs are sorted and JSON-encoded first, so the result does not depend
    on scan order and two different folders never produce the same input.
    """
    canonical = json.dumps(sorted(files.items()), separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compare_snapshots(
    baseline: Mapping[str, str], current: Mapping[str, str]
) -> tuple[list[str], list[str], list[str]]:
    """Return the sorted (added, modified, deleted) paths between two path-to-hash maps."""
    added = sorted(current.keys() - baseline.keys())
    deleted = sorted(baseline.keys() - current.keys())
    modified = sorted(
        path for path in baseline.keys() & current.keys() if baseline[path] != current[path]
    )
    return added, modified, deleted


def _copy_hashing(source: Path, destination: Path) -> str:
    """Copy source to destination in chunks and return the SHA-256 of the bytes copied."""
    digest = hashlib.sha256()
    with source.open("rb") as reader, destination.open("wb") as writer:
        while chunk := reader.read(CHUNK_SIZE):
            digest.update(chunk)
            writer.write(chunk)
    return digest.hexdigest()


def _is_link(info: os.stat_result) -> bool:
    """True for symbolic links and Windows junctions, which the engine never follows.

    Other Windows reparse points, such as OneDrive cloud placeholders, are
    treated as the ordinary files and folders they appear to be.
    """
    link_tags = (stat.IO_REPARSE_TAG_SYMLINK, stat.IO_REPARSE_TAG_MOUNT_POINT)
    return stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) in link_tags


def _link_hash(path: Path) -> str:
    """Return the stand-in hash of a link: the link prefix plus a SHA-256 of its target."""
    return LINK_PREFIX + hashlib.sha256(os.fsencode(os.readlink(path))).hexdigest()


def _normalize(rel_path: str | Path) -> str:
    """Turn a caller's relative path into the engine's form, such as 'pkg/mod.py'.

    Raises UnsafePathError for anything but a plain relative path: absolute
    paths, drive letters, '..' parts, colons (Windows uses them for drives and
    alternate data streams), NUL characters and empty paths.
    """
    text = str(rel_path).replace("\\", "/")
    pure = PurePosixPath(text)
    if not pure.parts or pure.is_absolute() or ".." in pure.parts or ":" in text or "\0" in text:
        raise UnsafePathError(f"Not a safe relative path: {rel_path!r}")
    return pure.as_posix()


def _make_writable(path: Path) -> None:
    """Clear the read-only flag of a regular file so Windows lets it be replaced."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISREG(info.st_mode) and not info.st_mode & stat.S_IWRITE:
        os.chmod(path, info.st_mode | stat.S_IWRITE)


class IntegrityEngine:
    """Creates, checks and maintains the signed baseline of one watched folder."""

    def __init__(
        self,
        watched_dir: Path | None = None,
        data_paths: config.DataPaths | None = None,
        full_rehash_every: int | None = None,
        on_event: EventCallback | None = None,
    ) -> None:
        """Set up the engine; any argument left out is taken from config.py.

        Raises ValueError if the data folder and the watched folder overlap, or
        if full_rehash_every is below 1.
        """
        self.root = Path(watched_dir or config.WATCHED_DIR).resolve()
        self.paths = data_paths or config.DATA_PATHS
        self.full_rehash_every = (
            config.FULL_REHASH_EVERY if full_rehash_every is None else full_rehash_every
        )
        if self.full_rehash_every < 1:
            raise ValueError("full_rehash_every must be at least 1.")
        data_root = self.paths.root.resolve()
        if data_root.is_relative_to(self.root) or self.root.is_relative_to(data_root):
            raise ValueError("The data folder and the watched folder must not contain each other.")
        self._on_event = on_event
        self._key = config.get_hmac_key(self.paths.secrets)

    # ----------------------------------------------------------- operations

    def create_baseline(self) -> str:
        """Trust the watched folder as it is now; return the new baseline's root hash.

        Every file is hashed and copied into the vault, the baseline is signed
        and saved (replacing any earlier one), vault copies nothing refers to
        are removed, and the cache is primed so the next check can skip
        untouched files. Raises IntegrityError if a file cannot be read or the
        folder contains links, which cannot be verified or restored.
        """
        entries = self._walk()
        links = [key for key, info in entries.items() if _is_link(info)]
        if links:
            raise IntegrityError(
                "Links can't be part of a baseline; remove them first: " + ", ".join(links)
            )
        self._emit(Event.SCAN_STARTED, files=len(entries), to_hash=len(entries), full_rehash=True)
        files: dict[str, str] = {}
        cache: dict[str, CacheEntry] = {}
        for done, (key, info) in enumerate(entries.items(), start=1):
            try:
                digest = self._store_in_vault(self.root / key)
            except OSError as exc:
                raise IntegrityError(f"Could not read {key}: {exc}") from exc
            files[key] = digest
            cache[key] = CacheEntry(info.st_size, info.st_mtime_ns, digest)
            self._emit(Event.FILE_HASHED, path=key, done=done, total=len(entries))
        self._emit(Event.SCAN_FINISHED, hashed=len(entries), reused=0)
        root = self._save_baseline(files)
        self._prune_vault(files.values())
        self._save_cache(cache, check_count=0)
        self._emit(Event.BASELINE_CREATED, files=len(files), root_hash=root)
        return root

    def check(self) -> ChangeReport:
        """Compare the watched folder with the baseline and report what changed.

        Files whose size and modification time match the cache are not read
        again, except on every full_rehash_every-th check, which re-reads all.
        """
        baseline = self._load_baseline()
        cache, check_count = self._load_cache()
        check_count += 1
        full_rehash = check_count % self.full_rehash_every == 0
        current, new_cache = self._snapshot(cache, full_rehash)
        self._save_cache(new_cache, check_count)
        added, modified, deleted = compare_snapshots(baseline, current)
        report = ChangeReport(
            added=tuple(added),
            modified=tuple(modified),
            deleted=tuple(deleted),
            current_hashes={path: current[path] for path in added + modified},
            root_hash=root_hash(current),
            baseline_root_hash=root_hash(baseline),
            full_rehash=full_rehash,
        )
        self._emit(Event.CHECK_COMPLETE, **report.to_dict())
        return report

    def restore(self, rel_path: str | Path) -> Path | None:
        """Put a modified or deleted file back exactly as the baseline recorded it.

        The vault copy is checked against the baseline hash before the folder
        is touched. Whatever is in the way is kept in the quarantine folder
        first, and that copy's location is returned (None if nothing was there).
        """
        files = self._load_baseline()
        key = _normalize(rel_path)
        if key not in files:
            raise IntegrityError(f"{key} is not in the baseline; quarantine added files instead.")
        target = self._inside(key)
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            temp = make_temp_file(target.parent)
            try:
                self._copy_from_vault(key, files[key], temp)
                preserved = self._preserve(key, target)
                _make_writable(target)
                replace_file(temp, target)
            finally:
                temp.unlink(missing_ok=True)
        except OSError as exc:
            raise IntegrityError(f"Could not restore {key}: {exc}") from exc
        self._forget_cached(key)
        self._emit(Event.FILE_RESTORED, path=key, preserved=str(preserved) if preserved else None)
        return preserved

    def quarantine(self, rel_path: str | Path) -> Path:
        """Move a file that is not in the baseline out of the watched folder.

        It goes to a new folder inside the quarantine directory, keeping its
        relative path, and its new location is returned. A link is moved as
        the link itself; whatever it points to is never touched.
        """
        files = self._load_baseline()
        key = _normalize(rel_path)
        if key in files:
            raise IntegrityError(f"{key} is in the baseline; restore it instead.")
        entries = self._walk()
        if key not in entries:  # exact names only, so Windows aliases can't sneak through
            raise IntegrityError(f"{key} is not a file in the watched folder.")
        source = self._inside(key)
        destination = self._quarantine_slot(key)
        try:
            if _is_link(entries[key]):
                replace_file(source, destination)  # a rename moves the link, not its target
            else:
                shutil.move(source, destination)  # renames, or copies when on another drive
        except OSError as exc:
            raise IntegrityError(f"Could not quarantine {key}: {exc}") from exc
        self._emit(Event.FILE_QUARANTINED, path=key, destination=str(destination))
        return destination

    def approve(self, report: ChangeReport, paths: Iterable[str | Path] | None = None) -> str:
        """Accept reported changes into a new signed baseline; return its root hash.

        Approves every change in the report, or only the given paths. Each
        approved file must still match the hash in the report, so nothing that
        changed after the report was reviewed is approved: if anything differs,
        StaleReportError is raised and the baseline is left as it was.
        Approved files are copied into the vault, and vault copies nothing
        refers to any more are removed.
        """
        files = self._load_baseline()
        changed = {*report.added, *report.modified, *report.deleted}
        if isinstance(paths, (str, Path)):
            paths = [paths]
        selected = changed if paths is None else {_normalize(path) for path in paths}
        unknown = selected - changed
        if unknown:
            raise IntegrityError("Not changes in this report: " + ", ".join(sorted(unknown)))
        for key in sorted(selected):
            if key in report.deleted:
                if os.path.lexists(self._inside(key)):
                    raise StaleReportError(f"{key} has come back since the report.")
                files.pop(key, None)
            else:
                files[key] = self._approve_file(key, report.current_hashes[key])
        root = self._save_baseline(files)
        self._prune_vault(files.values())
        self._emit(Event.CHANGES_APPROVED, paths=sorted(selected), root_hash=root)
        return root

    def read_current(self, rel_path: str | Path, max_bytes: int | None = None) -> bytes | None:
        """Return a file's bytes as they are now, or None if there is no such file.

        Only exact names of regular files in the watched folder are read.
        Raises IntegrityError for a link (links are never followed) or for a
        file larger than max_bytes.
        """
        key = _normalize(rel_path)
        info = self._walk().get(key)
        if info is None:
            return None
        if _is_link(info):
            raise IntegrityError(f"{key} is a link; links are never followed.")
        if max_bytes is not None and info.st_size > max_bytes:
            raise IntegrityError(f"{key} is {info.st_size} bytes, over the {max_bytes}-byte limit.")
        with self._inside(key).open("rb") as handle:
            data = handle.read() if max_bytes is None else handle.read(max_bytes + 1)
        if max_bytes is not None and len(data) > max_bytes:
            raise IntegrityError(f"{key} grew past the {max_bytes}-byte limit while being read.")
        return data

    def read_baseline(self, rel_path: str | Path) -> bytes | None:
        """Return a file's known-good bytes from the vault, or None if it is not in the baseline.

        The vault copy is checked against the baseline hash; VaultError is
        raised if it is missing or altered.
        """
        files = self._load_baseline()
        key = _normalize(rel_path)
        if key not in files:
            return None
        try:
            data = (self.paths.vault / files[key]).read_bytes()
        except FileNotFoundError:
            raise VaultError(f"The vault has no copy of {key}.") from None
        if hashlib.sha256(data).hexdigest() != files[key]:
            raise VaultError(f"The vault copy of {key} has been altered.")
        return data

    # -------------------------------------------------------------- scanning

    def _walk(self) -> dict[str, os.stat_result]:
        """List every file and link in the watched folder by relative path, sorted.

        Links are listed but never followed. Each entry is stat'ed directly,
        because a Windows folder listing can show stale sizes and times for
        files that are open.
        """
        try:
            info = os.lstat(self.root)
        except FileNotFoundError:
            raise IntegrityError(f"Watched folder not found: {self.root}") from None
        if _is_link(info) or not stat.S_ISDIR(info.st_mode):
            raise IntegrityError(f"Watched folder is not a plain folder: {self.root}")
        found: dict[str, os.stat_result] = {}
        pending = [(self.root, "")]
        while pending:
            folder, prefix = pending.pop()
            try:
                listing = list(os.scandir(folder))
            except FileNotFoundError:
                continue  # removed while the folder was being scanned
            for entry in listing:
                key = prefix + entry.name
                try:
                    info = os.lstat(entry.path)
                except FileNotFoundError:
                    continue
                if _is_link(info) or stat.S_ISREG(info.st_mode):
                    found[key] = info
                elif stat.S_ISDIR(info.st_mode):
                    pending.append((Path(entry.path), key + "/"))
        return dict(sorted(found.items()))

    def _snapshot(
        self, cache: Mapping[str, CacheEntry], full_rehash: bool
    ) -> tuple[dict[str, str], dict[str, CacheEntry]]:
        """Hash the watched folder, reusing the cached hashes of untouched files.

        A regular file whose size and modification time match its cache entry
        is not read again unless full_rehash is set. Returns the hash of every
        entry and the cache to save for the next check.
        """
        entries = self._walk()
        hashes: dict[str, str] = {}
        new_cache: dict[str, CacheEntry] = {}
        to_hash: list[tuple[str, os.stat_result]] = []
        for key, info in entries.items():
            cached = None if full_rehash or _is_link(info) else cache.get(key)
            if cached is not None and (cached.size, cached.mtime_ns) == (info.st_size, info.st_mtime_ns):
                hashes[key] = cached.sha256
                new_cache[key] = cached
            else:
                to_hash.append((key, info))
        self._emit(Event.SCAN_STARTED, files=len(entries), to_hash=len(to_hash), full_rehash=full_rehash)
        for done, (key, info) in enumerate(to_hash, start=1):
            path = self.root / key
            try:
                digest = _link_hash(path) if _is_link(info) else hash_file(path)
            except FileNotFoundError:
                continue  # deleted since the folder was listed, so it is reported as deleted
            except OSError as exc:  # locked or access denied: report it instead of stopping
                hashes[key] = UNREADABLE
                self._emit(Event.FILE_UNREADABLE, path=key, error=str(exc))
                continue
            hashes[key] = digest
            if not _is_link(info):
                # The size and time were read before the file was, so any later
                # write changes them and forces a fresh hash next time.
                new_cache[key] = CacheEntry(info.st_size, info.st_mtime_ns, digest)
            self._emit(Event.FILE_HASHED, path=key, done=done, total=len(to_hash))
        self._emit(Event.SCAN_FINISHED, hashed=len(to_hash), reused=len(entries) - len(to_hash))
        return hashes, new_cache

    # ----------------------------------------------------------------- paths

    def _inside(self, key: str) -> Path:
        """Return the absolute path of a key, refusing a path that passes through a link.

        The key's parent folder, with every link resolved, must be exactly the
        folder the key names inside the watched folder. The last part is not
        resolved, so a link there is handled as the link itself.
        """
        path = self.root.joinpath(*key.split("/"))
        if path.parent.resolve() != path.parent:
            raise UnsafePathError(f"{key} is reached through a link or leaves the watched folder.")
        return path

    def _quarantine_slot(self, key: str) -> Path:
        """Return a free path for a file in a new quarantine folder, keeping its relative path."""
        self.paths.quarantine.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        folder = Path(tempfile.mkdtemp(prefix=f"{stamp}-", dir=self.paths.quarantine))
        destination = folder.joinpath(*key.split("/"))
        destination.parent.mkdir(parents=True, exist_ok=True)
        return destination

    def _preserve(self, key: str, target: Path) -> Path | None:
        """Keep whatever is at target in the quarantine folder and return where it went.

        A regular file is copied, so the restored file can still be swapped in
        atomically. Anything else (a link or a folder) is renamed into
        quarantine, which moves a link itself rather than its target.
        """
        try:
            info = os.lstat(target)
        except FileNotFoundError:
            return None
        destination = self._quarantine_slot(key)
        if stat.S_ISREG(info.st_mode):
            shutil.copy2(target, destination)
        else:
            replace_file(target, destination)
        return destination

    # ----------------------------------------------------------------- vault

    def _store_in_vault(self, path: Path) -> str:
        """Copy a file into the vault while hashing it; return its SHA-256.

        Doing both in one pass means the vault copy always holds exactly the
        bytes that were hashed, even if the file changes while it is read.
        """
        self.paths.vault.mkdir(parents=True, exist_ok=True)
        temp = make_temp_file(self.paths.vault)
        try:
            digest = _copy_hashing(path, temp)
            replace_file(temp, self.paths.vault / digest)
        finally:
            temp.unlink(missing_ok=True)
        return digest

    def _copy_from_vault(self, key: str, digest: str, destination: Path) -> None:
        """Copy the vault copy of a file to destination, checking its hash on the way."""
        try:
            actual = _copy_hashing(self.paths.vault / digest, destination)
        except FileNotFoundError:
            raise VaultError(f"The vault has no copy of {key}.") from None
        if actual != digest:
            raise VaultError(f"The vault copy of {key} has been altered.")

    def _prune_vault(self, keep: Iterable[str]) -> None:
        """Delete vault copies the baseline no longer refers to."""
        if not self.paths.vault.is_dir():
            return
        wanted = set(keep)
        for item in self.paths.vault.iterdir():
            if SHA256_HEX.fullmatch(item.name) and item.name not in wanted:
                item.unlink()

    def _approve_file(self, key: str, reported: str) -> str:
        """Copy an added or modified file into the vault and return its hash.

        Raises IntegrityError for links and unreadable files, and
        StaleReportError if the file no longer matches the reported hash.
        """
        if reported == UNREADABLE or reported.startswith(LINK_PREFIX):
            raise IntegrityError(f"{key} is a link or could not be read, so it can't be approved.")
        path = self._inside(key)
        try:
            if not stat.S_ISREG(os.lstat(path).st_mode):
                raise StaleReportError(f"{key} is no longer a regular file.")
            digest = self._store_in_vault(path)
        except FileNotFoundError:
            raise StaleReportError(f"{key} was deleted after the report.") from None
        except OSError as exc:
            raise IntegrityError(f"Could not read {key}: {exc}") from exc
        if digest != reported:
            raise StaleReportError(f"{key} changed again after the report.")
        return digest

    # ------------------------------------------------------ signed documents

    def _sign(self, payload: Mapping[str, Any]) -> str:
        """Return the HMAC-SHA256 of a payload's canonical JSON form."""
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hmac.new(self._key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()

    def _write_signed(self, path: Path, payload: dict[str, Any]) -> None:
        """Save a payload to path together with its signature."""
        write_json_atomic(path, {**payload, "signature": self._sign(payload)})

    def _read_signed(self, path: Path) -> dict[str, Any]:
        """Load a signed file and return its payload once the signature checks out.

        Raises FileNotFoundError if the file is missing, and ValueError if it
        is not a JSON object, its signature does not match, or it uses another
        format version.
        """
        document = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ValueError("it is not a JSON object")
        signature = document.pop("signature", None)
        expected = self._sign(document)
        if not isinstance(signature, str) or not hmac.compare_digest(
            signature.encode("utf-8"), expected.encode("utf-8")
        ):
            raise ValueError("its signature does not match its contents")
        if document.get("version") != FORMAT_VERSION:
            raise ValueError(f"it has unsupported format version {document.get('version')!r}")
        return document

    def _is_this_folder(self, saved: Any) -> bool:
        """True if a folder path saved in a signed file names this engine's watched folder."""
        return isinstance(saved, str) and os.path.normcase(saved) == os.path.normcase(str(self.root))

    def _load_baseline(self) -> dict[str, str]:
        """Return the verified baseline as a map of relative path to SHA-256.

        Raises BaselineMissingError if there is none, BaselineTamperedError if
        it fails verification, and IntegrityError if it belongs to another folder.
        """
        try:
            payload = self._read_signed(self.paths.baseline)
        except FileNotFoundError:
            raise BaselineMissingError("No baseline yet; create one first.") from None
        except ValueError as exc:
            raise BaselineTamperedError(f"The baseline failed verification: {exc}.") from None
        files = payload.get("files")
        if (
            not isinstance(files, dict)
            or not all(isinstance(digest, str) and SHA256_HEX.fullmatch(digest) for digest in files.values())
            or payload.get("root_hash") != root_hash(files)
        ):
            raise BaselineTamperedError("The baseline's contents are inconsistent.")
        if not self._is_this_folder(payload.get("watched_dir")):
            raise IntegrityError(
                f"The baseline was made for {payload.get('watched_dir')}, not {self.root}; "
                "create a new baseline."
            )
        return files

    def _save_baseline(self, files: Mapping[str, str]) -> str:
        """Sign and save a baseline for a map of path to hash; return its root hash."""
        root = root_hash(files)
        self._write_signed(
            self.paths.baseline,
            {
                "version": FORMAT_VERSION,
                "watched_dir": str(self.root),
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "root_hash": root,
                "files": dict(files),
            },
        )
        return root

    def _load_cache(self) -> tuple[dict[str, CacheEntry], int]:
        """Return the verified hash cache and the number of checks since the baseline.

        A missing cache is simply empty. A corrupt or tampered one is reported
        with a CACHE_DISCARDED event and ignored, which costs one slower check.
        """
        try:
            payload = self._read_signed(self.paths.cache)
            if not self._is_this_folder(payload.get("watched_dir")):
                raise ValueError("it was made for a different folder")
            entries = {key: CacheEntry(*value) for key, value in payload["files"].items()}
            return entries, int(payload["check_count"])
        except FileNotFoundError:
            return {}, 0
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            self._emit(Event.CACHE_DISCARDED, reason=str(exc))
            return {}, 0

    def _save_cache(self, entries: Mapping[str, CacheEntry], check_count: int) -> None:
        """Sign and save the hash cache and the number of checks since the baseline."""
        self._write_signed(
            self.paths.cache,
            {
                "version": FORMAT_VERSION,
                "watched_dir": str(self.root),
                "check_count": check_count,
                "files": dict(entries),
            },
        )

    def _forget_cached(self, key: str) -> None:
        """Drop one file from the hash cache so the next check reads it again."""
        entries, check_count = self._load_cache()
        if entries.pop(key, None) is not None:
            self._save_cache(entries, check_count)

    def _emit(self, event: Event, **data: Any) -> None:
        """Send an event to the on_event callback, if there is one."""
        if self._on_event is not None:
            self._on_event(event.value, data)
