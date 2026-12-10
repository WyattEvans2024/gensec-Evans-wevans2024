"""The monitor's live state, shared by the GUI and the background work.

Monitor owns the integrity engine and the watcher. It turns every event from
the engine, the watcher and the agent into the state the dashboard shows: the
pipeline step, the file table, the safe and current root hashes, the agent's
reasoning and tool calls, the verdicts and a timestamped log. It also runs
the user's actions (build baseline, check now, start and stop, restore,
quarantine, approve, saving settings and keys) in background threads so the
page never freezes. Nothing here depends on NiceGUI, so it is tested without
a browser.

Events arrive on the watcher's thread and on action threads, while the GUI
reads from its own loop: one lock guards the state, and each area of it has
a revision number so the GUI redraws only what changed. In demo mode each
event is held back for a moment, which slows the real work down so every
step stays on screen long enough to follow.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

import config
import keycheck
from agent import AgentEvent
from integrity import (
    UNREADABLE,
    BaselineMissingError,
    BaselineTamperedError,
    ChangeReport,
    Event,
    IntegrityEngine,
    IntegrityError,
    root_hash,
)
from keycheck import KeyCheck
from watcher import Investigator, Watcher, WatcherEvent, change_set


class Stage(StrEnum):
    """The steps of the pipeline bar, in the order they happen."""

    WATCHING = "Watching"
    CHANGE_DETECTED = "Change detected"
    HASHING = "Hashing"
    COMPARING = "Comparing"
    AGENT_AWAKE = "Agent awake"
    ENRICHMENT = "Enrichment"
    VERDICT = "Verdict"
    WAITING_ON_YOU = "Waiting on you"


class FileStatus(StrEnum):
    """What the file table says about one file."""

    UNCHECKED = "unchecked"  # in the baseline, not checked since the monitor started
    TRUSTED = "trusted"  # just recorded in a new baseline
    UNCHANGED = "unchanged"
    HASHING = "hashing"
    MODIFIED = "modified"
    ADDED = "added"
    DELETED = "deleted"
    UNREADABLE = "unreadable"
    RESTORED = "restored"
    QUARANTINED = "quarantined"
    APPROVED = "approved"


class Area(StrEnum):
    """Parts of the state the GUI redraws separately, each with its own revision."""

    STAGE = "stage"
    FILES = "files"
    AGENT = "agent"
    VERDICTS = "verdicts"
    LOG = "log"
    STATUS = "status"  # banner, busy action, running, approvals, roots


# Tools whose work is threat-intelligence lookups: the Enrichment step.
ENRICHMENT_TOOLS = frozenset({"lookup_file_hash", "check_indicators", "check_password_breach"})

# Seconds each event is held back in demo mode, so its step can be seen.
DEMO_DELAYS: dict[str, float] = {
    Event.SCAN_STARTED: 1.0,
    Event.FILE_HASHED: 0.6,
    Event.SCAN_FINISHED: 1.0,
    Event.CHECK_COMPLETE: 1.0,
    Event.BASELINE_CREATED: 1.0,
    WatcherEvent.CHANGES_DETECTED: 1.5,
    AgentEvent.AGENT_STARTED: 1.0,
    AgentEvent.TOOL_CALL: 1.0,
    AgentEvent.TOOL_RESULT: 1.0,
    AgentEvent.VERDICT: 1.5,
}

# The keys the settings tab edits, with the label shown for each.
KEY_LABELS = {
    config.ANTHROPIC_KEY_NAME: "Anthropic API key",
    config.VIRUSTOTAL_KEY_NAME: "VirusTotal API key",
    config.ABUSEIPDB_KEY_NAME: "AbuseIPDB API key",
    config.URLHAUS_KEY_NAME: "URLhaus Auth-Key",
    config.HMAC_KEY_NAME: "Baseline signing key (HMAC)",
}

# Events of a scan, held back in demo mode only when the scan is not routine.
SCAN_EVENTS = frozenset({Event.SCAN_STARTED, Event.FILE_HASHED, Event.SCAN_FINISHED, Event.CHECK_COMPLETE})
BASELINE_ROW_SECONDS = 0.25  # pause per file while building a baseline, so rows appear one at a time
APPROVAL_TIMEOUT_SECONDS = 600.0  # an unanswered request from the agent is denied after this
# The engine waits this long for the data folder's lock: in demo mode another
# part of the monitor may hold it through many slowed-down steps.
ENGINE_LOCK_TIMEOUT_SECONDS = 300.0
# While the agent is between these steps it is using the current baseline, so
# the signing key must not change under it.
AGENT_STAGES = frozenset({Stage.AGENT_AWAKE, Stage.ENRICHMENT, Stage.VERDICT})
MAX_LOG_ENTRIES = 1000
MAX_SHOWN_RESULT_CHARS = 4000  # tool results are cut here in their card; the agent saw more
SEVERITY_ORDER = ("benign", "suspicious", "malicious")


@dataclass
class FileRow:
    """One row of the file table."""

    path: str
    safe: str  # the baseline hash, or "" if the file is not in the baseline
    current: str  # the hash seen now, or "" if unknown or deleted
    status: FileStatus


@dataclass(frozen=True)
class LogEntry:
    """One line of the event log."""

    seq: int
    time: str
    level: str  # info, success, warning, error or critical
    text: str


@dataclass
class Segment:
    """One piece of the agent panel: streamed thinking, streamed text, or a tool call."""

    kind: str  # thinking, text or tool
    text: str = ""
    tool_id: str = ""
    name: str = ""
    input: Any = None
    result: str = ""
    status: str = ""  # for tools: running, awaiting approval, ok, error or denied
    rev: int = 0  # bumped on every change so the GUI knows to redraw it


@dataclass
class VerdictCard:
    """The agent's verdict on one file and what the user has done about it."""

    path: str
    verdict: str
    confidence: float
    reasons: tuple[str, ...]
    recommended_action: str
    handled: str | None = None  # restored, quarantined, approved, resolved or superseded
    report: ChangeReport | None = None  # the change report the agent judged; Approve uses it


@dataclass
class ApprovalRequest:
    """An action the agent asked to take, waiting for the user's answer."""

    id: str
    name: str
    arguments: dict[str, Any]
    answer: bool = False
    done: threading.Event = field(default_factory=threading.Event)


class Monitor:
    """Runs the engine and watcher and keeps the state the dashboard shows."""

    def __init__(
        self,
        watched_dir: Path | None = None,
        data_paths: config.DataPaths | None = None,
        investigate: Investigator | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """Set up the engine and watcher; arguments left out come from config.py.

        investigate replaces the Claude agent (for tests); sleep and clock
        replace the real ones for demo delays and the countdown.
        """
        self.watched_dir = Path(watched_dir or config.WATCHED_DIR)
        self.paths = data_paths or config.DATA_PATHS
        self._sleep = sleep
        self._clock = clock
        self._lock = threading.RLock()
        self._revisions = {area: 0 for area in Area}
        self._log: deque[LogEntry] = deque(maxlen=MAX_LOG_ENTRIES)
        self._log_seq = 0
        self.stage = Stage.WATCHING
        self.files: dict[str, FileRow] = {}
        self.baseline: dict[str, str] = {}
        self.safe_root = ""
        self.current_root = ""
        self.segments: list[Segment] = []
        self.verdicts: dict[str, VerdictCard] = {}
        self.approvals: dict[str, ApprovalRequest] = {}
        self.banner: tuple[str, str] | None = None  # (level, text) shown above the dashboard
        self.busy: str | None = None  # the user action running now
        self.next_check_at: float | None = None
        self._report: ChangeReport | None = None  # the report the agent is investigating
        self._investigated: set[tuple[str, str]] = set()  # (path, hash) changes the agent has seen
        self._quiet = False  # True during a routine check, which leaves the pipeline bar alone
        self._stopping = False  # set by stop(): the agent's requests are refused at once
        self._last_logged_root = ""
        self._builder: int | None = None  # id of the thread building a baseline
        self.demo = self._setting(config.get_demo_mode, False)
        interval = self._setting(config.get_check_interval, float(config.CHECK_INTERVAL_SECONDS))
        self._handlers = self._event_handlers()
        self.engine = IntegrityEngine(
            self.watched_dir, self.paths, on_event=self.handle_event, lock_timeout=ENGINE_LOCK_TIMEOUT_SECONDS
        )
        self.watcher = Watcher(
            self.engine, investigate=investigate, approve=self.ask_approval, interval=interval, on_event=self.handle_event
        )
        self._load_baseline()

    # ------------------------------------------------------------- reading

    def revision(self, area: Area) -> int:
        """Return how many times an area of the state has changed."""
        with self._lock:
            return self._revisions[area]

    @property
    def running(self) -> bool:
        """True while the watcher's background loop runs."""
        return self.watcher.running

    @property
    def interval(self) -> float:
        """Seconds between checks."""
        return self.watcher.interval

    def seconds_to_next_check(self) -> float | None:
        """Seconds until the watcher's next check, or None if none is scheduled."""
        with self._lock:
            if self.next_check_at is None or not self.running:
                return None
            return max(0.0, self.next_check_at - self._clock())

    def file_rows(self) -> list[FileRow]:
        """Return copies of the file table's rows, sorted by path."""
        with self._lock:
            return [replace(row) for _, row in sorted(self.files.items())]

    def agent_segments(self) -> list[Segment]:
        """Return copies of the agent panel's pieces, in order."""
        with self._lock:
            return [replace(segment) for segment in self.segments]

    def verdict_cards(self) -> list[VerdictCard]:
        """Return copies of the verdict cards, most serious first."""
        with self._lock:
            cards = [replace(card) for card in self.verdicts.values()]
        return sorted(cards, key=_seriousness, reverse=True)

    def pending_approvals(self) -> list[ApprovalRequest]:
        """Return the agent's actions waiting for the user's answer."""
        with self._lock:
            return list(self.approvals.values())

    def log_since(self, seq: int) -> list[LogEntry]:
        """Return the log entries after sequence number seq."""
        with self._lock:
            return [entry for entry in self._log if entry.seq > seq]

    def file_status(self, path: str) -> FileStatus | None:
        """Return a file's status in the table, or None if it is not listed."""
        with self._lock:
            row = self.files.get(path)
            return row.status if row else None

    def file_row(self, path: str) -> FileRow | None:
        """Return a copy of one file's row, or None if it is not listed."""
        with self._lock:
            row = self.files.get(path)
            return replace(row) if row else None

    # ------------------------------------------------------------- actions

    def start(self) -> None:
        """Start the watcher's background checks."""
        if not self.running:
            with self._lock:
                self._stopping = False
            self.watcher.start()

    def stop(self) -> bool:
        """Stop the watcher in the background, refusing any action waiting for approval.

        Returns False, doing nothing, while another action is running.
        """
        with self._lock:
            if self.busy is not None:
                self._add_log("warning", f"Still busy with: {self.busy}")
                return False
            self._stopping = True
        self.watcher.request_stop()  # so the agent asks for nothing more
        self.deny_all_approvals()
        return self._spawn("Stopping", self.watcher.stop)

    def check_now(self) -> bool:
        """Check the folder at once, in the background."""
        return self._spawn("Checking", self.watcher.check_now)

    def build_baseline(self) -> bool:
        """Trust the watched folder as it is now, in the background."""
        return self._spawn("Building baseline", self._build_baseline)

    def restore(self, path: str) -> bool:
        """Put a file back from the vault, in the background."""
        return self._spawn(f"Restoring {path}", self._act, path, "restored", self.engine.restore)

    def quarantine(self, path: str) -> bool:
        """Move an added file into quarantine, in the background."""
        return self._spawn(f"Quarantining {path}", self._act, path, "quarantined", self.engine.quarantine)

    def approve(self, path: str) -> bool:
        """Accept one investigated change into the baseline, in the background."""
        return self._spawn(f"Approving {path}", self._act, path, "approved", self._approve_one)

    def ask_approval(self, name: str, arguments: dict[str, Any]) -> bool:
        """The agent's approval callback: wait for the user to allow or deny an action.

        Called on the agent's worker thread; returns True only if the user
        clicks Allow. While the monitor is stopping the answer is no at once,
        and a request left unanswered for APPROVAL_TIMEOUT_SECONDS is denied.
        """
        request = ApprovalRequest(id=uuid.uuid4().hex, name=name, arguments=dict(arguments))
        with self._lock:
            if self._stopping:
                return False
            self.approvals[request.id] = request
            self._set_stage(Stage.WAITING_ON_YOU)
            self._bump(Area.STATUS)
        if not request.done.wait(APPROVAL_TIMEOUT_SECONDS):
            with self._lock:
                if self.approvals.pop(request.id, None) is not None:
                    self._add_log(
                        "warning", f"No answer in {APPROVAL_TIMEOUT_SECONDS:g} seconds: denied {_call_text(name, arguments)}"
                    )
                    self._bump(Area.STATUS)
                    self._settle()
        return request.answer

    def answer_approval(self, request_id: str, allow: bool) -> None:
        """Record the user's answer to one of the agent's requests."""
        with self._lock:
            request = self.approvals.pop(request_id, None)
            if request is None:
                return
            request.answer = allow
            verb = "allowed" if allow else "denied"
            self._add_log("success" if allow else "warning", f"You {verb} {_call_text(request.name, request.arguments)}")
            self._bump(Area.STATUS)
            if not allow:
                self._settle()
        request.done.set()

    def deny_all_approvals(self) -> None:
        """Refuse every waiting request, for example when the watcher stops."""
        for request in self.pending_approvals():
            self.answer_approval(request.id, False)

    def shutdown(self) -> None:
        """Stop everything when the app closes."""
        with self._lock:
            self._stopping = True
        self.watcher.request_stop()
        self.deny_all_approvals()
        self.watcher.stop()

    # ------------------------------------------------------------ settings

    def saved_key_masks(self) -> dict[str, str]:
        """Return each saved key in masked form, safe to show ('' if not saved)."""
        secrets = self._secrets()
        return {name: config.mask_key(secrets.get(name)) for name in KEY_LABELS}

    def save_keys(self, values: dict[str, str]) -> list[str]:
        """Save the API keys that were filled in; blank fields keep the saved key.

        The signing key is not saved here: use save_signing_key. Returns the
        labels of the keys saved.
        """
        changes = {
            name: value.strip()
            for name, value in values.items()
            if name in KEY_LABELS and name != config.HMAC_KEY_NAME and value.strip()
        }
        if not changes:
            return []
        secrets = config.load_secrets(self.paths.secrets)
        secrets.update(changes)
        config.save_secrets(secrets, self.paths.secrets)
        saved = [KEY_LABELS[name] for name in changes]
        self._log_now("success", "Saved " + ", ".join(saved))
        return saved

    def save_signing_key(self, key_hex: str) -> None:
        """Switch to a new baseline signing key, re-signing the current baseline with it.

        Raises ConfigError for an invalid key, and IntegrityError if the
        current baseline cannot be verified or the monitor is in the middle
        of something that relies on the baseline (then nothing changes).
        """
        key_hex = key_hex.strip().lower()
        if key_hex == self._secrets().get(config.HMAC_KEY_NAME):
            return
        with self._lock:
            if self.busy is not None or self.approvals or self.stage in AGENT_STAGES:
                raise IntegrityError(
                    "The signing key cannot change while an action or an investigation is running. Try again once it is done."
                )
        self.engine.rotate_signing_key(key_hex)
        self._log_now("success", "Saved a new baseline signing key and re-signed the baseline with it")

    def test_key(self, name: str, typed: str = "") -> KeyCheck:
        """Test a key: the typed value if there is one, else the saved key.

        Makes one request to the key's service, so call it off the GUI's loop.
        """
        typed = typed.strip()
        key = typed or self._secrets().get(name, "")
        if name == config.ANTHROPIC_KEY_NAME:
            return keycheck.check_anthropic(key, self._setting(config.get_agent_model, config.AGENT_MODEL))
        if name == config.VIRUSTOTAL_KEY_NAME:
            return keycheck.check_virustotal(key)
        if name == config.ABUSEIPDB_KEY_NAME:
            return keycheck.check_abuseipdb(key)
        if name == config.URLHAUS_KEY_NAME:
            return keycheck.check_urlhaus(key)
        if name == config.HMAC_KEY_NAME:
            return self._test_signing_key(key, saved=not typed)
        return KeyCheck(False, f"Unknown key {name}.")

    def set_model(self, model: str) -> None:
        """Choose the model the agent uses from the next investigation on."""
        config.update_settings({config.AGENT_MODEL_SETTING: model}, self.paths.settings)
        self._log_now("info", f"The agent will use {config.MODEL_CHOICES.get(model, model)}")

    def model(self) -> str:
        """Return the model the agent will use."""
        return self._setting(config.get_agent_model, config.AGENT_MODEL)

    def set_interval(self, seconds: float) -> None:
        """Change the seconds between checks. Raises ConfigError if out of range."""
        if not config.MIN_CHECK_INTERVAL_SECONDS <= seconds <= config.MAX_CHECK_INTERVAL_SECONDS:
            raise config.ConfigError(
                f"The check interval must be {config.MIN_CHECK_INTERVAL_SECONDS} to "
                f"{config.MAX_CHECK_INTERVAL_SECONDS} seconds."
            )
        config.update_settings({config.CHECK_INTERVAL_SETTING: seconds}, self.paths.settings)
        self.watcher.interval = seconds
        self.watcher.reschedule()  # end the current wait, so the new interval counts from now
        self._log_now("info", f"Checking every {seconds:g} seconds")

    def set_demo(self, on: bool) -> None:
        """Switch demo speed, which slows every step down, on or off."""
        config.update_settings({config.DEMO_MODE_SETTING: on}, self.paths.settings)
        self.demo = on
        self._log_now("info", "Demo speed on: every step is slowed down" if on else "Demo speed off")

    # -------------------------------------------------------------- events

    def handle_event(self, event_type: str, data: dict[str, Any]) -> None:
        """Take in one event from the engine, the watcher or the agent.

        In demo mode the calling thread then pauses, slowing the work itself;
        a routine check that finds nothing new is not slowed down. While a
        baseline is built each file pauses briefly, so its row can be seen.
        """
        handler = self._handlers.get(event_type)
        if handler is None:
            return
        with self._lock:
            handler(data)
            delay = self._delay(event_type)
        if delay:
            self._sleep(delay)

    def _delay(self, event_type: str) -> float:
        """Return how long to hold back an event that was just applied."""
        delay = DEMO_DELAYS.get(event_type, 0.0) if self.demo else 0.0
        if event_type in SCAN_EVENTS and self._quiet:
            return 0.0
        if event_type == Event.FILE_HASHED and self._building():
            return max(delay, BASELINE_ROW_SECONDS)
        return delay

    def _event_handlers(self) -> dict[str, Callable[[dict[str, Any]], None]]:
        """Map each event type to the method that applies it to the state."""
        return {
            Event.SCAN_STARTED: self._on_scan_started,
            Event.FILE_HASHED: self._on_file_hashed,
            Event.FILE_UNREADABLE: self._on_file_unreadable,
            Event.SCAN_FINISHED: self._on_scan_finished,
            Event.CACHE_DISCARDED: self._on_cache_discarded,
            Event.BASELINE_CREATED: self._on_baseline_created,
            Event.CHECK_COMPLETE: self._on_check_complete,
            Event.FILE_RESTORED: self._on_file_restored,
            Event.FILE_QUARANTINED: self._on_file_quarantined,
            Event.CHANGES_APPROVED: self._on_changes_approved,
            WatcherEvent.WATCHER_STARTED: self._on_watcher_started,
            WatcherEvent.WATCHER_STOPPED: self._on_watcher_stopped,
            WatcherEvent.WAITING: self._on_waiting,
            WatcherEvent.CHANGES_DETECTED: self._on_changes_detected,
            WatcherEvent.INVESTIGATION_FINISHED: self._on_investigation_finished,
            WatcherEvent.INVESTIGATION_FAILED: self._on_investigation_failed,
            WatcherEvent.BASELINE_MISSING: self._on_baseline_missing,
            WatcherEvent.BASELINE_TAMPERED: self._on_baseline_tampered,
            WatcherEvent.CHECK_FAILED: self._on_check_failed,
            AgentEvent.AGENT_STARTED: self._on_agent_started,
            AgentEvent.THINKING: self._on_thinking,
            AgentEvent.TEXT: self._on_text,
            AgentEvent.TOOL_CALL: self._on_tool_call,
            AgentEvent.AWAITING_APPROVAL: self._on_awaiting_approval,
            AgentEvent.TOOL_RESULT: self._on_tool_result,
            AgentEvent.VERDICT: self._on_verdict,
            AgentEvent.DONE: self._on_done,
        }

    def _building(self) -> bool:
        """True when the current thread is building a baseline."""
        return self._builder == threading.get_ident()

    def _on_scan_started(self, data: dict[str, Any]) -> None:
        """A scan began: choose the pipeline step from what it has to do.

        A routine check (nothing changed by size or time, or the periodic full
        rehash) is quiet: it leaves the pipeline bar where it is.
        """
        self._quiet = not self._building() and (not data["to_hash"] or data["full_rehash"])
        if self._building():
            self._set_stage(Stage.HASHING)
        elif not self._quiet:
            self._set_stage(Stage.CHANGE_DETECTED)
        if self._building():
            self._add_log("info", f"Building the baseline: hashing {data['files']} files")
        elif data["to_hash"]:
            kind = "full rehash of" if data["full_rehash"] else "size or time changed for"
            self._add_log("info", f"Scan: {kind} {data['to_hash']} of {data['files']} files")

    def _on_file_hashed(self, data: dict[str, Any]) -> None:
        """One file was hashed: add its row (new baseline) or update its current hash.

        A file already flagged keeps its status, so its verdict buttons stay usable.
        """
        if self._quiet:
            return  # the table is redrawn from the report when the check completes
        self._set_stage(Stage.HASHING)
        path, digest = data["path"], data["sha256"]
        if self._building():
            self.files[path] = FileRow(path, digest, digest, FileStatus.TRUSTED)
        else:
            row = self.files.get(path) or FileRow(path, self.baseline.get(path, ""), "", FileStatus.HASHING)
            row.current = digest
            if row.status not in (FileStatus.MODIFIED, FileStatus.ADDED):
                row.status = FileStatus.HASHING
            self.files[path] = row
        self._bump(Area.FILES)
        self._add_log("info", f"Hashed {path} ({data['done']}/{data['total']}): {_short(digest)}")

    def _on_file_unreadable(self, data: dict[str, Any]) -> None:
        """A file could not be read."""
        path = data["path"]
        row = self.files.get(path) or FileRow(path, self.baseline.get(path, ""), "", FileStatus.UNREADABLE)
        row.current, row.status = "", FileStatus.UNREADABLE
        self.files[path] = row
        self._bump(Area.FILES)
        self._add_log("warning", f"Could not read {path}: {data['error']}")

    def _on_scan_finished(self, data: dict[str, Any]) -> None:
        """Hashing is over: the hashes are compared with the baseline next."""
        if not self._building() and not self._quiet:
            self._set_stage(Stage.COMPARING)
        if data["hashed"] or data["unreadable"]:
            self._add_log("info", f"Comparing hashes: {data['hashed']} hashed, {data['reused']} unchanged by size and time")

    def _on_cache_discarded(self, data: dict[str, Any]) -> None:
        """The hash cache failed verification and will be rebuilt."""
        self._add_log("warning", f"Hash cache discarded ({data['reason']}); every file is re-read")

    def _on_baseline_created(self, data: dict[str, Any]) -> None:
        """A new baseline was signed: every file is now trusted."""
        self.baseline = self.engine.baseline_files()
        self.safe_root = self.current_root = data["root_hash"]
        self._last_logged_root = data["root_hash"]
        self.files = {path: FileRow(path, digest, digest, FileStatus.TRUSTED) for path, digest in self.baseline.items()}
        self.verdicts.clear()
        self._report = None
        self._investigated.clear()
        self.banner = None
        self._bump(Area.FILES, Area.VERDICTS, Area.STATUS)
        self._set_stage(Stage.WATCHING)
        self._add_log("success", f"Baseline signed: {data['files']} files, root {_short(data['root_hash'])}")

    def _on_check_complete(self, data: dict[str, Any]) -> None:
        """A check finished: redraw the table from the baseline and the report.

        The pipeline bar moves to Comparing only for changes the agent has not
        seen yet; otherwise the check was routine.
        """
        report = _report_from(data)
        if report.baseline_root_hash != root_hash(self.baseline):
            # Another part of the monitor (the agent's approve tool) signed a new baseline.
            self.baseline = self.engine.baseline_files()
        self.safe_root, self.current_root = report.baseline_root_hash, report.root_hash
        self.banner = None
        self._rebuild_rows(report)
        changed = {*report.added, *report.modified, *report.deleted}
        for card in self.verdicts.values():
            if card.handled is None and card.path not in changed:
                card.handled = "resolved"
        self._bump(Area.FILES, Area.VERDICTS, Area.STATUS)
        if report.root_hash != self._last_logged_root:
            self._last_logged_root = report.root_hash
            if report.has_changes:
                self._add_log(
                    "warning",
                    f"Root hash changed: {len(report.added)} added, {len(report.modified)} modified, "
                    f"{len(report.deleted)} deleted",
                )
            else:
                self._add_log("success", "Folder matches the baseline again")
        if not report.has_changes:
            self._investigated.clear()
        new = report.has_changes and not change_set(report) <= self._investigated
        self._quiet = not new
        if new:
            self._set_stage(Stage.COMPARING)
        else:
            self._settle()

    def _rebuild_rows(self, report: ChangeReport) -> None:
        """Set every row from the baseline and a change report."""
        rows: dict[str, FileRow] = {}
        for path, safe in self.baseline.items():
            if path in report.deleted:
                rows[path] = FileRow(path, safe, "", FileStatus.DELETED)
            elif path in report.modified:
                rows[path] = _changed_row(path, safe, report.current_hashes[path], FileStatus.MODIFIED)
            else:
                rows[path] = FileRow(path, safe, safe, FileStatus.UNCHANGED)
        for path in report.added:
            rows[path] = _changed_row(path, "", report.current_hashes[path], FileStatus.ADDED)
        self.files = rows

    def _on_file_restored(self, data: dict[str, Any]) -> None:
        """A file was put back from the vault."""
        self._mark(data["path"], FileStatus.RESTORED)
        kept = f"; the replaced file was kept at {data['preserved']}" if data["preserved"] else ""
        self._add_log("success", f"Restored {data['path']} from the vault{kept}")

    def _on_file_quarantined(self, data: dict[str, Any]) -> None:
        """A file was moved out of the watched folder."""
        self._mark(data["path"], FileStatus.QUARANTINED)
        self._add_log("success", f"Quarantined {data['path']} to {data['destination']}")

    def _on_changes_approved(self, data: dict[str, Any]) -> None:
        """Changes were accepted into a new signed baseline."""
        self.baseline = self.engine.baseline_files()
        self.safe_root = data["root_hash"]
        for path in data["paths"]:
            self._mark(path, FileStatus.APPROVED)
        self._bump(Area.STATUS)
        self._add_log("success", f"Approved {', '.join(data['paths'])}; new root {_short(data['root_hash'])}")

    def _on_watcher_started(self, data: dict[str, Any]) -> None:
        """The watcher's loop started."""
        self._bump(Area.STATUS)
        self._add_log("info", f"Watching {self.watched_dir.name} every {data['interval']:g} seconds")

    def _on_watcher_stopped(self, data: dict[str, Any]) -> None:
        """The watcher's loop ended."""
        self.next_check_at = None
        self._bump(Area.STATUS)
        self._add_log("info", "Stopped watching")

    def _on_waiting(self, data: dict[str, Any]) -> None:
        """The watcher is idle until the next check."""
        self.next_check_at = self._clock() + data["seconds"]
        self._bump(Area.STATUS)
        self._settle()

    def _on_changes_detected(self, data: dict[str, Any]) -> None:
        """New changes are about to be investigated; verdicts on older content no longer apply."""
        self._report = _report_from(data)
        current = change_set(self._report)
        for card in self.verdicts.values():
            if card.handled is None and card.report is not None and not change_set(card.report) & current:
                card.handled = "superseded"
                self._bump(Area.VERDICTS)
        self._set_stage(Stage.AGENT_AWAKE)
        self._add_log("warning", "New changes found: waking the agent")

    def _on_investigation_finished(self, data: dict[str, Any]) -> None:
        """The agent finished an investigation."""
        if self._report is not None:
            self._investigated |= change_set(self._report)
        self._settle()

    def _on_investigation_failed(self, data: dict[str, Any]) -> None:
        """The agent could not finish; the change will be retried on Check now."""
        self._add_log("error", f"Investigation failed: {data['error']}. Press Check now to try again.")
        self._settle()

    def _on_baseline_missing(self, data: dict[str, Any]) -> None:
        """There is no baseline yet."""
        self.banner = ("warning", "No baseline yet. Press Build baseline to trust the folder as it is now.")
        self._bump(Area.STATUS)
        self._add_log("warning", "No baseline yet")

    def _on_baseline_tampered(self, data: dict[str, Any]) -> None:
        """The baseline's signature failed: a critical alert."""
        self.banner = ("critical", f"CRITICAL: the baseline's signature check failed. {data['error']}")
        self._bump(Area.STATUS)
        self._set_stage(Stage.WATCHING)
        self._add_log("critical", f"Baseline signature failed: {data['error']}")

    def _on_check_failed(self, data: dict[str, Any]) -> None:
        """A check could not run."""
        self._add_log("error", f"Check failed: {data['error']}")

    def _on_agent_started(self, data: dict[str, Any]) -> None:
        """The agent woke up: start a fresh panel and verdict list."""
        self.segments.clear()
        self.verdicts.clear()
        self._bump(Area.AGENT, Area.VERDICTS)
        self._set_stage(Stage.AGENT_AWAKE)
        model = config.MODEL_CHOICES.get(data["model"], data["model"])
        self._add_log("info", f"Agent awake ({model}), investigating {', '.join(data['changed_paths']) or 'the folder'}")

    def _on_thinking(self, data: dict[str, Any]) -> None:
        """A piece of the model's thinking summary arrived."""
        self._stream("thinking", data["text"])

    def _on_text(self, data: dict[str, Any]) -> None:
        """A piece of the model's reply arrived."""
        self._stream("text", data["text"])

    def _stream(self, kind: str, text: str) -> None:
        """Append streamed text to the last piece of that kind, or start a new one."""
        if self.segments and self.segments[-1].kind == kind:
            segment = self.segments[-1]
            segment.text += text
            segment.rev += 1
        else:
            self.segments.append(Segment(kind=kind, text=text))
        self._bump(Area.AGENT)

    def _on_tool_call(self, data: dict[str, Any]) -> None:
        """The agent called a tool."""
        self.segments.append(Segment(kind="tool", tool_id=data["id"], name=data["name"], input=data["input"], status="running"))
        self._bump(Area.AGENT)
        self._set_stage(Stage.ENRICHMENT if data["name"] in ENRICHMENT_TOOLS else Stage.AGENT_AWAKE)
        self._add_log("info", f"Tool call: {_call_text(data['name'], data['input'])}")

    def _on_awaiting_approval(self, data: dict[str, Any]) -> None:
        """The agent asked to change something and waits for the user."""
        self._update_tool(data["id"], status="awaiting approval")
        self._set_stage(Stage.WAITING_ON_YOU)
        self._add_log("warning", f"The agent asks to run {_call_text(data['name'], data['input'])}: waiting on you")

    def _on_tool_result(self, data: dict[str, Any]) -> None:
        """A tool returned (or was refused)."""
        status = "denied" if data["denied"] else "error" if data["is_error"] else "ok"
        content = data["content"]
        if len(content) > MAX_SHOWN_RESULT_CHARS:
            content = content[:MAX_SHOWN_RESULT_CHARS] + f"\n... ({len(content) - MAX_SHOWN_RESULT_CHARS} more characters)"
        self._update_tool(data["id"], status=status, result=content)
        if self.stage == Stage.WAITING_ON_YOU and not self.approvals:
            self._set_stage(Stage.AGENT_AWAKE)
        self._add_log("info" if status == "ok" else "warning", f"Tool result: {data['name']} {status}")

    def _update_tool(self, tool_id: str, **changes: Any) -> None:
        """Change the card of one tool call."""
        for segment in reversed(self.segments):
            if segment.kind == "tool" and segment.tool_id == tool_id:
                for name, value in changes.items():
                    setattr(segment, name, value)
                segment.rev += 1
                self._bump(Area.AGENT)
                return

    def _on_verdict(self, data: dict[str, Any]) -> None:
        """The agent gave its verdict on one file."""
        card = VerdictCard(
            path=data["path"],
            verdict=data["verdict"],
            confidence=data["confidence"],
            reasons=tuple(data["reasons"]),
            recommended_action=data["recommended_action"],
            report=self._report,
        )
        self.verdicts[card.path] = card
        self._bump(Area.VERDICTS)
        self._set_stage(Stage.VERDICT)
        level = {"benign": "success", "suspicious": "warning"}.get(card.verdict, "critical")
        self._add_log(
            level,
            f"Verdict {card.path}: {card.verdict.upper()} ({card.confidence:.0%}), recommends {card.recommended_action}",
        )

    def _on_done(self, data: dict[str, Any]) -> None:
        """The agent stopped, with a summary or an error."""
        if data["ok"]:
            self._add_log("info", f"Agent done after {data['turns']} turns: {data['summary']}")
        else:
            self._add_log("error", f"Agent stopped: {data['error']}")
        self._settle()

    # ------------------------------------------------------------- helpers

    def _settle(self) -> None:
        """Show Waiting on you if the user has something to decide, else Watching."""
        waiting = self.approvals or any(card.handled is None for card in self.verdicts.values())
        self._set_stage(Stage.WAITING_ON_YOU if waiting else Stage.WATCHING)

    def _set_stage(self, stage: Stage) -> None:
        """Move the pipeline bar to a step."""
        if stage != self.stage:
            self.stage = stage
            self._bump(Area.STAGE)

    def _mark(self, path: str, status: FileStatus) -> None:
        """Set a row's status and mark its verdict as handled."""
        row = self.files.get(path)
        if row is not None:
            row.status = status
            self._bump(Area.FILES)
        card = self.verdicts.get(path)
        if card is not None and card.handled is None:
            card.handled = status.value
            self._bump(Area.VERDICTS)

    def _bump(self, *areas: Area) -> None:
        """Note that areas of the state changed."""
        for area in areas:
            self._revisions[area] += 1

    def _add_log(self, level: str, text: str) -> None:
        """Add a timestamped log line (the lock must be held).

        Line breaks are flattened, so text from a file or the agent cannot
        forge extra log lines.
        """
        self._log_seq += 1
        text = " ".join(text.split())
        self._log.append(LogEntry(self._log_seq, datetime.now().strftime("%H:%M:%S"), level, text))
        self._bump(Area.LOG)

    def _log_now(self, level: str, text: str) -> None:
        """Add a log line from outside an event handler."""
        with self._lock:
            self._add_log(level, text)

    def _spawn(self, label: str, work: Callable[..., Any], *args: Any) -> bool:
        """Run a user action in a background thread, one at a time.

        Returns False, doing nothing, if another action is still running.
        """
        with self._lock:
            if self.busy is not None:
                self._add_log("warning", f"Still busy with: {self.busy}")
                return False
            self.busy = label
            self._bump(Area.STATUS)
        threading.Thread(target=self._run_action, args=(label, work, *args), name="monitor-action", daemon=True).start()
        return True

    def _run_action(self, label: str, work: Callable[..., Any], *args: Any) -> None:
        """Run one action, logging any failure instead of letting it escape."""
        try:
            work(*args)
        except Exception as exc:  # noqa: BLE001 - shown to the user; the app must keep running
            self._log_now("error", f"{label} failed: {exc}")
        finally:
            with self._lock:
                self.busy = None
                self._bump(Area.STATUS)
                self._settle()

    def _build_baseline(self) -> None:
        """Create the baseline, adding a table row as each file is hashed.

        If it fails, the table goes back to the rows it had before.
        """
        with self._lock:
            self._builder = threading.get_ident()
            previous = self.files
            self.files = {}
            self._bump(Area.FILES)
        try:
            self.engine.create_baseline()
        except BaseException:
            with self._lock:
                self.files = previous
                self._bump(Area.FILES)
            raise
        finally:
            with self._lock:
                self._builder = None

    def _act(self, path: str, done: str, operation: Callable[[str], Any]) -> None:
        """Run restore, quarantine or approve on one file, then check the folder again."""
        operation(path)
        with self._lock:
            card = self.verdicts.get(path)
            if card is not None and card.handled is None:
                card.handled = done
                self._bump(Area.VERDICTS)
        if self.running:
            self.watcher.check_now()  # the loop checks at once and investigates anything new
        else:
            self.engine.check()  # just refresh the table; nothing is investigated while stopped

    def _approve_one(self, path: str) -> None:
        """Approve one file against the report its verdict was given on.

        Approving against that report, not a fresh one, means a file changed
        again after the agent looked at it is refused (StaleReportError).
        """
        with self._lock:
            card = self.verdicts.get(path)
            report = card.report if card is not None and card.handled is None else None
        if report is None or path not in {*report.added, *report.modified, *report.deleted}:
            raise IntegrityError(f"{path} has no current verdict to approve; wait for the agent's verdict.")
        self.engine.approve(report, [path])

    def _test_signing_key(self, key: str, saved: bool) -> KeyCheck:
        """Check a signing key's format and, for the saved key, that the baseline verifies with it."""
        result = keycheck.check_hmac_format(key)
        if not result.ok or not saved:
            return result if not result.ok else KeyCheck(True, result.message + " Not saved yet.")
        try:
            files = self.engine.baseline_files()
        except BaselineMissingError:
            return KeyCheck(True, result.message + " There is no baseline to verify yet.")
        except IntegrityError as exc:
            return KeyCheck(False, f"The baseline does not verify with the saved key: {exc}")
        return KeyCheck(True, result.message + f" The baseline of {len(files)} files verifies with it.")

    def _load_baseline(self) -> None:
        """Fill the table from the saved baseline when the monitor starts."""
        try:
            files = self.engine.baseline_files()
        except BaselineMissingError:
            self.banner = ("warning", "No baseline yet. Press Build baseline to trust the folder as it is now.")
            return
        except BaselineTamperedError as exc:
            self.banner = ("critical", f"CRITICAL: the baseline's signature check failed. {exc}")
            return
        except (IntegrityError, config.ConfigError, OSError) as exc:
            self._log_now("error", f"Could not load the baseline: {exc}")
            return
        with self._lock:
            self.baseline = files
            self.safe_root = root_hash(files)
            self.files = {path: FileRow(path, digest, "", FileStatus.UNCHECKED) for path, digest in files.items()}

    def _secrets(self) -> dict[str, str]:
        """Return the saved secrets, or none if the file cannot be read."""
        try:
            return config.load_secrets(self.paths.secrets)
        except (config.ConfigError, OSError):
            return {}

    def _setting(self, getter: Callable[[Path], Any], default: Any) -> Any:
        """Read one setting, falling back to its default if settings.json is unusable."""
        try:
            return getter(self.paths.settings)
        except (config.ConfigError, OSError) as exc:
            self._log_now("warning", f"Using the default setting: {exc}")
            return default


def _report_from(data: dict[str, Any]) -> ChangeReport:
    """Rebuild a ChangeReport from its to_dict() form."""
    return ChangeReport(
        added=tuple(data["added"]),
        modified=tuple(data["modified"]),
        deleted=tuple(data["deleted"]),
        current_hashes=dict(data["current_hashes"]),
        root_hash=data["root_hash"],
        baseline_root_hash=data["baseline_root_hash"],
        full_rehash=data["full_rehash"],
    )


def _changed_row(path: str, safe: str, current: str, status: FileStatus) -> FileRow:
    """A row for an added or modified file, flagged unreadable if it could not be read."""
    if current == UNREADABLE:
        return FileRow(path, safe, "", FileStatus.UNREADABLE)
    return FileRow(path, safe, current, status)


def _short(digest: str) -> str:
    """Shorten a hash for the log."""
    return digest[:12] + "..." if len(digest) > 12 else digest


def _call_text(name: str, arguments: Any) -> str:
    """Describe a tool call in one line, such as restore_file(path='auth.py')."""
    if not isinstance(arguments, dict):
        return f"{name}(...)"
    shown = ", ".join(f"{key}={value!r}" for key, value in arguments.items())
    if len(shown) > 120:
        shown = shown[:117] + "..."
    return f"{name}({shown})"


def _seriousness(card: VerdictCard) -> tuple[int, int, float]:
    """Sort key for verdict cards: unhandled first, then the most serious verdict."""
    rank = SEVERITY_ORDER.index(card.verdict) if card.verdict in SEVERITY_ORDER else 0
    return (card.handled is None, rank, card.confidence)
