"""Tests for watcher.py: when the agent is started, alerts, and start, stop and check now.

The watcher runs a real integrity engine on temporary folders; a recording
stand-in replaces the agent.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import pytest

import config
import watcher as watcher_module
from agent import AgentCancelled, FileVerdict, Investigation
from integrity import ChangeReport, IntegrityEngine
from watcher import Watcher, WatcherEvent

WAIT_SECONDS = 10  # longest a test waits for the background thread
RESULT = Investigation("All fine.", (FileVerdict("auth.py", "benign", 0.9, ("fine",), "approve"),), 2)
EXPECTED_RESULT = {
    "summary": "All fine.",
    "verdicts": [{"path": "auth.py", "verdict": "benign", "confidence": 0.9, "reasons": ["fine"], "recommended_action": "approve"}],
    "turns": 2,
}


class Investigator:
    """Stands in for the agent: records each report and returns a fixed result."""

    def __init__(self, error: Exception | None = None) -> None:
        """Set an error to raise on every call, if any."""
        self.error = error
        self.reports: list[ChangeReport] = []
        self.called = threading.Event()

    def __call__(self, report: ChangeReport, cancel: threading.Event) -> Investigation:
        """Record the report, then raise the error or return a verdict."""
        self.reports.append(report)
        self.called.set()
        if self.error is not None:
            raise self.error
        return RESULT


class Recorder:
    """Collects on_event calls from any thread."""

    def __init__(self) -> None:
        """Start with no events."""
        self.events: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, event_type: str, data: dict[str, Any]) -> None:
        """Record one event."""
        self.events.append((event_type, data))

    def of(self, event_type: str) -> list[dict[str, Any]]:
        """The data of every event of one type."""
        return [data for kind, data in self.events if kind == event_type]


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    """A watched folder with two files."""
    root = tmp_path / "watched"
    root.mkdir()
    (root / "auth.py").write_text("def login():\n    return True\n", encoding="utf-8")
    (root / "main.py").write_text("print('hi')\n", encoding="utf-8")
    return root


@pytest.fixture
def engine(folder: Path, tmp_path: Path) -> IntegrityEngine:
    """An engine for the folder with a baseline already made."""
    engine = IntegrityEngine(watched_dir=folder, data_paths=config.DataPaths(tmp_path / "data"))
    engine.create_baseline()
    return engine


def make_watcher(engine: IntegrityEngine, investigator: Investigator, **options: Any) -> tuple[Watcher, Recorder]:
    """A watcher on the engine with the stand-in agent and an event recorder."""
    events = Recorder()
    return Watcher(engine=engine, investigate=investigator, on_event=events, **options), events


def alert_entries() -> list[dict[str, Any]]:
    """The entries written to the (temporary) alert log."""
    path = config.DATA_PATHS.alert_log
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# ------------------------------------------------------------- when to investigate


def test_clean_folder_is_not_investigated(engine: IntegrityEngine) -> None:
    """With nothing changed, the agent is not started."""
    investigator = Investigator()
    watcher, _ = make_watcher(engine, investigator)
    watcher.check_now()
    assert investigator.reports == []


def test_a_change_is_investigated_once(engine: IntegrityEngine, folder: Path) -> None:
    """A new change starts the agent; checking the same state again does not."""
    (folder / "auth.py").write_text("import os\nos.system('calc')\n", encoding="utf-8")
    investigator = Investigator()
    watcher, events = make_watcher(engine, investigator)
    watcher.check_now()
    watcher.check_now()
    assert len(investigator.reports) == 1
    assert investigator.reports[0].modified == ("auth.py",)
    detected = events.of(WatcherEvent.CHANGES_DETECTED)
    assert len(detected) == 1 and detected[0]["modified"] == ["auth.py"]
    finished = events.of(WatcherEvent.INVESTIGATION_FINISHED)
    assert finished == [{"root_hash": investigator.reports[0].root_hash, "result": EXPECTED_RESULT}]


def test_a_further_change_is_investigated(engine: IntegrityEngine, folder: Path) -> None:
    """When the folder changes again, the new state gets its own investigation."""
    investigator = Investigator()
    watcher, _ = make_watcher(engine, investigator)
    (folder / "auth.py").write_text("changed once\n", encoding="utf-8")
    watcher.check_now()
    (folder / "new.py").write_text("added\n", encoding="utf-8")
    watcher.check_now()
    assert len(investigator.reports) == 2
    assert investigator.reports[1].added == ("new.py",)
    assert investigator.reports[0].root_hash != investigator.reports[1].root_hash


def test_a_change_seen_again_after_a_clean_check_is_investigated(engine: IntegrityEngine, folder: Path) -> None:
    """If the folder returns to its baseline, the same change coming back is looked at afresh."""
    original = (folder / "auth.py").read_text(encoding="utf-8")
    investigator = Investigator()
    watcher, _ = make_watcher(engine, investigator)
    (folder / "auth.py").write_text("evil\n", encoding="utf-8")
    watcher.check_now()
    (folder / "auth.py").write_text(original, encoding="utf-8")
    watcher.check_now()
    (folder / "auth.py").write_text("evil\n", encoding="utf-8")
    watcher.check_now()
    assert len(investigator.reports) == 2


def test_failed_investigation_is_retried_only_on_check_now(engine: IntegrityEngine, folder: Path) -> None:
    """A failed investigation is reported and not retried on every timed check, but check_now retries it."""
    investigator = Investigator(error=RuntimeError("no API key"))
    watcher, events = make_watcher(engine, investigator)
    (folder / "auth.py").write_text("changed\n", encoding="utf-8")
    watcher._check(retry_failed=False, stop=watcher._stop)
    watcher._check(retry_failed=False, stop=watcher._stop)
    assert len(investigator.reports) == 1
    failed = events.of(WatcherEvent.INVESTIGATION_FAILED)
    assert failed == [{"root_hash": investigator.reports[0].root_hash, "error": "no API key"}]

    investigator.error = None
    watcher.check_now()
    assert len(investigator.reports) == 2
    assert len(events.of(WatcherEvent.INVESTIGATION_FINISHED)) == 1
    watcher.check_now()
    assert len(investigator.reports) == 2


def test_cancelled_investigation_is_not_counted(engine: IntegrityEngine, folder: Path) -> None:
    """An investigation cut short by stop() is neither finished nor failed, so it runs again later."""
    investigator = Investigator(error=AgentCancelled("stopped"))
    watcher, events = make_watcher(engine, investigator)
    (folder / "auth.py").write_text("changed\n", encoding="utf-8")
    watcher._check(retry_failed=False, stop=watcher._stop)
    watcher._check(retry_failed=False, stop=watcher._stop)
    assert len(investigator.reports) == 2
    assert events.of(WatcherEvent.INVESTIGATION_FAILED) == []
    assert events.of(WatcherEvent.INVESTIGATION_FINISHED) == []


# ------------------------------------------------------------- baseline problems


def test_tampered_baseline_is_a_critical_alert(engine: IntegrityEngine, folder: Path, tmp_path: Path) -> None:
    """A baseline whose signature fails raises one critical alert and stops investigations."""
    baseline = tmp_path / "data" / "baseline.json"
    document = json.loads(baseline.read_text(encoding="utf-8"))
    document["files"]["auth.py"] = "0" * 64
    baseline.write_text(json.dumps(document), encoding="utf-8")
    (folder / "auth.py").write_text("changed\n", encoding="utf-8")
    investigator = Investigator()
    watcher, events = make_watcher(engine, investigator)
    watcher.check_now()
    watcher.check_now()
    assert investigator.reports == []
    entries = alert_entries()
    assert len(entries) == 1 and entries[0]["severity"] == "critical"
    assert "signature" in entries[0]["summary"]
    assert len(events.of(WatcherEvent.BASELINE_TAMPERED)) == 1


def test_tamper_alert_is_raised_again_after_recovery(engine: IntegrityEngine, tmp_path: Path) -> None:
    """Once the baseline checks out again, a later tampering gets a new alert."""
    baseline = tmp_path / "data" / "baseline.json"
    good = baseline.read_text(encoding="utf-8")
    watcher, _ = make_watcher(engine, Investigator())
    baseline.write_text("{ not json", encoding="utf-8")
    watcher.check_now()
    baseline.write_text(good, encoding="utf-8")
    watcher.check_now()
    baseline.write_text("{ not json", encoding="utf-8")
    watcher.check_now()
    assert [entry["severity"] for entry in alert_entries()] == ["critical", "critical"]


def test_missing_baseline_is_reported_once(folder: Path, tmp_path: Path) -> None:
    """Without a baseline the watcher reports it once and investigates nothing."""
    engine = IntegrityEngine(watched_dir=folder, data_paths=config.DataPaths(tmp_path / "data"))
    investigator = Investigator()
    watcher, events = make_watcher(engine, investigator)
    watcher.check_now()
    watcher.check_now()
    assert len(events.of(WatcherEvent.BASELINE_MISSING)) == 1
    assert investigator.reports == [] and alert_entries() == []


def test_other_check_failures_are_reported(engine: IntegrityEngine, monkeypatch: pytest.MonkeyPatch) -> None:
    """A check that fails for another reason is reported and the watcher carries on."""

    def failing_check() -> ChangeReport:
        """Fail as a locked file would."""
        raise OSError("file is locked")

    monkeypatch.setattr(engine, "check", failing_check)
    watcher, events = make_watcher(engine, Investigator())
    watcher.check_now()
    assert events.of(WatcherEvent.CHECK_FAILED) == [{"error": "file is locked"}]


# ------------------------------------------------------------- start, stop, check now


def test_start_checks_in_the_background_and_stop_ends_it(engine: IntegrityEngine, folder: Path) -> None:
    """The loop checks on its own after start() and ends cleanly on stop()."""
    (folder / "auth.py").write_text("changed\n", encoding="utf-8")
    investigator = Investigator()
    watcher, events = make_watcher(engine, investigator, interval=0.05)
    watcher.start()
    try:
        assert watcher.running
        assert investigator.called.wait(WAIT_SECONDS)
    finally:
        watcher.stop()
    assert not watcher.running
    assert events.of(WatcherEvent.WATCHER_STARTED) == [{"interval": 0.05}]
    assert events.of(WatcherEvent.WATCHER_STOPPED) == [{}]
    assert len(investigator.reports) == 1


def test_start_twice_runs_one_loop(engine: IntegrityEngine) -> None:
    """Calling start() while running does not start a second loop."""
    watcher, events = make_watcher(engine, Investigator(), interval=60)
    watcher.start()
    watcher.start()
    watcher.stop()
    assert len(events.of(WatcherEvent.WATCHER_STARTED)) == 1
    watcher.stop()  # stopping again is harmless


def test_check_now_wakes_the_running_loop(engine: IntegrityEngine, folder: Path) -> None:
    """check_now() makes a running watcher check at once instead of waiting for the interval."""
    investigator = Investigator()
    watcher, _ = make_watcher(engine, investigator, interval=3600)
    first_check = threading.Event()
    original = watcher._check

    def checked(retry_failed: bool, stop: threading.Event) -> None:
        """Run the real check and signal that one happened."""
        original(retry_failed, stop)
        first_check.set()

    watcher._check = checked  # type: ignore[method-assign]
    watcher.start()
    try:
        assert first_check.wait(WAIT_SECONDS)
        (folder / "auth.py").write_text("changed\n", encoding="utf-8")
        watcher.check_now()
        assert investigator.called.wait(WAIT_SECONDS)
    finally:
        watcher.stop()


def test_stop_cancels_a_running_investigation(engine: IntegrityEngine, folder: Path) -> None:
    """stop() sets the cancel signal an investigation in progress is watching."""
    started = threading.Event()
    seen: list[bool] = []

    def slow_investigation(report: ChangeReport, cancel: threading.Event) -> Investigation:
        """Wait until cancelled, as the agent does between turns."""
        started.set()
        seen.append(cancel.wait(WAIT_SECONDS))
        raise AgentCancelled("stopped")

    (folder / "auth.py").write_text("changed\n", encoding="utf-8")
    watcher = Watcher(engine=engine, investigate=slow_investigation, interval=3600)
    watcher.start()
    assert started.wait(WAIT_SECONDS)
    watcher.stop()
    assert seen == [True] and not watcher.running


def test_interval_must_be_positive(engine: IntegrityEngine) -> None:
    """A check interval of zero or less is refused."""
    with pytest.raises(ValueError):
        Watcher(engine=engine, investigate=Investigator(), interval=0)


def test_default_interval_comes_from_config(engine: IntegrityEngine) -> None:
    """Without an interval the configured one is used."""
    assert Watcher(engine=engine, investigate=Investigator()).interval == config.CHECK_INTERVAL_SECONDS


# ------------------------------------------------------------- the real agent


def test_default_investigation_runs_the_agent(engine: IntegrityEngine, folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Without a stand-in, the watcher runs the agent with the changed files and the approval callback."""
    created: list[dict[str, Any]] = []

    class FakeAgent:
        """Records how the watcher builds and runs the agent."""

        def __init__(self, **options: Any) -> None:
            """Record the options."""
            created.append(options)

        async def investigate(self, changed: list[str], cancel: threading.Event) -> Investigation:
            """Record the changed files and return an empty verdict."""
            created[-1]["changed"] = changed
            created[-1]["cancel"] = cancel
            return Investigation("Nothing.", (), 1)

    def approve(name: str, arguments: dict[str, Any]) -> bool:
        """Deny everything."""
        return False

    monkeypatch.setattr(watcher_module, "Agent", FakeAgent)
    (folder / "auth.py").write_text("changed\n", encoding="utf-8")
    (folder / "new.py").write_text("new\n", encoding="utf-8")
    (folder / "main.py").unlink()
    events = Recorder()
    watcher = Watcher(engine=engine, approve=approve, on_event=events)
    watcher.check_now()
    assert len(created) == 1
    assert created[0]["approve"] is approve
    assert created[0]["changed"] == ["new.py", "auth.py", "main.py"]
    assert created[0]["cancel"] is watcher._stop  # stop() reaches the agent
    created[0]["on_event"]("tool_call", {"name": "scan_file"})
    assert ("tool_call", {"name": "scan_file"}) in events.events
    assert events.of(WatcherEvent.INVESTIGATION_FINISHED)[0]["result"] == {"summary": "Nothing.", "verdicts": [], "turns": 1}


def test_engine_events_are_passed_on(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The default engine's own events reach on_event."""
    monkeypatch.setattr(config, "WATCHED_DIR", folder)
    events = Recorder()
    watcher = Watcher(investigate=Investigator(), on_event=events)
    watcher.engine.create_baseline()
    watcher.check_now()
    assert events.of("check_complete")


# ------------------------------------------------------------- review fixes


def test_check_now_after_stop_still_investigates(engine: IntegrityEngine, folder: Path) -> None:
    """A stopped watcher's check_now() runs a real investigation, not one cancelled at once."""
    seen: list[bool] = []

    def investigation(report: ChangeReport, cancel: threading.Event) -> Investigation:
        """Record whether the investigation was already cancelled."""
        seen.append(cancel.is_set())
        return RESULT

    watcher = Watcher(engine=engine, investigate=investigation, interval=3600)
    watcher.start()
    watcher.stop()
    (folder / "auth.py").write_text("changed\n", encoding="utf-8")
    watcher.check_now()
    assert seen == [False]


def test_a_partly_handled_change_is_not_investigated_again(engine: IntegrityEngine, folder: Path) -> None:
    """After the agent fixes some files, the files it already judged do not start it again."""
    investigator = Investigator()
    watcher, _ = make_watcher(engine, investigator)
    original = (folder / "auth.py").read_text(encoding="utf-8")
    (folder / "auth.py").write_text("evil\n", encoding="utf-8")
    (folder / "main.py").write_text("unclear\n", encoding="utf-8")
    watcher.check_now()
    (folder / "auth.py").write_text(original, encoding="utf-8")  # the agent restored auth.py
    watcher.check_now()
    assert len(investigator.reports) == 1
    (folder / "new.py").write_text("another change\n", encoding="utf-8")
    watcher.check_now()
    assert len(investigator.reports) == 2


def test_stop_that_times_out_keeps_the_loop_counted(
    engine: IntegrityEngine, folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the loop is still busy when stop() gives up, start() does not launch a second loop."""
    release = threading.Event()
    started = threading.Event()

    def stuck(report: ChangeReport, cancel: threading.Event) -> Investigation:
        """Block, as an open approval dialog would, until the test releases it."""
        started.set()
        release.wait(WAIT_SECONDS)
        return RESULT

    monkeypatch.setattr(watcher_module, "STOP_TIMEOUT_SECONDS", 0.1)
    (folder / "auth.py").write_text("changed\n", encoding="utf-8")
    events = Recorder()
    watcher = Watcher(engine=engine, investigate=stuck, interval=3600, on_event=events)
    watcher.start()
    assert started.wait(WAIT_SECONDS)
    watcher.stop()
    assert watcher.running
    watcher.start()
    assert len(events.of(WatcherEvent.WATCHER_STARTED)) == 1
    release.set()
    watcher.stop()
    assert not watcher.running


def test_check_now_retries_a_failed_investigation_while_running(engine: IntegrityEngine, folder: Path) -> None:
    """On a running watcher, check_now() tries a change again whose investigation failed."""
    investigator = Investigator(error=RuntimeError("API down"))
    watcher, events = make_watcher(engine, investigator, interval=3600)
    (folder / "auth.py").write_text("changed\n", encoding="utf-8")
    watcher.start()
    try:
        assert investigator.called.wait(WAIT_SECONDS)
        investigator.called.clear()
        investigator.error = None
        watcher.check_now()
        assert investigator.called.wait(WAIT_SECONDS)
    finally:
        watcher.stop()
    assert len(events.of(WatcherEvent.INVESTIGATION_FAILED)) == 1
    assert len(events.of(WatcherEvent.INVESTIGATION_FINISHED)) == 1


def test_each_start_gets_its_own_stop_signal(engine: IntegrityEngine) -> None:
    """Restarting after stop() leaves the old loop's stop signal set and gives the new loop a clear one."""
    watcher, _ = make_watcher(engine, Investigator(), interval=3600)
    watcher.start()
    first = watcher._stop
    watcher.stop()
    watcher.start()
    try:
        assert first.is_set()
        assert watcher._stop is not first and not watcher._stop.is_set()
        assert watcher.running
    finally:
        watcher.stop()


def test_a_failing_event_callback_does_not_break_a_check(engine: IntegrityEngine, folder: Path) -> None:
    """Errors raised by on_event are ignored, so the investigation still runs."""

    def broken(event_type: str, data: dict[str, Any]) -> None:
        """Fail as a closed window might."""
        raise RuntimeError("window closed")

    investigator = Investigator()
    watcher = Watcher(engine=engine, investigate=investigator, on_event=broken)
    (folder / "auth.py").write_text("changed\n", encoding="utf-8")
    watcher.check_now()
    assert investigator.called.is_set()


def test_the_loop_announces_each_wait(engine: IntegrityEngine) -> None:
    """After each check the loop says how long it will wait, so a countdown can be shown."""
    watcher, events = make_watcher(engine, Investigator(), interval=3600)
    watcher.start()
    try:
        wait_until_waiting(events)
    finally:
        watcher.stop()
    assert events.of(WatcherEvent.WAITING)[0] == {"seconds": 3600}


def wait_until_waiting(events: Recorder) -> None:
    """Wait for the first waiting event."""
    for _ in range(int(WAIT_SECONDS / 0.01)):
        if events.of(WatcherEvent.WAITING):
            return
        threading.Event().wait(0.01)
    raise AssertionError("the loop never announced a wait")
