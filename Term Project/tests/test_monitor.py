"""Tests for monitor.py: the dashboard's state, the pipeline steps and the user's actions.

The real engine and watcher run on temporary folders. A scripted stand-in
for the agent sends the events a real investigation would, so no test talks
to the API.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import config
import monitor as monitor_module
from agent import AgentEvent, FileVerdict, Investigation
from integrity import ChangeReport, Event, IntegrityEngine, IntegrityError
from keycheck import KeyCheck
from monitor import Area, FileStatus, Monitor, Stage
from watcher import WatcherEvent

SAMPLE = {"auth.py": "def login():\n    return True\n", "main.py": "print('hi')\n", "utils.py": "X = 1\n"}
WAIT_SECONDS = 10


def wait_until(condition: Callable[[], bool], seconds: float = WAIT_SECONDS) -> None:
    """Wait for a condition to hold, failing the test if it never does."""
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting")
        time.sleep(0.01)


class ScriptedAgent:
    """Stands in for the Claude agent: sends an investigation's events and returns verdicts."""

    def __init__(self, verdicts: dict[str, tuple[str, str]] | None = None, tool: str = "check_indicators") -> None:
        """Set the verdict and action to give each path, and the tool to call."""
        self.verdicts = verdicts or {}
        self.tool = tool
        self.monitor: Monitor | None = None
        self.reports: list[ChangeReport] = []

    def __call__(self, report: ChangeReport, cancel: threading.Event) -> Investigation:
        """Send the events of a short investigation."""
        assert self.monitor is not None
        self.reports.append(report)
        send = self.monitor.handle_event
        changed = [*report.added, *report.modified, *report.deleted]
        send(AgentEvent.AGENT_STARTED, {"model": config.AGENT_MODEL, "changed_paths": changed, "tools": []})
        send(AgentEvent.THINKING, {"text": "Looking at "})
        send(AgentEvent.THINKING, {"text": "the change."})
        send(AgentEvent.TOOL_CALL, {"id": "t1", "name": self.tool, "input": {"path": changed[0]}})
        send(AgentEvent.TOOL_RESULT, {"id": "t1", "name": self.tool, "is_error": False, "denied": False, "content": "{}"})
        verdicts = []
        for path in changed:
            verdict, action = self.verdicts.get(path, ("benign", "approve"))
            item = FileVerdict(path, verdict, 0.9, ("seen",), action)
            verdicts.append(item)
            send(AgentEvent.VERDICT, item.to_dict())
        send(AgentEvent.DONE, {"ok": True, "turns": 2, "summary": "Checked."})
        return Investigation(summary="Checked.", verdicts=tuple(verdicts), turns=2)


class StageRecorder:
    """A sleep stand-in that records the pipeline step at every demo pause."""

    def __init__(self) -> None:
        """Start with nothing recorded."""
        self.monitor: Monitor | None = None
        self.stages: list[Stage] = []
        self.rows: list[int] = []
        self.pauses: list[float] = []

    def __call__(self, seconds: float) -> None:
        """Record the step and the number of table rows instead of sleeping."""
        assert self.monitor is not None
        self.stages.append(self.monitor.stage)
        self.rows.append(len(self.monitor.files))
        self.pauses.append(seconds)


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    """A watched folder holding the sample app."""
    root = tmp_path / "watched"
    root.mkdir()
    for name, text in SAMPLE.items():
        (root / name).write_text(text, encoding="utf-8")
    return root


@pytest.fixture
def data_paths(tmp_path: Path) -> config.DataPaths:
    """A temporary data folder."""
    return config.DataPaths(tmp_path / "data")


def no_sleep(seconds: float) -> None:
    """Skip a pause, so tests do not wait for the baseline's row-by-row pacing."""


def make_monitor(
    folder: Path, data_paths: config.DataPaths, agent: ScriptedAgent | None = None, **options: Any
) -> Monitor:
    """A monitor on the temporary folders, with the scripted agent wired in; pauses are skipped."""
    options.setdefault("sleep", no_sleep)
    agent = agent or ScriptedAgent()
    result = Monitor(folder, data_paths, investigate=agent, **options)
    agent.monitor = result
    return result


def idle(monitor: Monitor) -> None:
    """Wait until the monitor's current action has finished."""
    wait_until(_is_idle(monitor))


def _is_idle(monitor: Monitor) -> Callable[[], bool]:
    """Return a check that the monitor has no action running."""

    def check() -> bool:
        """True when no action runs."""
        return monitor.busy is None

    return check


def baselined(folder: Path, data_paths: config.DataPaths, agent: ScriptedAgent | None = None, **options: Any) -> Monitor:
    """A monitor whose baseline has just been built."""
    result = make_monitor(folder, data_paths, agent, **options)
    assert result.build_baseline()
    idle(result)
    return result


def check(monitor: Monitor) -> None:
    """Run one check (with the watcher stopped) and wait for it."""
    assert monitor.check_now()
    idle(monitor)


def log_text(monitor: Monitor) -> str:
    """All log lines joined."""
    return "\n".join(entry.text for entry in monitor.log_since(0))


# ------------------------------------------------------------- baseline


def test_without_a_baseline_a_banner_says_so(folder: Path, data_paths: config.DataPaths) -> None:
    """A fresh monitor asks for a baseline and shows no rows."""
    monitor = make_monitor(folder, data_paths)
    assert monitor.banner is not None and "Build baseline" in monitor.banner[1]
    assert monitor.file_rows() == []


def test_baseline_rows_appear_one_at_a_time(folder: Path, data_paths: config.DataPaths) -> None:
    """While the baseline is built, each hashed file adds its row (seen at every demo pause)."""
    recorder = StageRecorder()
    monitor = make_monitor(folder, data_paths, sleep=recorder)
    recorder.monitor = monitor
    monitor.set_demo(True)
    monitor.build_baseline()
    idle(monitor)
    per_file = monitor_module.DEMO_DELAYS[Event.FILE_HASHED]
    hashed_rows = [rows for pause, rows in zip(recorder.pauses, recorder.rows) if pause == per_file]
    assert hashed_rows == [1, 2, 3]
    rows = monitor.file_rows()
    assert [row.status for row in rows] == [FileStatus.TRUSTED] * 3
    assert all(row.safe == row.current and len(row.safe) == 64 for row in rows)
    assert monitor.safe_root == monitor.current_root and monitor.banner is None
    assert monitor.stage == Stage.WATCHING
    assert "Baseline signed: 3 files" in log_text(monitor)


def test_a_restarted_monitor_shows_the_saved_baseline(folder: Path, data_paths: config.DataPaths) -> None:
    """On start the table lists the baseline's files as not yet checked."""
    first = baselined(folder, data_paths)
    second = make_monitor(folder, data_paths)
    assert second.safe_root == first.safe_root
    assert {row.path: row.status for row in second.file_rows()} == dict.fromkeys(SAMPLE, FileStatus.UNCHECKED)


# ------------------------------------------------------------- pipeline


def test_every_pipeline_step_is_shown_in_order(folder: Path, data_paths: config.DataPaths) -> None:
    """A change walks the bar from Change detected to Waiting on you."""
    recorder = StageRecorder()
    agent = ScriptedAgent({"auth.py": ("malicious", "restore")})
    monitor = make_monitor(folder, data_paths, agent, sleep=recorder)
    recorder.monitor = monitor
    monitor.build_baseline()
    idle(monitor)
    monitor.set_demo(True)
    recorder.stages.clear()
    (folder / "auth.py").write_text("import os\nos.system('x')\n", encoding="utf-8")
    check(monitor)
    seen = [stage for index, stage in enumerate(recorder.stages) if index == 0 or recorder.stages[index - 1] != stage]
    assert seen == [
        Stage.CHANGE_DETECTED,
        Stage.HASHING,
        Stage.COMPARING,
        Stage.AGENT_AWAKE,
        Stage.ENRICHMENT,
        Stage.VERDICT,
    ]
    assert monitor.stage == Stage.WAITING_ON_YOU


def test_a_clean_check_shows_watching(folder: Path, data_paths: config.DataPaths) -> None:
    """With nothing changed the bar rests on Watching and the table says unchanged."""
    monitor = baselined(folder, data_paths)
    check(monitor)
    assert monitor.stage == Stage.WATCHING
    assert {row.status for row in monitor.file_rows()} == {FileStatus.UNCHANGED}


def test_changes_fill_the_table_and_the_root_hashes(folder: Path, data_paths: config.DataPaths) -> None:
    """Modified, added and deleted files get their status, hashes and differing root hash."""
    monitor = baselined(folder, data_paths)
    (folder / "auth.py").write_text("changed\n", encoding="utf-8")
    (folder / "new.py").write_text("new\n", encoding="utf-8")
    (folder / "main.py").unlink()
    check(monitor)
    rows = {row.path: row for row in monitor.file_rows()}
    assert rows["auth.py"].status == FileStatus.MODIFIED and rows["auth.py"].safe != rows["auth.py"].current
    assert rows["new.py"].status == FileStatus.ADDED and rows["new.py"].safe == ""
    assert rows["main.py"].status == FileStatus.DELETED and rows["main.py"].current == ""
    assert rows["utils.py"].status == FileStatus.UNCHANGED
    assert monitor.safe_root != monitor.current_root
    assert "1 added, 1 modified, 1 deleted" in log_text(monitor)


def test_agent_panel_streams_thinking_and_tool_cards(folder: Path, data_paths: config.DataPaths) -> None:
    """Streamed thinking joins into one piece; each tool call gets its own card with its result."""
    monitor = baselined(folder, data_paths)
    (folder / "auth.py").write_text("changed\n", encoding="utf-8")
    check(monitor)
    segments = monitor.agent_segments()
    assert [segment.kind for segment in segments] == ["thinking", "tool"]
    assert segments[0].text == "Looking at the change."
    assert segments[1].name == "check_indicators" and segments[1].status == "ok" and segments[1].result == "{}"
    assert segments[1].input == {"path": "auth.py"}


def test_long_tool_results_are_cut_for_display(folder: Path, data_paths: config.DataPaths) -> None:
    """A huge tool result is shortened in its card."""
    monitor = make_monitor(folder, data_paths)
    monitor.handle_event(AgentEvent.TOOL_CALL, {"id": "a", "name": "read_file", "input": {}})
    big = "x" * (monitor_module.MAX_SHOWN_RESULT_CHARS + 50)
    monitor.handle_event(AgentEvent.TOOL_RESULT, {"id": "a", "name": "read_file", "is_error": False, "denied": False, "content": big})
    result = monitor.agent_segments()[0].result
    assert result.startswith("x" * monitor_module.MAX_SHOWN_RESULT_CHARS) and "50 more characters" in result


def test_failed_investigation_is_logged_and_the_bar_rests(folder: Path, data_paths: config.DataPaths) -> None:
    """An agent error is logged as an error and the bar goes back to Watching."""
    monitor = make_monitor(folder, data_paths)
    monitor.handle_event(WatcherEvent.INVESTIGATION_FAILED, {"root_hash": "r", "error": "API down"})
    assert monitor.stage == Stage.WATCHING
    assert monitor.log_since(0)[-1].level == "error" and "API down" in monitor.log_since(0)[-1].text


def test_a_tampered_baseline_shows_a_critical_banner(folder: Path, data_paths: config.DataPaths) -> None:
    """A failed signature turns the banner red and is logged as critical."""
    monitor = baselined(folder, data_paths)
    document = json.loads(data_paths.baseline.read_text(encoding="utf-8"))
    document["files"]["auth.py"] = "0" * 64
    data_paths.baseline.write_text(json.dumps(document), encoding="utf-8")
    check(monitor)
    assert monitor.banner is not None and monitor.banner[0] == "critical"
    assert any(entry.level == "critical" for entry in monitor.log_since(0))


def test_countdown_follows_the_watchers_wait(folder: Path, data_paths: config.DataPaths, monkeypatch: pytest.MonkeyPatch) -> None:
    """The seconds to the next check count down from the watcher's interval."""
    now = [1000.0]

    def clock() -> float:
        """The fake time."""
        return now[0]

    monitor = make_monitor(folder, data_paths, clock=clock)
    monkeypatch.setattr(type(monitor.watcher), "running", property(_always_running))
    monitor.handle_event(WatcherEvent.WAITING, {"seconds": 5})
    assert monitor.seconds_to_next_check() == 5
    now[0] += 3
    assert monitor.seconds_to_next_check() == 2


def _always_running(watcher: Any) -> bool:
    """Pretend the watcher's loop runs."""
    return True


def test_start_and_stop_run_the_watcher(folder: Path, data_paths: config.DataPaths) -> None:
    """Start begins background checks with a countdown; Stop ends them."""
    monitor = baselined(folder, data_paths)
    monitor.start()
    try:
        wait_until(_has_countdown(monitor))
        assert monitor.running
    finally:
        monitor.stop()
        idle(monitor)
    assert not monitor.running and monitor.seconds_to_next_check() is None
    assert "Stopped watching" in log_text(monitor)


def _has_countdown(monitor: Monitor) -> Callable[[], bool]:
    """Return a check that a countdown is running."""

    def check_countdown() -> bool:
        """True once the next check is scheduled."""
        return monitor.seconds_to_next_check() is not None

    return check_countdown


def test_only_one_action_runs_at_a_time(folder: Path, data_paths: config.DataPaths) -> None:
    """A second action while one runs is refused and logged."""
    monitor = make_monitor(folder, data_paths)
    monitor.busy = "Something"
    assert not monitor.check_now()
    assert "Still busy with: Something" in log_text(monitor)


def test_revisions_tell_the_page_what_changed(folder: Path, data_paths: config.DataPaths) -> None:
    """Each area's revision moves only when that area changes."""
    monitor = make_monitor(folder, data_paths)
    before = {area: monitor.revision(area) for area in Area}
    monitor.handle_event(AgentEvent.THINKING, {"text": "hmm"})
    after = {area: monitor.revision(area) for area in Area}
    assert after[Area.AGENT] == before[Area.AGENT] + 1
    assert after[Area.FILES] == before[Area.FILES] and after[Area.LOG] == before[Area.LOG]


def test_events_outside_the_dashboard_are_ignored(folder: Path, data_paths: config.DataPaths) -> None:
    """Unknown event types change nothing."""
    monitor = make_monitor(folder, data_paths)
    before = {area: monitor.revision(area) for area in Area}
    monitor.handle_event("something_new", {})
    assert {area: monitor.revision(area) for area in Area} == before


# --------------------------------------------------------------- verdicts


def test_restore_puts_the_file_back(folder: Path, data_paths: config.DataPaths) -> None:
    """Restore from a verdict card puts the baseline content back and closes the card."""
    monitor = baselined(folder, data_paths, ScriptedAgent({"auth.py": ("malicious", "restore")}))
    (folder / "auth.py").write_text("evil\n", encoding="utf-8")
    check(monitor)
    assert monitor.verdict_cards()[0].handled is None and monitor.stage == Stage.WAITING_ON_YOU
    assert monitor.restore("auth.py")
    idle(monitor)
    assert (folder / "auth.py").read_text(encoding="utf-8") == SAMPLE["auth.py"]
    assert monitor.verdict_cards()[0].handled == "restored"
    assert monitor.stage == Stage.WATCHING
    assert monitor.file_status("auth.py") == FileStatus.UNCHANGED


def test_quarantine_moves_the_added_file_out(folder: Path, data_paths: config.DataPaths) -> None:
    """Quarantine takes an added file out of the watched folder."""
    monitor = baselined(folder, data_paths, ScriptedAgent({"evil.py": ("malicious", "quarantine")}))
    (folder / "evil.py").write_text("bad\n", encoding="utf-8")
    check(monitor)
    monitor.quarantine("evil.py")
    idle(monitor)
    assert not (folder / "evil.py").exists()
    assert monitor.verdict_cards()[0].handled == "quarantined"
    assert "Quarantined evil.py" in log_text(monitor)


def test_approve_trusts_the_investigated_change(folder: Path, data_paths: config.DataPaths) -> None:
    """Approve accepts the change the agent looked at into the baseline."""
    monitor = baselined(folder, data_paths)
    (folder / "utils.py").write_text("X = 2\n", encoding="utf-8")
    check(monitor)
    old_root = monitor.safe_root
    monitor.approve("utils.py")
    idle(monitor)
    assert monitor.safe_root != old_root and monitor.safe_root == monitor.current_root
    assert monitor.verdict_cards()[0].handled == "approved"
    assert monitor.file_status("utils.py") == FileStatus.UNCHANGED


def test_approve_refuses_a_file_changed_after_the_verdict(folder: Path, data_paths: config.DataPaths) -> None:
    """A file edited again after the agent looked cannot be approved from the old verdict."""
    monitor = baselined(folder, data_paths)
    (folder / "utils.py").write_text("X = 2\n", encoding="utf-8")
    check(monitor)
    (folder / "utils.py").write_text("X = 3  # sneaky\n", encoding="utf-8")
    monitor.approve("utils.py")
    idle(monitor)
    assert "Approving utils.py failed" in log_text(monitor)
    assert monitor.verdict_cards()[0].handled is None


def test_approve_without_an_investigation_is_refused(folder: Path, data_paths: config.DataPaths) -> None:
    """Nothing is approved before the agent has given a verdict."""
    monitor = baselined(folder, data_paths)
    monitor.approve("utils.py")
    idle(monitor)
    assert "has no current verdict to approve" in log_text(monitor)


def test_verdicts_resolve_when_the_folder_is_clean_again(folder: Path, data_paths: config.DataPaths) -> None:
    """If the change disappears by itself, its card is marked resolved and nothing waits on you."""
    monitor = baselined(folder, data_paths)
    (folder / "utils.py").write_text("X = 2\n", encoding="utf-8")
    check(monitor)
    (folder / "utils.py").write_text(SAMPLE["utils.py"], encoding="utf-8")
    check(monitor)
    assert monitor.verdict_cards()[0].handled == "resolved"
    assert monitor.stage == Stage.WATCHING


def test_verdict_cards_put_the_worst_first(folder: Path, data_paths: config.DataPaths) -> None:
    """Malicious verdicts are listed before suspicious and benign ones."""
    monitor = make_monitor(folder, data_paths)
    for path, verdict in (("a.py", "benign"), ("b.py", "malicious"), ("c.py", "suspicious")):
        monitor.handle_event(
            AgentEvent.VERDICT,
            {"path": path, "verdict": verdict, "confidence": 0.5, "reasons": [], "recommended_action": "manual_review"},
        )
    assert [card.path for card in monitor.verdict_cards()] == ["b.py", "c.py", "a.py"]


# --------------------------------------------------------------- approvals


def test_agent_requests_wait_for_your_answer(folder: Path, data_paths: config.DataPaths) -> None:
    """The approval callback blocks until Allow is clicked, and shows Waiting on you meanwhile."""
    monitor = make_monitor(folder, data_paths)
    answers: list[bool] = []
    thread = threading.Thread(target=_ask, args=(monitor, answers))
    thread.start()
    wait_until(_has_request(monitor))
    request = monitor.pending_approvals()[0]
    assert request.name == "restore_file" and request.arguments == {"path": "auth.py"}
    assert monitor.stage == Stage.WAITING_ON_YOU
    monitor.answer_approval(request.id, True)
    thread.join(WAIT_SECONDS)
    assert answers == [True] and monitor.pending_approvals() == []
    assert "You allowed restore_file(path='auth.py')" in log_text(monitor)


def test_stopping_denies_waiting_requests(folder: Path, data_paths: config.DataPaths) -> None:
    """Stop refuses whatever the agent was waiting on, so it can finish."""
    monitor = make_monitor(folder, data_paths)
    answers: list[bool] = []
    thread = threading.Thread(target=_ask, args=(monitor, answers))
    thread.start()
    wait_until(_has_request(monitor))
    monitor.stop()
    thread.join(WAIT_SECONDS)
    idle(monitor)
    assert answers == [False]


def _ask(monitor: Monitor, answers: list[bool]) -> None:
    """Ask for approval as the agent would, recording the answer."""
    answers.append(monitor.ask_approval("restore_file", {"path": "auth.py"}))


def _has_request(monitor: Monitor) -> Callable[[], bool]:
    """Return a check that a request is waiting."""

    def check_request() -> bool:
        """True once a request waits."""
        return bool(monitor.pending_approvals())

    return check_request


# --------------------------------------------------------------- settings


def test_saved_keys_are_shown_masked(folder: Path, data_paths: config.DataPaths) -> None:
    """Keys are saved to secrets.json and only ever shown masked; blank fields keep the saved key."""
    monitor = make_monitor(folder, data_paths)
    key = "sk-ant-api03-" + "q" * 30 + "WXYZ"
    saved = monitor.save_keys({config.ANTHROPIC_KEY_NAME: f"  {key} ", config.VIRUSTOTAL_KEY_NAME: ""})
    assert saved == ["Anthropic API key"]
    assert config.load_secrets(data_paths.secrets)[config.ANTHROPIC_KEY_NAME] == key
    masks = monitor.saved_key_masks()
    assert masks[config.ANTHROPIC_KEY_NAME] == "sk-ant-...WXYZ" and masks[config.VIRUSTOTAL_KEY_NAME] == ""
    assert len(masks[config.HMAC_KEY_NAME]) < 20  # the signing key, created with the engine, is masked too
    assert key not in log_text(monitor)
    monitor.save_keys({config.ANTHROPIC_KEY_NAME: ""})
    assert config.load_secrets(data_paths.secrets)[config.ANTHROPIC_KEY_NAME] == key


def test_save_keys_never_changes_the_signing_key(folder: Path, data_paths: config.DataPaths) -> None:
    """The signing key only changes through save_signing_key, which re-signs the baseline."""
    monitor = make_monitor(folder, data_paths)
    old = config.load_secrets(data_paths.secrets)[config.HMAC_KEY_NAME]
    monitor.save_keys({config.HMAC_KEY_NAME: "ab" * 32})
    assert config.load_secrets(data_paths.secrets)[config.HMAC_KEY_NAME] == old


def test_a_new_signing_key_keeps_the_baseline_valid(folder: Path, data_paths: config.DataPaths) -> None:
    """Saving a generated signing key re-signs the baseline, so the next check finds no tampering."""
    monitor = baselined(folder, data_paths)
    monitor.save_signing_key("AB" * 32)
    assert config.load_secrets(data_paths.secrets)[config.HMAC_KEY_NAME] == "ab" * 32
    check(monitor)
    assert monitor.banner is None and monitor.stage == Stage.WATCHING
    assert make_monitor(folder, data_paths).banner is None


def test_testing_the_signing_key(folder: Path, data_paths: config.DataPaths) -> None:
    """The saved key is checked against the baseline; a typed key only for its format."""
    monitor = make_monitor(folder, data_paths)
    assert "no baseline" in monitor.test_key(config.HMAC_KEY_NAME).message
    monitor.build_baseline()
    idle(monitor)
    result = monitor.test_key(config.HMAC_KEY_NAME)
    assert result.ok and "baseline of 3 files verifies" in result.message
    assert not monitor.test_key(config.HMAC_KEY_NAME, "xyz").ok
    assert "Not saved yet" in monitor.test_key(config.HMAC_KEY_NAME, "cd" * 32).message


@pytest.mark.parametrize(
    ("name", "function"),
    [
        (config.VIRUSTOTAL_KEY_NAME, "check_virustotal"),
        (config.ABUSEIPDB_KEY_NAME, "check_abuseipdb"),
        (config.URLHAUS_KEY_NAME, "check_urlhaus"),
    ],
)
def test_test_key_uses_the_typed_key_else_the_saved_one(
    folder: Path, data_paths: config.DataPaths, monkeypatch: pytest.MonkeyPatch, name: str, function: str
) -> None:
    """Each service's Test button sends the typed key, or the saved key when the field is empty."""
    seen: list[str] = []

    def fake_check(key: str) -> KeyCheck:
        """Record the key that would be tested."""
        seen.append(key)
        return KeyCheck(True, "fine")

    monkeypatch.setattr(monitor_module.keycheck, function, fake_check)
    monitor = make_monitor(folder, data_paths)
    monitor.save_keys({name: "saved-key"})
    assert monitor.test_key(name, " typed-key ").ok
    monitor.test_key(name)
    assert seen == ["typed-key", "saved-key"]


def test_anthropic_test_uses_the_chosen_model(
    folder: Path, data_paths: config.DataPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Anthropic test looks up the model picked in the settings."""
    seen: list[tuple[str, str]] = []

    def fake_check(key: str, model: str) -> KeyCheck:
        """Record what would be tested."""
        seen.append((key, model))
        return KeyCheck(True, "fine")

    monkeypatch.setattr(monitor_module.keycheck, "check_anthropic", fake_check)
    monitor = make_monitor(folder, data_paths)
    monitor.set_model("claude-opus-5-5")
    monitor.test_key(config.ANTHROPIC_KEY_NAME)
    assert seen == [("", "claude-opus-5-5")]
    assert monitor.model() == "claude-opus-5-5"


def test_interval_and_demo_settings_are_saved_and_applied(folder: Path, data_paths: config.DataPaths) -> None:
    """The interval changes the watcher at once and survives a restart; so does demo speed."""
    monitor = make_monitor(folder, data_paths)
    monitor.set_interval(12)
    monitor.set_demo(True)
    assert monitor.watcher.interval == 12
    again = make_monitor(folder, data_paths)
    assert again.interval == 12 and again.demo is True
    with pytest.raises(config.ConfigError):
        monitor.set_interval(0)


def test_demo_speed_pauses_only_when_on(folder: Path, data_paths: config.DataPaths) -> None:
    """Events are held back in demo mode only."""
    pauses: list[float] = []
    monitor = make_monitor(folder, data_paths, sleep=pauses.append)
    monitor.handle_event(Event.SCAN_FINISHED, {"hashed": 0, "unreadable": 0, "reused": 3})
    assert pauses == []
    monitor.set_demo(True)
    monitor.handle_event(Event.SCAN_FINISHED, {"hashed": 0, "unreadable": 0, "reused": 3})
    assert pauses == [monitor_module.DEMO_DELAYS[Event.SCAN_FINISHED]]


def test_unusable_settings_fall_back_to_defaults(folder: Path, data_paths: config.DataPaths) -> None:
    """A broken settings.json does not stop the monitor; the defaults are used and it is logged."""
    data_paths.root.mkdir(parents=True)
    data_paths.settings.write_text("{ broken", encoding="utf-8")
    monitor = make_monitor(folder, data_paths)
    assert monitor.interval == config.CHECK_INTERVAL_SECONDS and monitor.demo is False
    assert "Using the default setting" in log_text(monitor)


# ------------------------------------------------------- review follow-ups


def test_baseline_rows_are_paced_even_without_demo_speed(folder: Path, data_paths: config.DataPaths) -> None:
    """Building a baseline pauses briefly after each file, so its row can be seen arriving."""
    pauses: list[float] = []
    monitor = make_monitor(folder, data_paths, sleep=pauses.append)
    monitor.build_baseline()
    idle(monitor)
    assert pauses == [monitor_module.BASELINE_ROW_SECONDS] * len(SAMPLE)


def test_a_routine_check_leaves_the_bar_on_waiting_on_you(folder: Path, data_paths: config.DataPaths) -> None:
    """Checking an already investigated change again neither moves the bar nor pauses."""
    recorder = StageRecorder()
    monitor = make_monitor(folder, data_paths, ScriptedAgent({"auth.py": ("malicious", "restore")}), sleep=recorder)
    recorder.monitor = monitor
    monitor.build_baseline()
    idle(monitor)
    (folder / "auth.py").write_text("import os\nos.system('x')\n", encoding="utf-8")
    check(monitor)
    assert monitor.stage == Stage.WAITING_ON_YOU
    monitor.set_demo(True)
    recorder.stages.clear()
    check(monitor)
    assert recorder.stages == []  # no demo pauses: nothing new happened
    assert monitor.stage == Stage.WAITING_ON_YOU
    assert monitor.file_status("auth.py") == FileStatus.MODIFIED


def test_a_baseline_approved_elsewhere_updates_the_safe_hashes(folder: Path, data_paths: config.DataPaths) -> None:
    """When the agent's approve tool signs a new baseline, the table's safe column follows it."""
    monitor = baselined(folder, data_paths)
    (folder / "utils.py").write_text("X = 2\n", encoding="utf-8")
    other = IntegrityEngine(folder, data_paths)
    other.approve(other.check(), ["utils.py"])
    check(monitor)
    row = monitor.file_row("utils.py")
    assert row is not None and row.status == FileStatus.UNCHANGED and row.safe == row.current
    assert monitor.safe_root == monitor.current_root


def test_each_verdict_card_keeps_the_report_it_was_given_on(folder: Path, data_paths: config.DataPaths) -> None:
    """A card is approved against its own report and is superseded once the file changes again."""
    monitor = baselined(folder, data_paths)
    (folder / "utils.py").write_text("X = 2\n", encoding="utf-8")
    check(monitor)
    card = monitor.verdict_cards()[0]
    assert card.report is not None and card.report.modified == ("utils.py",)
    monitor.handle_event(WatcherEvent.CHANGES_DETECTED, {**card.report.to_dict(), "current_hashes": {"utils.py": "f" * 64}})
    assert monitor.verdict_cards()[0].handled == "superseded"


def test_stopping_refuses_new_requests_at_once(folder: Path, data_paths: config.DataPaths) -> None:
    """After Stop, the agent's next request is refused without waiting for the user."""
    monitor = make_monitor(folder, data_paths)
    monitor.stop()
    idle(monitor)
    assert monitor.ask_approval("restore_file", {"path": "auth.py"}) is False
    assert monitor.pending_approvals() == []
    monitor.start()
    assert monitor._stopping is False
    monitor.shutdown()


def test_stop_is_refused_while_an_action_runs(folder: Path, data_paths: config.DataPaths) -> None:
    """Stop does not deny the agent's requests out from under another running action."""
    monitor = make_monitor(folder, data_paths)
    monitor.busy = "Checking"
    assert monitor.stop() is False
    assert monitor._stopping is False


def test_an_unanswered_request_is_denied_after_a_while(
    folder: Path, data_paths: config.DataPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A request nobody answers is denied, so the agent is not stuck forever."""
    monkeypatch.setattr(monitor_module, "APPROVAL_TIMEOUT_SECONDS", 0.05)
    monitor = make_monitor(folder, data_paths)
    assert monitor.ask_approval("restore_file", {"path": "auth.py"}) is False
    assert monitor.pending_approvals() == []
    assert "No answer in 0.05 seconds: denied restore_file" in log_text(monitor)


def test_a_failed_baseline_build_keeps_the_old_rows(
    folder: Path, data_paths: config.DataPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If building fails, the table goes back to what it showed before."""
    monitor = baselined(folder, data_paths)
    before = monitor.file_rows()

    def fail() -> None:
        """Fail as a full disk would."""
        raise OSError("disk full")

    monkeypatch.setattr(monitor.engine, "create_baseline", fail)
    monitor.build_baseline()
    idle(monitor)
    assert monitor.file_rows() == before
    assert "Building baseline failed: disk full" in log_text(monitor)


def test_a_new_interval_wakes_the_watcher(folder: Path, data_paths: config.DataPaths) -> None:
    """Changing the interval ends the current wait, so the new one counts from now."""
    monitor = baselined(folder, data_paths)
    monitor.set_interval(config.MAX_CHECK_INTERVAL_SECONDS)
    monitor.start()
    wait_until(_is_waiting(monitor))
    first = monitor.next_check_at
    monitor.set_interval(2)
    wait_until(_next_check_moved(monitor, first))
    remaining = monitor.seconds_to_next_check()
    assert remaining is not None and remaining <= 2
    monitor.shutdown()


def _is_waiting(monitor: Monitor) -> Callable[[], bool]:
    """Return a check that the watcher is waiting for its next check."""

    def check_waiting() -> bool:
        """True once a next check is scheduled."""
        return monitor.next_check_at is not None

    return check_waiting


def _next_check_moved(monitor: Monitor, first: float | None) -> Callable[[], bool]:
    """Return a check that the next check time changed."""

    def check_moved() -> bool:
        """True once the scheduled time differs from first."""
        return monitor.next_check_at not in (None, first)

    return check_moved


def test_the_signing_key_cannot_change_while_the_agent_waits(folder: Path, data_paths: config.DataPaths) -> None:
    """A pending request means the agent is using the baseline, so the key stays."""
    monitor = baselined(folder, data_paths)
    answers: list[bool] = []
    thread = threading.Thread(target=_ask, args=(monitor, answers))
    thread.start()
    wait_until(_has_request(monitor))
    with pytest.raises(IntegrityError, match="cannot change"):
        monitor.save_signing_key("ab" * 32)
    monitor.deny_all_approvals()
    thread.join(WAIT_SECONDS)
    monitor.save_signing_key("ab" * 32)
    assert config.load_secrets(data_paths.secrets)[config.HMAC_KEY_NAME] == "ab" * 32


def test_log_lines_cannot_be_split(folder: Path, data_paths: config.DataPaths) -> None:
    """Text with line breaks, as from a file name or the agent, stays on one log line."""
    monitor = make_monitor(folder, data_paths)
    monitor.handle_event(AgentEvent.DONE, {"ok": False, "error": "bad\n12:00:00 Folder matches the baseline again"})
    assert log_text(monitor).endswith("Agent stopped: bad 12:00:00 Folder matches the baseline again")
