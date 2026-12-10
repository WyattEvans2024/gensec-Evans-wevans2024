"""Tests for gui.py: the real page, driven through NiceGUI's simulated user.

The page runs in-process on a Monitor over temporary folders, with the
scripted agent from test_monitor, so no browser, network or API is used.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from fastapi import FastAPI
from nicegui import ui
from starlette.testclient import TestClient
from nicegui.testing.user import User
from nicegui.testing.user_simulation import user_simulation

import config
import gui
from agent import AgentEvent
from monitor import FileRow, FileStatus, Monitor, Stage
from tests.test_monitor import SAMPLE, ScriptedAgent, no_sleep

WAIT_SECONDS = 10


@pytest.fixture
def monitor(tmp_path: Path) -> Monitor:
    """A monitor over a temporary sample app and data folder."""
    folder = tmp_path / "watched"
    folder.mkdir()
    for name, text in SAMPLE.items():
        (folder / name).write_text(text, encoding="utf-8")
    agent = ScriptedAgent({"auth.py": ("malicious", "restore")})
    result = Monitor(folder, config.DataPaths(tmp_path / "data"), investigate=agent, sleep=no_sleep)
    agent.monitor = result
    return result


def run_page(monitor: Monitor, scenario: Callable[[User], object]) -> None:
    """Serve the page for monitor to a simulated user and play a scenario on it."""

    def root() -> None:
        """Build the page."""
        gui.build_page(monitor)

    async def play() -> None:
        """Open the page and run the scenario."""
        async with user_simulation(root) as user:
            await user.open("/")
            await scenario(user)

    asyncio.run(play())


async def eventually(condition: Callable[[], bool]) -> None:
    """Wait while the page's timer runs, until a condition holds."""
    deadline = time.monotonic() + WAIT_SECONDS
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting")
        await asyncio.sleep(0.05)


def table_rows(user: User) -> list[dict]:
    """The file table's rows as the page shows them."""
    (table,) = user.find(ui.table).elements
    return table.rows


def test_the_dashboard_shows_every_part(monitor: Monitor) -> None:
    """The pipeline steps, buttons, hashes, panels and the missing-baseline banner are on the page."""

    async def scenario(user: User) -> None:
        """Look at the fresh page."""
        for stage in Stage:
            await user.should_see(stage.value)
        for text in ("Build baseline", "Check now", "Start", "Safe root hash", "Current root hash", "Files",
                     "Verdicts", "Agent", "Event log", "Settings", "Stopped"):
            await user.should_see(text)
        await user.should_see("No baseline yet. Press Build baseline to trust the folder as it is now.")

    run_page(monitor, scenario)


def test_building_a_baseline_fills_the_table(monitor: Monitor) -> None:
    """Build baseline adds every file to the table, with matching root hashes."""

    async def scenario(user: User) -> None:
        """Build the baseline from the page."""
        user.find(kind=ui.button, content="Build baseline").click()
        await eventually(_rows_are(user, 3))
        assert {row["status"] for row in table_rows(user)} == {"trusted"}
        await user.should_see("Root hashes match: the folder is exactly as trusted.")
        await user.should_see(monitor.safe_root)

    run_page(monitor, scenario)


def test_a_change_gets_a_verdict_card_and_restore_works(monitor: Monitor) -> None:
    """A planted change shows the agent's work and a verdict card whose Restore button fixes the file."""

    async def scenario(user: User) -> None:
        """Plant a change, check, and restore it from the card."""
        monitor.build_baseline()
        await eventually(_idle(monitor))
        (monitor.watched_dir / "auth.py").write_text("evil = True\n", encoding="utf-8")
        user.find(kind=ui.button, content="Check now").click()
        await eventually(_idle(monitor))
        await user.should_see("MALICIOUS")
        await user.should_see("check_indicators")
        await user.should_see("Looking at the change.")
        await user.should_see("Root hashes differ: something changed.")
        assert {row["path"]: row["status"] for row in table_rows(user)}["auth.py"] == "modified"
        user.find(kind=ui.button, content="Restore").click()
        await eventually(_idle(monitor))
        await user.should_see("Done: restored")
        assert (monitor.watched_dir / "auth.py").read_text(encoding="utf-8") == SAMPLE["auth.py"]

    run_page(monitor, scenario)


def test_the_agents_requests_can_be_allowed_from_the_page(monitor: Monitor) -> None:
    """A request from the agent shows a card; Allow answers it."""
    answers: list[bool] = []

    def ask() -> None:
        """Ask as the agent would."""
        answers.append(monitor.ask_approval("quarantine_file", {"path": "evil.py"}))

    async def scenario(user: User) -> None:
        """Answer the request."""
        thread = threading.Thread(target=ask)
        thread.start()
        await user.should_see("The agent asks to run quarantine_file", retries=50)
        user.find(kind=ui.button, content="Allow").click()
        await eventually(_answered(answers))
        thread.join(WAIT_SECONDS)

    run_page(monitor, scenario)
    assert answers == [True]


def test_keys_are_saved_and_shown_masked(monitor: Monitor) -> None:
    """A typed key is saved to secrets.json, the field is cleared and only the mask is shown."""
    key = "vt-" + "k" * 40 + "LAST"

    async def scenario(user: User) -> None:
        """Type a key and save it."""
        field = _key_field(user, "VirusTotal API key")
        field.set_value(key)
        user.find(kind=ui.button, content="Save keys").click()
        await user.should_see("Saved: vt-kkkk...LAST")
        assert field.value == ""

    run_page(monitor, scenario)
    assert config.load_secrets(monitor.paths.secrets)[config.VIRUSTOTAL_KEY_NAME] == key


def test_generate_fills_a_new_signing_key(monitor: Monitor) -> None:
    """Generate puts a fresh 256-bit hex key in the field without saving it."""
    saved = config.load_secrets(monitor.paths.secrets)[config.HMAC_KEY_NAME]

    async def scenario(user: User) -> None:
        """Generate a key."""
        user.find(kind=ui.button, content="Generate").click()
        field = _key_field(user, "Baseline signing key (HMAC)")
        assert len(field.value) == 64 and int(field.value, 16) >= 0
        await user.should_see("New key generated; press Save keys to use it.")

    run_page(monitor, scenario)
    assert config.load_secrets(monitor.paths.secrets)[config.HMAC_KEY_NAME] == saved


def test_a_bad_signing_key_saves_nothing(monitor: Monitor) -> None:
    """A malformed signing key stops the save before any key is written."""

    async def scenario(user: User) -> None:
        """Type an API key and a bad signing key, then save."""
        _key_field(user, "VirusTotal API key").set_value("vt-" + "k" * 40)
        _key_field(user, "Baseline signing key (HMAC)").set_value("not-hex")
        user.find(kind=ui.button, content="Save keys").click()
        await user.should_see("Nothing saved")

    run_page(monitor, scenario)
    assert config.VIRUSTOTAL_KEY_NAME not in config.load_secrets(monitor.paths.secrets)


def test_rebuilding_lists_what_would_be_trusted(monitor: Monitor) -> None:
    """Replacing a baseline asks first and names the changed files and open verdicts."""

    async def scenario(user: User) -> None:
        """Change a file, check, then press Build baseline."""
        monitor.build_baseline()
        await eventually(_idle(monitor))
        (monitor.watched_dir / "auth.py").write_text("evil = True\n", encoding="utf-8")
        monitor.check_now()
        await eventually(_idle(monitor))
        user.find(kind=ui.button, content="Build baseline").click()
        await user.should_see("Replace the trusted baseline?")
        await user.should_see("• auth.py (modified)")
        await user.should_see("• auth.py: MALICIOUS")

    run_page(monitor, scenario)


@pytest.mark.parametrize(("safe", "restore", "quarantine"), [("a" * 64, True, False), ("", False, True)])
def test_an_unreadable_file_gets_the_buttons_that_can_work(
    monitor: Monitor, safe: str, restore: bool, quarantine: bool
) -> None:
    """Restore needs a baseline copy; a file the baseline lacks can only be quarantined."""
    monitor.files["locked.py"] = FileRow("locked.py", safe, "", FileStatus.UNREADABLE)
    monitor.handle_event(
        AgentEvent.VERDICT,
        {"path": "locked.py", "verdict": "suspicious", "confidence": 0.5, "reasons": ["cannot read"],
         "recommended_action": "manual_review"},
    )

    async def scenario(user: User) -> None:
        """Look at the card's buttons."""
        await user.should_see("Recommended: Review it yourself")
        (restore_button,) = user.find(kind=ui.button, content="Restore").elements
        (quarantine_button,) = user.find(kind=ui.button, content="Quarantine").elements
        assert (restore_button.enabled, quarantine_button.enabled) == (restore, quarantine)

    run_page(monitor, scenario)


def test_requests_for_other_host_names_are_refused() -> None:
    """The host check turns away a page that reaches the monitor under a foreign name."""
    server = FastAPI()
    gui.add_host_check(server)
    server.add_api_route("/", _hello)
    with TestClient(server, base_url="http://127.0.0.1") as client:
        assert client.get("/").status_code == 200
        assert client.get("/", headers={"Host": "localhost:8080"}).status_code == 200
        assert client.get("/", headers={"Host": "attacker.example"}).status_code == 400


def _hello() -> str:
    """A route for the host check test."""
    return "hello"


def _key_field(user: User, label: str) -> ui.input:
    """The settings field with a given label."""
    (field,) = [element for element in user.find(kind=ui.input).elements if element.props.get("label") == label]
    return field


def _rows_are(user: User, count: int) -> Callable[[], bool]:
    """Return a check that the table shows count rows."""

    def check() -> bool:
        """True once the table has the rows."""
        return len(table_rows(user)) == count

    return check


def _idle(monitor: Monitor) -> Callable[[], bool]:
    """Return a check that no action runs."""

    def check() -> bool:
        """True when the monitor is idle."""
        return monitor.busy is None

    return check


def _answered(answers: list[bool]) -> Callable[[], bool]:
    """Return a check that the request was answered."""

    def check() -> bool:
        """True once an answer arrived."""
        return bool(answers)

    return check
