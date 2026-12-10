"""The monitor's browser interface, built with NiceGUI and served on this computer only.

Two tabs:

* Dashboard: the pipeline bar with the current step lit, the countdown to
  the next check, the safe and current root hashes, the file table (rows
  appear one at a time while a baseline is built), the agent panel with its
  streamed reasoning and a card per tool call, verdict cards with Restore,
  Quarantine and Approve buttons, requests from the agent waiting for your
  answer, and a timestamped event log.
* Settings: the API keys and the baseline signing key (saved to secrets.json
  in the data folder, shown masked afterwards, each with a Test button), the
  agent's model, the check interval and the demo speed switch.

Each open page polls the shared Monitor several times a second and redraws
only the parts whose revision changed, so every step shows up live.
"""

from __future__ import annotations

import json
from functools import partial
from secrets import token_hex
from typing import Any

from fastapi import FastAPI
from nicegui import app, run, ui
from starlette.middleware.trustedhost import TrustedHostMiddleware

import config
import keycheck
from monitor import (
    KEY_LABELS,
    ApprovalRequest,
    Area,
    FileRow,
    FileStatus,
    Monitor,
    Segment,
    Stage,
    VerdictCard,
)

REFRESH_SECONDS = 0.2
HOST = "127.0.0.1"  # local only: the page can change files and holds keys
# Host names the page answers to. Anything else is refused, so a web page that
# points its own domain at 127.0.0.1 (DNS rebinding) cannot reach the monitor.
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]
DEFAULT_PORT = 8080
SHOWN_HASH_CHARS = 16  # hashes are shortened in the table; hover shows the full hash
LOG_LINES = 500

# Colors (Quasar names) for file statuses, verdicts and log levels.
STATUS_COLORS = {
    FileStatus.UNCHECKED: "grey-6",
    FileStatus.TRUSTED: "green-7",
    FileStatus.UNCHANGED: "green-7",
    FileStatus.HASHING: "blue-6",
    FileStatus.MODIFIED: "orange-8",
    FileStatus.ADDED: "deep-orange-7",
    FileStatus.DELETED: "red-7",
    FileStatus.UNREADABLE: "purple-6",
    FileStatus.RESTORED: "teal-6",
    FileStatus.QUARANTINED: "brown-6",
    FileStatus.APPROVED: "light-green-8",
}
VERDICT_COLORS = {"benign": "green-7", "suspicious": "amber-8", "malicious": "red-7"}
VERDICT_BORDERS = {"benign": "#388e3c", "suspicious": "#ffa000", "malicious": "#d32f2f"}
TOOL_STATUS_COLORS = {"running": "blue-6", "awaiting approval": "amber-8", "ok": "green-7", "error": "red-7", "denied": "grey-7"}
LOG_CLASSES = {
    "info": "text-gray-200",
    "success": "text-green-300",
    "warning": "text-amber-300",
    "error": "text-red-400",
    "critical": "text-red-400 font-bold",
}
# Which verdict buttons apply to a file in each status.
RESTORABLE = {FileStatus.MODIFIED, FileStatus.DELETED, FileStatus.UNREADABLE}
QUARANTINABLE = {FileStatus.ADDED}
APPROVABLE = {FileStatus.MODIFIED, FileStatus.ADDED, FileStatus.DELETED}
# Statuses that mean a file differs from the baseline, listed before a rebuild.
FLAGGED = {FileStatus.MODIFIED, FileStatus.ADDED, FileStatus.DELETED, FileStatus.UNREADABLE}
# How each recommended action reads on a verdict card.
ACTION_LABELS = {
    "restore": "Restore",
    "quarantine": "Quarantine",
    "approve": "Approve",
    "manual_review": "Review it yourself",
}

FILE_COLUMNS = [
    {"name": "path", "label": "Path", "field": "path", "align": "left", "sortable": True},
    {"name": "safe", "label": "Safe hash (baseline)", "field": "safe", "align": "left"},
    {"name": "current", "label": "Current hash", "field": "current", "align": "left"},
    {"name": "status", "label": "Status", "field": "status", "align": "left", "sortable": True},
]
STATUS_SLOT = """
<q-td :props="props">
  <q-badge :color="props.row.color" :label="props.value" class="text-base px-3 py-1" />
</q-td>
"""
HASH_SLOT = """
<q-td :props="props" class="hash">
  {{ props.value }}
  <q-tooltip v-if="props.row[props.col.name + '_full']">{{ props.row[props.col.name + '_full'] }}</q-tooltip>
</q-td>
"""

# Large type, so the page reads well in screenshots and on a projector.
CSS = """
body { font-size: 18px; }
.q-field__native, .q-field__label, .q-btn, .q-tab__label, .q-item__label { font-size: 17px !important; }
.q-table th { font-size: 16px !important; font-weight: 700; }
.q-table td { font-size: 17px !important; }
.hash { font-family: Consolas, 'Cascadia Mono', monospace; }
.stage { padding: 10px 16px; border-radius: 10px; font-size: 18px; font-weight: 600;
         background: #e5e7eb; color: #6b7280; transition: all 0.25s; white-space: nowrap; }
.stage-done { background: #dbeafe; color: #1e3a8a; }
.stage-active { background: #2563eb; color: white; transform: scale(1.08);
                box-shadow: 0 0 0 4px #93c5fd; }
.stage-waiting.stage-active { background: #d97706; box-shadow: 0 0 0 4px #fcd34d; }
.panel-title { font-size: 22px; font-weight: 700; }
.thinking { font-style: italic; color: #4b5563; white-space: pre-wrap; font-size: 17px; }
.reply { white-space: pre-wrap; font-family: Consolas, monospace; font-size: 16px; }
.event-log { font-family: Consolas, monospace; font-size: 16px; background: #111827; height: 300px; }
.q-card pre, .q-card code { font-size: 15px !important; }
"""


def serve(monitor: Monitor, port: int = DEFAULT_PORT, show: bool = True) -> None:
    """Serve the interface on this computer, starting the watcher with the server."""

    def root() -> None:
        """Build the page for one browser tab."""
        build_page(monitor)

    add_host_check(app)
    app.on_startup(monitor.start)
    app.on_shutdown(monitor.shutdown)
    ui.run(
        root,
        host=HOST,
        port=port,
        title="Code Integrity Monitor",
        reload=False,
        show=show,
        show_welcome_message=True,
    )


def add_host_check(server: FastAPI) -> None:
    """Refuse requests whose Host header is not this computer (400 Bad Request)."""
    server.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)


def build_page(monitor: Monitor) -> None:
    """Build the whole page for one browser tab and keep it up to date."""
    ui.add_css(CSS)
    with ui.header().classes("items-center bg-slate-800 px-6 py-3"):
        ui.icon("shield", size="36px")
        ui.label("Code Integrity Monitor").classes("text-3xl font-bold")
        ui.label(f"Watching: {monitor.watched_dir}").classes("text-lg text-slate-300 ml-6")
    banner = Banner(monitor)
    with ui.tabs().classes("w-full text-lg") as tabs:
        dashboard_tab = ui.tab("Dashboard", icon="monitor_heart")
        settings_tab = ui.tab("Settings", icon="settings")
    with ui.tab_panels(tabs, value=dashboard_tab).classes("w-full"):
        with ui.tab_panel(dashboard_tab):
            dashboard = Dashboard(monitor)
        with ui.tab_panel(settings_tab):
            SettingsPanel(monitor)

    def refresh() -> None:
        """Redraw whatever changed since the last tick."""
        banner.refresh()
        dashboard.refresh()

    ui.timer(REFRESH_SECONDS, refresh)


class Banner:
    """A red or amber strip for a tampered or missing baseline."""

    def __init__(self, monitor: Monitor) -> None:
        """Create the (initially hidden) banner."""
        self.monitor = monitor
        self.seen = -1
        with ui.row().classes("w-full") as self.row:
            self.label = ui.label().classes("w-full text-xl font-bold px-6 py-3 rounded")

    def refresh(self) -> None:
        """Show the monitor's current banner, if any."""
        revision = self.monitor.revision(Area.STATUS)
        if revision == self.seen:
            return
        self.seen = revision
        banner = self.monitor.banner
        self.row.set_visibility(banner is not None)
        if banner is not None:
            level, text = banner
            color = "bg-red-700 text-white" if level == "critical" else "bg-amber-200 text-amber-900"
            self.label.classes(replace=f"w-full text-xl font-bold px-6 py-3 rounded {color}")
            self.label.set_text(text)


class Dashboard:
    """The dashboard tab."""

    def __init__(self, monitor: Monitor) -> None:
        """Lay out the dashboard."""
        self.monitor = monitor
        self.seen = {area: -1 for area in Area}
        self.log_seq = 0
        self.segment_views: list[SegmentView] = []
        self.pipeline = PipelineBar()
        with ui.row().classes("w-full items-center gap-4 mt-4"):
            self.baseline_button = ui.button("Build baseline", icon="verified", on_click=self.confirm_baseline)
            ui.button("Check now", icon="refresh", on_click=self.monitor.check_now)
            self.start_button = ui.button("Start", icon="play_arrow", on_click=self.toggle_watching)
            self.busy = ui.row().classes("items-center gap-2")
            with self.busy:
                ui.spinner(size="28px")
                self.busy_label = ui.label().classes("text-lg")
            ui.space()
            self.countdown = ui.label().classes("text-xl font-semibold")
        with ui.card().classes("w-full mt-3"):
            with ui.grid(columns="auto 1fr").classes("items-center gap-x-6 gap-y-1"):
                ui.label("Safe root hash").classes("text-lg font-semibold")
                self.safe_root = ui.label().classes("hash text-lg")
                ui.label("Current root hash").classes("text-lg font-semibold")
                self.current_root = ui.label().classes("hash text-lg")
            self.root_state = ui.label().classes("text-lg font-bold")
        self.approvals = ui.column().classes("w-full")
        with ui.row().classes("w-full items-start gap-4 mt-2 no-wrap"):
            with ui.column().classes("w-7/12 gap-4"):
                with ui.card().classes("w-full"):
                    ui.label("Files").classes("panel-title")
                    self.table = ui.table(rows=[], columns=FILE_COLUMNS, row_key="path").classes("w-full")
                    self.table.add_slot("body-cell-status", STATUS_SLOT)
                    self.table.add_slot("body-cell-safe", HASH_SLOT)
                    self.table.add_slot("body-cell-current", HASH_SLOT)
                with ui.card().classes("w-full"):
                    ui.label("Verdicts").classes("panel-title")
                    self.verdicts = ui.column().classes("w-full gap-3")
            with ui.card().classes("w-5/12"):
                with ui.row().classes("items-center"):
                    ui.icon("smart_toy", size="30px")
                    ui.label("Agent").classes("panel-title")
                self.agent_scroll = ui.scroll_area().classes("w-full h-[760px]")
                with self.agent_scroll:
                    self.agent_column = ui.column().classes("w-full gap-3")
                    self.agent_idle = ui.label("The agent is asleep. It wakes when the folder changes.").classes(
                        "text-lg text-gray-500"
                    )
        with ui.card().classes("w-full mt-4"):
            ui.label("Event log").classes("panel-title")
            self.log = ui.log(max_lines=LOG_LINES).classes("w-full event-log")

    # ------------------------------------------------------------ refresh

    def refresh(self) -> None:
        """Redraw each part of the dashboard whose state changed."""
        self.refresh_countdown()
        if self.changed(Area.STAGE):
            self.pipeline.show(self.monitor.stage)
        if self.changed(Area.STATUS):
            self.refresh_status()
        files_changed = self.changed(Area.FILES)
        if files_changed:
            self.refresh_files()
        if self.changed(Area.AGENT):
            self.refresh_agent()
        if self.changed(Area.VERDICTS) or files_changed:  # the buttons depend on each file's status
            self.refresh_verdicts()
        if self.changed(Area.LOG):
            self.refresh_log()

    def changed(self, area: Area) -> bool:
        """True (once) if an area changed since this page last drew it."""
        revision = self.monitor.revision(area)
        if revision == self.seen[area]:
            return False
        self.seen[area] = revision
        return True

    def refresh_countdown(self) -> None:
        """Show the seconds to the next check, or what is happening instead."""
        seconds = self.monitor.seconds_to_next_check()
        if not self.monitor.running:
            self.countdown.set_text("Stopped")
        elif seconds is None or seconds <= 0:
            self.countdown.set_text("Checking...")
        else:
            self.countdown.set_text(f"Next check in {seconds:.0f} s")

    def refresh_status(self) -> None:
        """Redraw the buttons, the busy marker, the root hashes and the agent's requests."""
        running = self.monitor.running
        self.start_button.set_text("Stop" if running else "Start")
        self.start_button.props(f"icon={'stop' if running else 'play_arrow'} color={'negative' if running else 'positive'}")
        busy = self.monitor.busy
        self.busy.set_visibility(busy is not None)
        self.busy_label.set_text(busy or "")
        safe, current = self.monitor.safe_root, self.monitor.current_root
        self.safe_root.set_text(safe or "(no baseline)")
        self.current_root.set_text(current or "(not checked yet)")
        if not safe or not current:
            self.root_state.set_text("")
        elif safe == current:
            self.root_state.set_text("Root hashes match: the folder is exactly as trusted.")
            self.root_state.classes(replace="text-lg font-bold text-green-700")
        else:
            self.root_state.set_text("Root hashes differ: something changed.")
            self.root_state.classes(replace="text-lg font-bold text-red-700")
        self.refresh_approvals()

    def refresh_approvals(self) -> None:
        """Show a card for each action the agent is waiting to be allowed to take."""
        self.approvals.clear()
        with self.approvals:
            for request in self.monitor.pending_approvals():
                approval_card(self.monitor, request)

    def refresh_files(self) -> None:
        """Redraw the file table."""
        rows = []
        for row in self.monitor.file_rows():
            rows.append(
                {
                    "path": row.path,
                    "safe": _short(row.safe),
                    "safe_full": row.safe,
                    "current": _short(row.current),
                    "current_full": row.current,
                    "status": row.status.value,
                    "color": STATUS_COLORS[row.status],
                }
            )
        self.table.rows = rows
        self.table.update()

    def refresh_agent(self) -> None:
        """Add new pieces to the agent panel and update the ones that grew."""
        segments = self.monitor.agent_segments()
        if len(segments) < len(self.segment_views):  # a new investigation started
            self.agent_column.clear()
            self.segment_views = []
        self.agent_idle.set_visibility(not segments)
        with self.agent_column:
            for index, segment in enumerate(segments):
                if index < len(self.segment_views):
                    self.segment_views[index].update(segment)
                else:
                    self.segment_views.append(SegmentView(segment))
        self.agent_scroll.scroll_to(percent=1.0)

    def refresh_verdicts(self) -> None:
        """Redraw the verdict cards."""
        self.verdicts.clear()
        cards = self.monitor.verdict_cards()
        with self.verdicts:
            if not cards:
                ui.label("No verdicts yet.").classes("text-lg text-gray-500")
            for card in cards:
                verdict_card(self.monitor, card, self.monitor.file_row(card.path))

    def refresh_log(self) -> None:
        """Add new entries to the event log."""
        for entry in self.monitor.log_since(self.log_seq):
            self.log.push(f"{entry.time}  {entry.text}", classes=LOG_CLASSES.get(entry.level, ""))
            self.log_seq = entry.seq

    # ------------------------------------------------------------ actions

    def confirm_baseline(self) -> None:
        """Build the baseline, asking first unless there is no baseline file at all.

        A baseline that failed its signature check still asks, more strongly,
        and the dialog lists every flagged file and open verdict that the
        rebuild would trust.
        """
        if not self.monitor.paths.baseline.exists():
            self.monitor.build_baseline()
            return
        banner = self.monitor.banner
        tampered = banner is not None and banner[0] == "critical"
        flagged = [row for row in self.monitor.file_rows() if row.status in FLAGGED]
        open_verdicts = [card for card in self.monitor.verdict_cards() if card.handled is None]
        with ui.dialog() as dialog, ui.card().classes("p-6 max-w-3xl"):
            ui.label("Replace the trusted baseline?").classes("text-2xl font-bold")
            if tampered:
                ui.label(
                    "The saved baseline FAILED its signature check: it may have been tampered with. "
                    "Rebuilding trusts the folder exactly as it is now, including anything an attacker changed."
                ).classes("text-lg font-bold text-red-700")
            ui.label("Every file in the folder, as it is right now, becomes the new known-good state.").classes("text-lg")
            if flagged:
                ui.label("These files differ from the current baseline and would be trusted:").classes("text-lg mt-2")
                for row in flagged:
                    ui.label(f"• {row.path} ({row.status.value})").classes("text-lg hash")
            if open_verdicts:
                ui.label("Verdicts not acted on yet:").classes("text-lg mt-2")
                for card in open_verdicts:
                    ui.label(f"• {card.path}: {card.verdict.upper()}").classes("text-lg font-semibold")
            with ui.row().classes("justify-end w-full mt-4"):
                ui.button("Cancel", on_click=dialog.close).props("flat")
                ui.button("Build baseline", on_click=partial(_close_then, dialog, self.monitor.build_baseline)).props(
                    "color=negative"
                )
        dialog.open()

    def toggle_watching(self) -> None:
        """Start or stop the watcher."""
        if self.monitor.running:
            self.monitor.stop()
        else:
            self.monitor.start()


class PipelineBar:
    """The row of pipeline steps, with the current one lit."""

    def __init__(self) -> None:
        """Draw every step."""
        self.labels: dict[Stage, ui.label] = {}
        with ui.row().classes("w-full items-center justify-between gap-1 mt-2 no-wrap"):
            for index, stage in enumerate(Stage):
                if index:
                    ui.icon("arrow_forward", size="24px").classes("text-gray-400")
                extra = " stage-waiting" if stage == Stage.WAITING_ON_YOU else ""
                self.labels[stage] = ui.label(stage.value).classes("stage" + extra)

    def show(self, current: Stage) -> None:
        """Light the current step and mark the steps before it as done."""
        order = list(Stage)
        position = order.index(current)
        for index, stage in enumerate(order):
            extra = " stage-waiting" if stage == Stage.WAITING_ON_YOU else ""
            if index == position:
                state = " stage-active"
            elif index < position and current != Stage.WATCHING:
                state = " stage-done"
            else:
                state = ""
            self.labels[stage].classes(replace="stage" + extra + state)


class SegmentView:
    """One piece of the agent panel, drawn once and updated as it grows."""

    def __init__(self, segment: Segment) -> None:
        """Draw the piece."""
        self.rev = segment.rev
        self.kind = segment.kind
        if segment.kind == "thinking":
            with ui.row().classes("items-start gap-2 no-wrap"):
                ui.icon("psychology", size="24px").classes("text-gray-500")
                self.text = ui.label(segment.text).classes("thinking")
        elif segment.kind == "text":
            self.text = ui.label(segment.text).classes("reply")
        else:
            with ui.card().classes("w-full bg-slate-50") as self.card:
                with ui.row().classes("items-center gap-2"):
                    ui.icon("build", size="24px")
                    ui.label(segment.name).classes("text-xl font-bold hash")
                    self.badge = ui.badge(segment.status).classes("text-base px-2")
                ui.label("Input").classes("text-base font-semibold text-gray-600")
                ui.code(_pretty(segment.input), language="json").classes("w-full")
                self.result_title = ui.label("Result").classes("text-base font-semibold text-gray-600")
                self.result = ui.code(segment.result, language="json").classes("w-full")
            self.show_tool(segment)

    def update(self, segment: Segment) -> None:
        """Redraw the piece if it changed."""
        if segment.rev == self.rev:
            return
        self.rev = segment.rev
        if self.kind == "tool":
            self.show_tool(segment)
        else:
            self.text.set_text(segment.text)

    def show_tool(self, segment: Segment) -> None:
        """Show a tool call's status and result."""
        self.badge.set_text(segment.status)
        self.badge.props(f"color={TOOL_STATUS_COLORS.get(segment.status, 'grey-6')}")
        self.result_title.set_visibility(bool(segment.result))
        self.result.set_visibility(bool(segment.result))
        self.result.set_content(segment.result)


def approval_card(monitor: Monitor, request: ApprovalRequest) -> None:
    """Draw a request from the agent to change something, with Allow and Deny."""
    with ui.card().classes("w-full border-4 border-amber-500 bg-amber-50 mt-3"):
        with ui.row().classes("items-center gap-2"):
            ui.icon("front_hand", size="32px").classes("text-amber-700")
            ui.label(f"The agent asks to run {request.name}").classes("text-2xl font-bold")
        ui.code(_pretty(request.arguments), language="json").classes("w-full")
        ui.label("Arguments were written by the model and may quote file names from the watched folder.").classes(
            "text-base text-gray-600"
        )
        with ui.row().classes("gap-3"):
            ui.button("Allow", icon="check", on_click=partial(monitor.answer_approval, request.id, True)).props(
                "color=positive size=lg"
            )
            ui.button("Deny", icon="block", on_click=partial(monitor.answer_approval, request.id, False)).props(
                "color=negative size=lg"
            )


def verdict_card(monitor: Monitor, card: VerdictCard, row: FileRow | None) -> None:
    """Draw one verdict with its reasons and the Restore, Quarantine and Approve buttons.

    An unreadable file can be restored only if the baseline has it, and
    quarantined only if it does not.
    """
    status = row.status if row is not None else None
    in_baseline = row is not None and bool(row.safe)
    can_restore = status in RESTORABLE and (status != FileStatus.UNREADABLE or in_baseline)
    can_quarantine = status in QUARANTINABLE or (status == FileStatus.UNREADABLE and not in_baseline)
    color = VERDICT_COLORS.get(card.verdict, "grey-7")
    border = VERDICT_BORDERS.get(card.verdict, "#757575")
    with ui.card().classes("w-full border-l-8").style(f"border-left-color: {border}"):
        with ui.row().classes("items-center gap-3"):
            ui.badge(card.verdict.upper()).props(f"color={color}").classes("text-lg px-3 py-1")
            ui.label(card.path).classes("text-xl font-bold hash")
            ui.label(f"confidence {card.confidence:.0%}").classes("text-lg text-gray-600")
            if status is not None:
                ui.badge(status.value).props(f"color={STATUS_COLORS[status]}").classes("text-base")
        with ui.column().classes("gap-1 ml-2"):
            for reason in card.reasons:
                ui.label(f"• {reason}").classes("text-lg")
        recommended = ACTION_LABELS.get(card.recommended_action, card.recommended_action)
        ui.label(f"Recommended: {recommended}").classes("text-lg font-semibold")
        if card.handled:
            ui.label(f"Done: {card.handled}").classes("text-lg font-bold text-green-700")
            return
        with ui.row().classes("gap-3"):
            _action_button("Restore", "restore", card, can_restore, partial(monitor.restore, card.path))
            _action_button("Quarantine", "quarantine", card, can_quarantine, partial(monitor.quarantine, card.path))
            _action_button("Approve", "approve", card, status in APPROVABLE, partial(monitor.approve, card.path))


def _action_button(label: str, action: str, card: VerdictCard, enabled: bool, handler: Any) -> None:
    """One verdict button; the recommended action is filled in, the others outlined."""
    icons = {"restore": "settings_backup_restore", "quarantine": "inventory_2", "approve": "task_alt"}
    colors = {"restore": "primary", "quarantine": "negative", "approve": "positive"}
    button = ui.button(label, icon=icons[action], on_click=handler).props(f"color={colors[action]} size=lg")
    if action != card.recommended_action:
        button.props("outline")
    if not enabled:
        button.disable()


class SettingsPanel:
    """The settings tab: keys, model, interval and demo speed."""

    def __init__(self, monitor: Monitor) -> None:
        """Lay out the settings."""
        self.monitor = monitor
        self.inputs: dict[str, ui.input] = {}
        self.masks: dict[str, ui.label] = {}
        self.results: dict[str, ui.label] = {}
        with ui.card().classes("w-full max-w-5xl"):
            ui.label("Keys").classes("panel-title")
            ui.label(
                f"Saved to {monitor.paths.secrets}, in your home folder and never in the repository. "
                "Saved keys are only ever shown masked."
            ).classes("text-lg text-gray-600")
            for name, label in KEY_LABELS.items():
                self.key_row(name, label)
            ui.label(
                "Leave a field empty to keep its saved key. The Anthropic key is optional: without it the "
                "agent uses your ANTHROPIC_API_KEY or your ant auth login sign-in. A new signing key re-signs "
                "the current baseline, which must verify with the old key first."
            ).classes("text-base text-gray-600")
            ui.button("Save keys", icon="save", on_click=self.save_keys).props("size=lg")
        with ui.card().classes("w-full max-w-5xl mt-4"):
            ui.label("Agent and timing").classes("panel-title")
            ui.select(
                config.MODEL_CHOICES, label="Model", value=self.model_value(), on_change=self.model_changed
            ).classes("w-96")
            with ui.row().classes("items-center gap-3"):
                self.interval = ui.number(
                    "Check interval (seconds)",
                    value=monitor.interval,
                    min=config.MIN_CHECK_INTERVAL_SECONDS,
                    max=config.MAX_CHECK_INTERVAL_SECONDS,
                    step=1,
                ).classes("w-64")
                ui.button("Apply", on_click=self.apply_interval)
            ui.switch("Demo speed: slow every step down so it can be followed", value=monitor.demo, on_change=self.demo_changed)
        self.show_masks()

    def key_row(self, name: str, label: str) -> None:
        """One key: its field, masked saved value, Test button and result."""
        with ui.row().classes("w-full items-center gap-3 no-wrap"):
            self.inputs[name] = ui.input(label, password=True, password_toggle_button=True).classes("w-[30rem]")
            if name == config.HMAC_KEY_NAME:
                ui.button("Generate", icon="casino", on_click=self.generate_signing_key).props("outline")
            ui.button("Test", icon="network_check", on_click=partial(self.test_key, name)).props("outline")
            with ui.column().classes("gap-0"):
                self.masks[name] = ui.label().classes("hash text-base text-gray-600")
                self.results[name] = ui.label().classes("text-base")

    def show_masks(self) -> None:
        """Show each saved key in masked form."""
        for name, mask in self.monitor.saved_key_masks().items():
            self.masks[name].set_text(f"Saved: {mask}" if mask else "Not saved")

    def generate_signing_key(self) -> None:
        """Fill the signing key field with a new random 256-bit key (saved only on Save keys)."""
        field = self.inputs[config.HMAC_KEY_NAME]
        field.set_value(token_hex(config.HMAC_KEY_BYTES))
        self.results[config.HMAC_KEY_NAME].set_text("New key generated; press Save keys to use it.")

    async def test_key(self, name: str) -> None:
        """Test one key (the typed one, else the saved one) without blocking the page."""
        result_label = self.results[name]
        result_label.set_text("Testing...")
        result_label.classes(replace="text-base text-gray-600")
        result = await run.io_bound(self.monitor.test_key, name, self.inputs[name].value or "")
        result_label.set_text(("OK: " if result.ok else "Failed: ") + result.message)
        result_label.classes(replace="text-base " + ("text-green-700" if result.ok else "text-red-700"))

    async def save_keys(self) -> None:
        """Save the filled-in keys, then clear the saved fields and show the masks.

        A badly formed signing key stops the whole save before anything is
        written. The API keys and the signing key are saved separately, so
        if re-signing fails the API keys are still saved (and cleared).
        """
        values = {name: field.value or "" for name, field in self.inputs.items()}
        signing_key = values[config.HMAC_KEY_NAME].strip()
        if signing_key:
            check = keycheck.check_hmac_format(signing_key)
            if not check.ok:
                ui.notify(f"Nothing saved: {check.message}", type="negative", multi_line=True)
                return
        saved: list[str] = []
        failures: list[str] = []
        try:
            saved = self.monitor.save_keys(values)
        except Exception as exc:  # noqa: BLE001 - shown to the user
            failures.append(f"API keys not saved: {exc}")
        else:
            for name in KEY_LABELS:
                if name != config.HMAC_KEY_NAME:
                    self.inputs[name].set_value("")
        if signing_key:
            try:
                await run.io_bound(self.monitor.save_signing_key, signing_key)
            except Exception as exc:  # noqa: BLE001 - shown to the user
                failures.append(f"Signing key not saved: {exc}")
            else:
                saved.append(KEY_LABELS[config.HMAC_KEY_NAME])
                self.inputs[config.HMAC_KEY_NAME].set_value("")
        self.show_masks()
        for failure in failures:
            ui.notify(failure, type="negative", multi_line=True)
        if saved or not failures:
            ui.notify(f"Saved: {', '.join(saved)}" if saved else "Nothing to save", type="positive" if saved else "info")

    def model_value(self) -> str:
        """The model to preselect in the picker."""
        model = self.monitor.model()
        return model if model in config.MODEL_CHOICES else config.AGENT_MODEL

    def model_changed(self, event: Any) -> None:
        """Save the chosen model."""
        self.monitor.set_model(event.value)
        ui.notify(f"The agent will use {config.MODEL_CHOICES[event.value]}", type="positive")

    def apply_interval(self) -> None:
        """Save the check interval."""
        try:
            self.monitor.set_interval(float(self.interval.value or 0))
        except (config.ConfigError, ValueError) as exc:
            ui.notify(str(exc), type="negative")
            return
        ui.notify(f"Checking every {self.interval.value:g} seconds", type="positive")

    def demo_changed(self, event: Any) -> None:
        """Switch demo speed."""
        self.monitor.set_demo(bool(event.value))


def _close_then(dialog: ui.dialog, action: Any) -> None:
    """Close a dialog, then run an action."""
    dialog.close()
    action()


def _short(digest: str) -> str:
    """Shorten a hash for the table."""
    return digest[:SHOWN_HASH_CHARS] + "..." if len(digest) > SHOWN_HASH_CHARS else digest


def _pretty(value: Any) -> str:
    """Format a tool input or argument map as indented JSON."""
    try:
        return json.dumps(value, indent=2, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(value)
