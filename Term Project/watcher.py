"""Background loop that checks the watched folder and starts the agent on new changes.

Every check interval the watcher asks the integrity engine for a change
report. The agent is started only when the folder differs from the baseline
and that state (its root hash) holds a change that has not been investigated
yet, so the same change is never investigated twice, even after the agent
has dealt with part of it. A baseline whose signature fails is
logged as a critical alert. The loop can be started, stopped and asked to
check at once.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable
from enum import StrEnum
from typing import Any

import alerts
import config
from agent import Agent, AgentCancelled, ApprovalCallback, Investigation
from integrity import (
    BaselineMissingError,
    BaselineTamperedError,
    ChangeReport,
    EventCallback,
    IntegrityEngine,
    IntegrityError,
)

STOP_TIMEOUT_SECONDS = 30  # longest wait in stop() for the loop to finish its current step

# investigate(report, cancel) runs one investigation; cancel is set when the watcher stops.
Investigator = Callable[[ChangeReport, threading.Event], Any]


class WatcherEvent(StrEnum):
    """Event types sent to ``on_event``, each noted with the keys of its data.

    The engine's and the agent's own events are passed on as well.
    """

    WATCHER_STARTED = "watcher_started"  # interval
    WATCHER_STOPPED = "watcher_stopped"  # (no data)
    WAITING = "waiting"  # seconds: how long until the next check, unless woken sooner
    CHANGES_DETECTED = "changes_detected"  # the keys of ChangeReport.to_dict()
    INVESTIGATION_FINISHED = "investigation_finished"  # root_hash, result
    INVESTIGATION_FAILED = "investigation_failed"  # root_hash, error
    BASELINE_MISSING = "baseline_missing"  # error
    BASELINE_TAMPERED = "baseline_tampered"  # error
    CHECK_FAILED = "check_failed"  # error


class Watcher:
    """Checks the watched folder on a timer and investigates changes it has not seen."""

    def __init__(
        self,
        engine: IntegrityEngine | None = None,
        investigate: Investigator | None = None,
        approve: ApprovalCallback | None = None,
        interval: float | None = None,
        on_event: EventCallback | None = None,
    ) -> None:
        """Set up the watcher; any argument left out is taken from config.py.

        investigate defaults to running the Claude agent, which asks approve
        before it restores, quarantines or approves anything. on_event gets
        the watcher's, the engine's and the agent's events; it is called from
        the watcher's thread, and an error it raises is ignored.

        Raises ValueError if interval is not above zero.
        """
        self.interval = config.CHECK_INTERVAL_SECONDS if interval is None else interval
        if self.interval <= 0:
            raise ValueError("interval must be above zero")
        self._on_event = on_event
        self.engine = engine or IntegrityEngine(on_event=self._forward)
        self._investigate = investigate or self._run_agent
        self._approve = approve
        # (path, hash) of every change the agent has given a verdict on; "deleted" for deletions
        self._investigated: set[tuple[str, str]] = set()
        self._failed: set[str] = set()  # root hashes whose investigation failed
        self._alerted_tamper = False  # a critical alert is already out for the current tampering
        self._reported_missing = False
        self._lock = threading.Lock()  # one check at a time
        # Set to stop the current loop or check; each start gets a new one, so a
        # stop meant for an old loop can never be undone by starting a new one.
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._forced = False
        self._thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        """True while the background loop is running."""
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Start checking in the background. Does nothing if already running."""
        if self.running:
            return
        self._stop = threading.Event()
        self._wake.clear()
        self._thread = threading.Thread(target=self._loop, args=(self._stop,), name="integrity-watcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop the background loop, cancelling an investigation in progress, and wait for it.

        An investigation waiting on the approval callback ends once that
        callback returns.
        """
        self._stop.set()  # also cancels a check_now() running in another thread
        thread = self._thread
        if thread is None:
            return
        self._wake.set()
        thread.join(STOP_TIMEOUT_SECONDS)
        if not thread.is_alive():
            self._thread = None
        # Otherwise the loop is still finishing a step (an approval dialog may be
        # open); it stays "running" so start() cannot launch a second loop.

    def request_stop(self) -> None:
        """Ask the loop and any investigation to stop, without waiting for them."""
        self._stop.set()
        self._wake.set()

    def reschedule(self) -> None:
        """End the current wait early, so a changed interval applies from now on."""
        if self.running:
            self._wake.set()

    def check_now(self) -> None:
        """Check the folder at once.

        While the loop is running this wakes it and returns immediately; when
        it is not, the check runs here and returns when done. A change whose
        last investigation failed is tried again.
        """
        if self.running:
            self._forced = True
            self._wake.set()
        else:
            self._stop = threading.Event()  # the last one may be set by an earlier stop()
            self._check(retry_failed=True, stop=self._stop)

    def _loop(self, stop: threading.Event) -> None:
        """Check, then wait for the interval or a wake-up, until stop is set."""
        self._emit(WatcherEvent.WATCHER_STARTED, interval=self.interval)
        while not stop.is_set():
            forced, self._forced = self._forced, False
            self._check(retry_failed=forced, stop=stop)
            if stop.is_set():
                break
            interval = self.interval  # read once: the settings may change it meanwhile
            self._emit(WatcherEvent.WAITING, seconds=interval)
            self._wake.wait(interval)
            self._wake.clear()
        self._emit(WatcherEvent.WATCHER_STOPPED)

    def _check(self, retry_failed: bool, stop: threading.Event) -> None:
        """Run one check and start an investigation if the change is new.

        stop is passed to the investigation, which ends early once it is set.
        """
        with self._lock:
            report = self._report()
            if report is None:
                return
            if not report.has_changes:
                # The folder is back to its baseline: a later change, even one
                # seen before, deserves a fresh look.
                self._investigated.clear()
                self._failed.clear()
                return
            root = report.root_hash
            changes = change_set(report)
            if changes <= self._investigated or (root in self._failed and not retry_failed):
                return
            self._emit(WatcherEvent.CHANGES_DETECTED, **report.to_dict())
            try:
                result = self._investigate(report, stop)
            except AgentCancelled:
                return  # stopped by stop(); the change is looked at again next time
            except Exception as exc:  # noqa: BLE001 - any failure must not end the loop
                self._failed.add(root)
                self._emit(WatcherEvent.INVESTIGATION_FAILED, root_hash=root, error=str(exc))
                return
            self._failed.discard(root)
            self._investigated |= changes
            data = result.to_dict() if isinstance(result, Investigation) else result
            self._emit(WatcherEvent.INVESTIGATION_FINISHED, root_hash=root, result=data)

    def _report(self) -> ChangeReport | None:
        """Ask the engine for a change report; on failure, report it and return None."""
        try:
            report = self.engine.check()
        except BaselineTamperedError as exc:
            if not self._alerted_tamper:
                self._alerted_tamper = True
                self._raise_tamper_alert(exc)
            return None
        except BaselineMissingError as exc:
            if not self._reported_missing:
                self._reported_missing = True
                self._emit(WatcherEvent.BASELINE_MISSING, error=str(exc))
            return None
        except (IntegrityError, config.ConfigError, OSError) as exc:
            self._emit(WatcherEvent.CHECK_FAILED, error=str(exc))
            return None
        self._alerted_tamper = False
        self._reported_missing = False
        return report

    def _raise_tamper_alert(self, exc: BaselineTamperedError) -> None:
        """Log a critical alert that the baseline's signature failed, and announce it."""
        try:
            alerts.log_alert(
                "critical",
                "The baseline's signature check failed: the record of known-good files may have been altered.",
                details=str(exc),
            )
        except OSError as log_error:
            self._emit(WatcherEvent.CHECK_FAILED, error=f"Could not write the alert log: {log_error}")
        self._emit(WatcherEvent.BASELINE_TAMPERED, error=str(exc))

    def _run_agent(self, report: ChangeReport, cancel: threading.Event) -> Investigation:
        """Investigate a change with the Claude agent in this thread."""
        agent = Agent(on_event=self._forward, approve=self._approve)
        changed = [*report.added, *report.modified, *report.deleted]
        return asyncio.run(agent.investigate(changed, cancel))

    def _forward(self, event_type: str, data: dict[str, Any]) -> None:
        """Pass an engine or agent event on to on_event.

        A failing callback must not stop a check or an investigation half-way,
        so its errors are ignored.
        """
        if self._on_event is None:
            return
        try:
            self._on_event(event_type, data)
        except Exception:  # noqa: BLE001 - the display's problem, not the watcher's
            pass

    def _emit(self, event: WatcherEvent, **data: Any) -> None:
        """Send a watcher event to on_event, if there is one."""
        self._forward(event.value, data)


def change_set(report: ChangeReport) -> set[tuple[str, str]]:
    """Return each change in a report as (path, current hash), with "deleted" for deletions."""
    return {(path, report.current_hashes[path]) for path in (*report.added, *report.modified)} | {
        (path, "deleted") for path in report.deleted
    }
