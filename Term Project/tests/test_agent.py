"""Tests for agent.py: the tool-use loop, approvals, limits and the verdict.

A scripted stand-in replaces the Anthropic client and another the MCP
session, so no test talks to the API. The tool definitions are the real ones
from mcp_server.py. One test starts the real MCP server over stdio.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from mcp import StdioServerParameters
from mcp.shared.exceptions import McpError
from mcp.types import ErrorData

import agent
import config
import mcp_server
from agent import Agent, AgentCancelled, AgentError, AgentEvent, input_problem

REAL_TOOLS = asyncio.run(mcp_server.mcp.list_tools())


# ------------------------------------------------------------- stand-ins


def text_block(text: str) -> SimpleNamespace:
    """A text content block."""
    return SimpleNamespace(type="text", text=text)


def tool_block(name: str, arguments: Any, block_id: str = "") -> SimpleNamespace:
    """A tool_use content block."""
    return SimpleNamespace(type="tool_use", id=block_id or f"call-{name}", name=name, input=arguments)


def verdict_text(*files: dict[str, Any], summary: str = "Checked.") -> str:
    """The JSON a final reply carries."""
    return json.dumps({"summary": summary, "files": list(files)})


def file_entry(path: str, verdict: str = "benign", confidence: float = 0.9, action: str = "approve") -> dict[str, Any]:
    """One file's entry in the final JSON."""
    return {"path": path, "verdict": verdict, "confidence": confidence, "reasons": ["seen"], "recommended_action": action}


@dataclass
class Reply:
    """One scripted model reply: its stream events, final content and stop reason."""

    content: list[Any]
    stop_reason: str = "end_turn"
    events: list[Any] = field(default_factory=list)
    error: Exception | None = None


def tool_reply(*blocks: SimpleNamespace) -> Reply:
    """A reply that calls tools."""
    return Reply(list(blocks), "tool_use")


def final_reply(text: str) -> Reply:
    """A reply that gives the verdict."""
    return Reply([text_block(text)])


class FakeStream:
    """Plays one Reply as the SDK's async message stream would."""

    def __init__(self, reply: Reply) -> None:
        """Remember the reply to play."""
        self.reply = reply

    async def __aenter__(self) -> FakeStream:
        """Open the stream."""
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        """Close the stream."""

    def __aiter__(self) -> Any:
        """Iterate the reply's events."""
        return self._events()

    async def _events(self) -> Any:
        """Yield each event, then raise the reply's error if it has one."""
        for event in self.reply.events:
            yield event
        if self.reply.error is not None:
            raise self.reply.error

    async def get_final_message(self) -> SimpleNamespace:
        """Return the finished message."""
        return SimpleNamespace(content=self.reply.content, stop_reason=self.reply.stop_reason)


class FakeClient:
    """Stands in for anthropic.AsyncAnthropic, answering with scripted replies."""

    def __init__(self, *replies: Reply) -> None:
        """Queue the replies to give, in order."""
        self.replies = list(replies)
        self.requests: list[dict[str, Any]] = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(stream=self.stream))

    def stream(self, **request: Any) -> FakeStream:
        """Record the request, with a copy of its messages, and play the next reply."""
        self.requests.append({**request, "messages": list(request["messages"])})
        if not self.replies:
            raise AssertionError("The agent asked for more replies than the test scripted.")
        return FakeStream(self.replies.pop(0))


class FakeSession:
    """Stands in for an MCP ClientSession with the real tool list."""

    def __init__(self, results: dict[str, str] | None = None, error: Exception | None = None) -> None:
        """Set what each tool returns, and an error every call raises if given."""
        self.results = results or {}
        self.error = error
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def list_tools(self) -> SimpleNamespace:
        """Return the real server's tools."""
        return SimpleNamespace(tools=REAL_TOOLS)

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> SimpleNamespace:
        """Record the call and return its scripted text."""
        self.calls.append((name, arguments))
        if self.error is not None:
            raise self.error
        return SimpleNamespace(content=[text_block(self.results.get(name, f"{name} done"))], isError=False)


class Recorder:
    """Collects on_event calls."""

    def __init__(self) -> None:
        """Start with no events."""
        self.events: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, event_type: str, data: dict[str, Any]) -> None:
        """Record one event."""
        self.events.append((event_type, data))

    def types(self) -> list[str]:
        """The event types in order."""
        return [event_type for event_type, _ in self.events]

    def of(self, event_type: str) -> list[dict[str, Any]]:
        """The data of every event of one type."""
        return [data for kind, data in self.events if kind == event_type]


class Approver:
    """An approval callback that gives a fixed answer and records what it was asked."""

    def __init__(self, answer: bool) -> None:
        """Set the answer to give."""
        self.answer = answer
        self.asked: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, name: str, arguments: dict[str, Any]) -> bool:
        """Record the question and answer it."""
        self.asked.append((name, arguments))
        return self.answer


def run(agent_: Agent, session: FakeSession, changed: tuple[str, ...] = (), cancel: threading.Event | None = None) -> agent.Investigation:
    """Run the agent's loop to the end."""
    return asyncio.run(agent_.run(session, changed, cancel))


def make_agent(client: FakeClient, **options: Any) -> tuple[Agent, Recorder]:
    """An agent with the fake client and an event recorder."""
    events = Recorder()
    return Agent(client=client, on_event=events, **options), events


def tool_results(request: dict[str, Any]) -> list[dict[str, Any]]:
    """The tool results sent in a request's last message."""
    return [part for part in request["messages"][-1]["content"] if part["type"] == "tool_result"]


# ------------------------------------------------------------- the loop


def test_investigation_runs_tools_and_returns_verdicts() -> None:
    """The loop runs each tool the model calls, feeds results back and reads the verdict."""
    client = FakeClient(
        tool_reply(tool_block("check_integrity", {})),
        tool_reply(tool_block("scan_file", {"path": "auth.py"}), tool_block("get_file_diff", {"path": "auth.py"})),
        final_reply(verdict_text(file_entry("auth.py", "malicious", 0.95, "restore"))),
    )
    session = FakeSession({"scan_file": "no matches"})
    agent_, events = make_agent(client)
    result = run(agent_, session, ("auth.py",))

    assert session.calls == [("check_integrity", {}), ("scan_file", {"path": "auth.py"}), ("get_file_diff", {"path": "auth.py"})]
    assert result.turns == 3
    assert [v.to_dict() for v in result.verdicts] == [
        {"path": "auth.py", "verdict": "malicious", "confidence": 0.95, "reasons": ["seen"], "recommended_action": "restore"}
    ]
    second = tool_results(client.requests[2])
    assert [r["tool_use_id"] for r in second] == ["call-scan_file", "call-get_file_diff"]
    assert second[0]["content"] == "no matches" and second[0]["is_error"] is False
    assert client.requests[1]["messages"][1]["role"] == "assistant"
    assert events.types()[0] == AgentEvent.AGENT_STARTED
    assert events.types()[-1] == AgentEvent.DONE
    assert events.of(AgentEvent.DONE)[0]["ok"] is True
    assert events.of(AgentEvent.VERDICT) == [result.verdicts[0].to_dict()]
    assert [d["name"] for d in events.of(AgentEvent.TOOL_CALL)] == ["check_integrity", "scan_file", "get_file_diff"]


def test_request_settings() -> None:
    """Each request streams with the chosen model, adaptive thinking, the verdict schema and the safe prompt."""
    client = FakeClient(final_reply(verdict_text()))
    agent_, _ = make_agent(client)
    run(agent_, FakeSession())
    request = client.requests[0]
    assert request["model"] == config.AGENT_MODEL == "claude-sonnet-5-5"
    assert request["thinking"] == {"type": "adaptive", "display": "summarized"}
    assert request["output_config"]["format"] == {"type": "json_schema", "schema": agent.VERDICT_SCHEMA}
    assert request["output_config"]["effort"] == config.AGENT_EFFORT
    assert request["fallbacks"] == "default" and request["betas"] == [agent.FALLBACK_BETA]
    assert "tool_choice" not in request
    assert {tool["name"] for tool in request["tools"]} == {tool.name for tool in REAL_TOOLS}
    assert all(tool["eager_input_streaming"] for tool in request["tools"])
    assert "untrusted data" in request["system"] and '"not found"' in request["system"]
    assert "not that it is clean" in request["system"]


def test_model_comes_from_settings() -> None:
    """A model saved in settings.json is used, without fallbacks it does not support."""
    config.save_settings({config.AGENT_MODEL_SETTING: "claude-haiku-5-5"})
    client = FakeClient(final_reply(verdict_text()))
    agent_, _ = make_agent(client)
    run(agent_, FakeSession())
    assert client.requests[0]["model"] == "claude-haiku-5-5"
    assert "fallbacks" not in client.requests[0] and "betas" not in client.requests[0]


def test_thinking_and_text_are_streamed_as_events() -> None:
    """Thinking summaries and reply text are passed on piece by piece."""
    reply = final_reply(verdict_text())
    reply.events = [
        SimpleNamespace(type="thinking", thinking="Looking"),
        SimpleNamespace(type="text", text='{"summary"'),
        SimpleNamespace(type="content_block_stop"),
    ]
    agent_, events = make_agent(FakeClient(reply))
    run(agent_, FakeSession())
    assert events.of(AgentEvent.THINKING) == [{"text": "Looking"}]
    assert events.of(AgentEvent.TEXT) == [{"text": '{"summary"'}]


def test_files_without_a_verdict_need_manual_review() -> None:
    """A changed file the model left out is reported for a person to review."""
    client = FakeClient(final_reply(verdict_text(file_entry("a.py"))))
    agent_, _ = make_agent(client)
    result = run(agent_, FakeSession(), ("a.py", "b.py"))
    missing = result.verdicts[1]
    assert (missing.path, missing.verdict, missing.recommended_action, missing.confidence) == ("b.py", "suspicious", "manual_review", 0.0)


@pytest.mark.parametrize(("given", "kept"), [(1.7, 1.0), (-2, 0.0), (0.4, 0.4)])
def test_confidence_is_kept_between_0_and_1(given: float, kept: float) -> None:
    """An out-of-range confidence is clamped rather than passed on."""
    client = FakeClient(final_reply(verdict_text(file_entry("a.py", confidence=given))))
    agent_, _ = make_agent(client)
    assert run(agent_, FakeSession()).verdicts[0].confidence == kept


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        json.dumps({"files": []}),
        verdict_text(file_entry("a.py", verdict="fine")),
        verdict_text(file_entry("a.py", action="delete")),
        verdict_text({**file_entry("a.py"), "confidence": "high"}),
        verdict_text({**file_entry("a.py"), "reasons": "one reason"}),
    ],
)
def test_unusable_verdict_is_an_error(text: str) -> None:
    """A final reply that is not a valid verdict fails the investigation and says so."""
    agent_, events = make_agent(FakeClient(final_reply(text)))
    with pytest.raises(AgentError, match="not a valid verdict"):
        run(agent_, FakeSession())
    assert events.of(AgentEvent.DONE)[0]["ok"] is False


@pytest.mark.parametrize(("stop_reason", "message"), [("refusal", "declined"), ("max_tokens", "cut off")])
def test_refusal_and_truncation_stop_the_investigation(stop_reason: str, message: str) -> None:
    """A refused or cut-off reply is never treated as a verdict or run as a tool call."""
    reply = Reply([tool_block("restore_file", {"path": "a.py"})], stop_reason)
    session = FakeSession()
    agent_, _ = make_agent(FakeClient(reply), approve=Approver(True))
    with pytest.raises(AgentError, match=message):
        run(agent_, session)
    assert session.calls == []


def test_paused_turn_is_continued() -> None:
    """A paused reply is sent back so the model can carry on."""
    client = FakeClient(Reply([text_block("")], "pause_turn"), final_reply(verdict_text()))
    agent_, _ = make_agent(client)
    assert run(agent_, FakeSession()).turns == 2
    assert client.requests[1]["messages"][-1]["role"] == "assistant"


def test_cancel_stops_before_the_next_reply() -> None:
    """Setting cancel ends the investigation without asking the model again."""
    cancel = threading.Event()
    cancel.set()
    client = FakeClient(final_reply(verdict_text()))
    agent_, events = make_agent(client)
    with pytest.raises(AgentCancelled):
        run(agent_, FakeSession(), cancel=cancel)
    assert client.requests == []
    assert events.of(AgentEvent.DONE)[0]["ok"] is False


def test_unreadable_tool_input_is_asked_for_again() -> None:
    """A reply whose tool input could not be parsed is requested again, a limited number of times."""
    broken = Reply([], error=ValueError(agent.TOOL_JSON_ERROR + " from model"))
    client = FakeClient(broken, final_reply(verdict_text()))
    agent_, _ = make_agent(client)
    assert run(agent_, FakeSession()).turns == 1
    assert len(client.requests) == 2

    always_broken = FakeClient(*[Reply([], error=ValueError(agent.TOOL_JSON_ERROR + " from model")) for _ in range(agent.STREAM_RETRIES + 1)])
    agent_, _ = make_agent(always_broken)
    with pytest.raises(AgentError, match="could not be read"):
        run(agent_, FakeSession())


# ------------------------------------------------------------- limits


def test_last_turn_forbids_tools_and_asks_for_the_verdict() -> None:
    """At the turn limit the model is told to answer and can no longer call tools."""
    client = FakeClient(tool_reply(tool_block("check_integrity", {})), final_reply(verdict_text()))
    agent_, _ = make_agent(client, max_turns=2)
    run(agent_, FakeSession())
    assert "tool_choice" not in client.requests[0]
    assert client.requests[1]["tool_choice"] == {"type": "none"}
    assert client.requests[1]["messages"][-1]["content"][-1] == {"type": "text", "text": agent.LAST_TURN_NOTE}


def test_no_verdict_within_the_turn_limit_is_an_error() -> None:
    """If the model still has not answered after the last turn, the investigation fails."""
    client = FakeClient(tool_reply(tool_block("check_integrity", {})))
    session = FakeSession()
    agent_, _ = make_agent(client, max_turns=1)
    with pytest.raises(AgentError, match="No verdict after 1 turns"):
        run(agent_, session)
    assert session.calls == []  # tools asked for on the last turn are not run


def test_long_tool_results_are_cut() -> None:
    """Tool results longer than the limit are shortened, with a note of how much was dropped."""
    client = FakeClient(tool_reply(tool_block("read_file", {"path": "a.py"})), final_reply(verdict_text()))
    agent_, events = make_agent(client, max_result_chars=100)
    run(agent_, FakeSession({"read_file": "x" * 250}))
    content = tool_results(client.requests[1])[0]["content"]
    assert content.startswith("x" * 100) and "x" * 101 not in content
    assert "150 more characters not shown" in content
    assert events.of(AgentEvent.TOOL_RESULT)[0]["content"] == content


@pytest.mark.parametrize("option", ["max_turns", "max_result_chars"])
def test_limits_must_be_positive(option: str) -> None:
    """A limit below 1 is refused."""
    with pytest.raises(ValueError):
        Agent(client=FakeClient(), **{option: 0})


# ------------------------------------------------------------- approvals


@pytest.mark.parametrize(
    ("name", "arguments"),
    [
        ("restore_file", {"path": "a.py", "reason": "backdoor"}),
        ("quarantine_file", {"path": "new.py", "reason": "webshell"}),
        ("approve_changes", {"paths": ["a.py"], "reason": "benign"}),
    ],
)
def test_denied_actions_do_not_run(name: str, arguments: dict[str, Any]) -> None:
    """A folder-changing tool the user denies is not run, and the model is told so."""
    client = FakeClient(tool_reply(tool_block(name, arguments)), final_reply(verdict_text()))
    approver = Approver(False)
    session = FakeSession()
    agent_, events = make_agent(client, approve=approver)
    run(agent_, session)
    assert session.calls == []
    assert approver.asked == [(name, arguments)]
    result = tool_results(client.requests[1])[0]
    assert result["content"] == agent.DENIED_NOTE and result["is_error"] is True
    assert events.of(AgentEvent.AWAITING_APPROVAL) == [{"id": f"call-{name}", "name": name, "input": arguments}]
    assert events.of(AgentEvent.TOOL_RESULT)[0]["denied"] is True
    assert events.types().index(AgentEvent.AWAITING_APPROVAL) < events.types().index(AgentEvent.TOOL_RESULT)


def test_approved_actions_run() -> None:
    """A folder-changing tool the user approves runs as asked."""
    client = FakeClient(tool_reply(tool_block("restore_file", {"path": "a.py"})), final_reply(verdict_text()))
    session = FakeSession({"restore_file": "restored"})
    agent_, events = make_agent(client, approve=Approver(True))
    run(agent_, session)
    assert session.calls == [("restore_file", {"path": "a.py"})]
    assert tool_results(client.requests[1])[0]["content"] == "restored"
    assert events.of(AgentEvent.TOOL_RESULT)[0]["denied"] is False


def test_without_an_approver_actions_are_refused() -> None:
    """With no approval callback, folder-changing tools never run."""
    client = FakeClient(tool_reply(tool_block("quarantine_file", {"path": "x.py"})), final_reply(verdict_text()))
    session = FakeSession()
    agent_, events = make_agent(client)
    run(agent_, session)
    assert session.calls == []
    assert tool_results(client.requests[1])[0]["content"] == agent.NO_APPROVER_NOTE
    assert events.of(AgentEvent.AWAITING_APPROVAL) == []


def test_only_answers_of_true_count_as_approval() -> None:
    """A callback returning something other than True, such as a string, does not approve."""
    client = FakeClient(tool_reply(tool_block("restore_file", {"path": "a.py"})), final_reply(verdict_text()))
    session = FakeSession()
    agent_, _ = make_agent(client, approve=Approver("yes"))  # type: ignore[arg-type]
    run(agent_, session)
    assert session.calls == []


def test_read_only_tools_need_no_approval() -> None:
    """Investigation tools run without asking the user."""
    client = FakeClient(tool_reply(tool_block("lookup_file_hash", {"path": "a.py"})), final_reply(verdict_text()))
    approver = Approver(False)
    session = FakeSession()
    agent_, _ = make_agent(client, approve=approver)
    run(agent_, session)
    assert session.calls == [("lookup_file_hash", {"path": "a.py"})] and approver.asked == []


# ------------------------------------------------------------- bad tool calls


@pytest.mark.parametrize(
    ("name", "arguments", "problem"),
    [
        ("scan_file", {}, "missing path"),
        ("scan_file", {"path": 5}, "path has the wrong type"),
        ("scan_file", "auth.py", "must be a JSON object"),
        ("delete_everything", {}, "unknown tool"),
    ],
)
def test_invalid_tool_calls_are_not_run(name: str, arguments: Any, problem: str) -> None:
    """A call with arguments that do not fit the tool, or to a tool that doesn't exist, is refused."""
    client = FakeClient(tool_reply(tool_block(name, arguments)), final_reply(verdict_text()))
    session = FakeSession()
    agent_, _ = make_agent(client, approve=Approver(True))
    run(agent_, session)
    assert session.calls == []
    result = tool_results(client.requests[1])[0]
    assert problem in result["content"] and result["is_error"] is True


def test_tool_errors_go_back_to_the_model() -> None:
    """An MCP error from a tool becomes an error result instead of ending the investigation."""
    client = FakeClient(tool_reply(tool_block("scan_file", {"path": "a.py"})), final_reply(verdict_text()))
    session = FakeSession(error=McpError(ErrorData(code=-1, message="server hiccup")))
    agent_, _ = make_agent(client)
    run(agent_, session)
    result = tool_results(client.requests[1])[0]
    assert "server hiccup" in result["content"] and result["is_error"] is True


SCHEMA = {
    "type": "object",
    "properties": {
        "path": {"type": "string"},
        "version": {"type": "string", "enum": ["current", "baseline"]},
        "paths": {"anyOf": [{"type": "array", "items": {"type": "string"}}, {"type": "null"}]},
        "count": {"type": "integer"},
    },
    "required": ["path"],
    "additionalProperties": False,
}


@pytest.mark.parametrize(
    ("arguments", "ok"),
    [
        ({"path": "a"}, True),
        ({"path": "a", "version": "baseline", "paths": None, "count": 3}, True),
        ({"path": "a", "paths": ["x", "y"]}, True),
        ({"path": "a", "version": "other"}, False),
        ({"path": "a", "paths": ["x", 2]}, False),
        ({"path": "a", "count": True}, False),
        ({"path": "a", "count": 1.5}, False),
        ({"path": "a", "extra": 1}, False),
        ({}, False),
        (["a"], False),
    ],
)
def test_input_problem(arguments: Any, ok: bool) -> None:
    """Arguments are checked for presence, type, allowed values and unknown names."""
    assert (input_problem(SCHEMA, arguments) is None) is ok


def test_real_tool_schemas_accept_good_calls() -> None:
    """The check agrees with the server's own schemas for ordinary calls."""
    schemas = {tool.name: tool.inputSchema for tool in REAL_TOOLS}
    assert input_problem(schemas["approve_changes"], {"paths": None, "reason": "ok"}) is None
    assert input_problem(schemas["approve_changes"], {}) is None
    assert input_problem(schemas["read_file"], {"path": "a.py", "version": "baseline"}) is None
    assert input_problem(schemas["log_alert"], {"severity": "high", "summary": "s", "paths": ["a"]}) is None


# ------------------------------------------------------------- real server


def test_investigate_starts_the_real_server(tmp_path: Path) -> None:
    """investigate() starts mcp_server.py over stdio and runs the model's tool calls on it."""
    env = {**os.environ, "USERPROFILE": str(tmp_path), "HOME": str(tmp_path)}  # keep its data folder temporary
    server = StdioServerParameters(command=sys.executable, args=[str(agent.SERVER_SCRIPT)], env=env)
    client = FakeClient(tool_reply(tool_block("check_integrity", {})), final_reply(verdict_text()))
    events = Recorder()
    agent_ = Agent(client=client, on_event=events, server=server)
    asyncio.run(agent_.investigate())
    started = events.of(AgentEvent.AGENT_STARTED)[0]
    assert "check_integrity" in started["tools"] and "restore_file" in started["tools"]
    result = events.of(AgentEvent.TOOL_RESULT)[0]
    assert result["is_error"] is True and "baseline" in result["content"].lower()  # none in the temporary folder
    assert not (tmp_path / ".code-integrity-monitor" / "baseline.json").exists()


def test_server_parameters_use_this_python() -> None:
    """The server is started with the interpreter running the agent, from the project folder."""
    params = agent.server_parameters()
    assert params.command == sys.executable
    assert params.args == [str(config.PROJECT_DIR / "mcp_server.py")]
    assert params.cwd == str(config.PROJECT_DIR)


def test_a_failing_approval_callback_counts_as_a_denial() -> None:
    """If the approval dialog breaks, the action is refused and the investigation carries on."""

    def broken(name: str, arguments: dict[str, Any]) -> bool:
        """Fail as a closed dialog might."""
        raise RuntimeError("dialog closed")

    client = FakeClient(tool_reply(tool_block("approve_changes", {"paths": ["auth.py"]})), final_reply(verdict_text()))
    session = FakeSession()
    agent_, events = make_agent(client, approve=broken)
    run(agent_, session)
    assert session.calls == []
    assert tool_results(client.requests[1])[0]["content"] == agent.DENIED_NOTE
    assert events.of(AgentEvent.DONE)[0]["ok"] is True


# ------------------------------------------------------------- hardening


def real_server(tmp_path: Path) -> StdioServerParameters:
    """Parameters for the real MCP server with its data folder inside tmp_path."""
    env = {**os.environ, "USERPROFILE": str(tmp_path), "HOME": str(tmp_path)}
    return StdioServerParameters(command=sys.executable, args=[str(agent.SERVER_SCRIPT)], env=env)


def test_investigate_raises_the_error_itself_not_a_group(tmp_path: Path) -> None:
    """Errors from inside the MCP client's task groups reach the caller unwrapped."""
    cancel = threading.Event()
    cancel.set()
    agent_ = Agent(client=FakeClient(), on_event=Recorder(), server=real_server(tmp_path))
    with pytest.raises(AgentCancelled):
        asyncio.run(agent_.investigate(cancel=cancel))

    refusing = FakeClient(Reply([], "refusal"))
    agent_ = Agent(client=refusing, on_event=Recorder(), server=real_server(tmp_path))
    with pytest.raises(AgentError, match="declined"):
        asyncio.run(agent_.investigate())


def test_cancel_during_a_reply_stops_the_stream() -> None:
    """Setting cancel while a reply streams ends the investigation before any tool runs."""
    cancel = threading.Event()
    events = Recorder()

    def on_event(event_type: str, data: dict[str, Any]) -> None:
        """Record the event, and stop the investigation at the first streamed text."""
        events(event_type, data)
        if event_type == AgentEvent.TEXT:
            cancel.set()

    reply = Reply([tool_block("check_integrity", {})], "tool_use", events=[text_block("a"), text_block("b")])
    session = FakeSession()
    agent_ = Agent(client=FakeClient(reply), on_event=on_event)
    with pytest.raises(AgentCancelled):
        run(agent_, session, cancel=cancel)
    assert session.calls == []
    assert len(events.of(AgentEvent.TEXT)) == 1


def test_cancel_while_waiting_for_approval_runs_nothing() -> None:
    """An approval given after cancel was set does not run the action."""
    cancel = threading.Event()

    def approve_then_cancel(name: str, arguments: dict[str, Any]) -> bool:
        """Approve, but stop the investigation at the same time."""
        cancel.set()
        return True

    client = FakeClient(tool_reply(tool_block("restore_file", {"path": "auth.py"})))
    session = FakeSession()
    agent_, _ = make_agent(client, approve=approve_then_cancel)
    with pytest.raises(AgentCancelled):
        run(agent_, session, cancel=cancel)
    assert session.calls == []


def test_other_value_errors_are_not_retried() -> None:
    """Only the SDK's unreadable-tool-input error is retried; any other ValueError ends the run."""
    client = FakeClient(Reply([], error=ValueError("something else")), final_reply(verdict_text()))
    agent_, _ = make_agent(client)
    with pytest.raises(ValueError, match="something else"):
        run(agent_, FakeSession())
    assert len(client.requests) == 1


def test_fallback_drops_the_declining_models_work() -> None:
    """After a mid-reply fallback, only the final model's tool calls run and only safe blocks are echoed."""
    declined = [
        SimpleNamespace(type="thinking", thinking="t", signature="s"),
        text_block("first"),
        tool_block("restore_file", {"path": "auth.py"}, "early"),
        SimpleNamespace(type="fallback", from_="a", to="b", trigger="refusal"),
        tool_block("check_integrity", {}, "late"),
    ]
    client = FakeClient(Reply(declined, "tool_use"), final_reply(verdict_text()))
    session = FakeSession()
    agent_, _ = make_agent(client)
    run(agent_, session)
    assert session.calls == [("check_integrity", {})]
    echoed = client.requests[1]["messages"][-2]["content"]
    assert [block.type for block in echoed] == ["text", "fallback", "tool_use"]
    assert [result["tool_use_id"] for result in tool_results(client.requests[1])] == ["late"]


def test_unknown_arguments_are_refused_for_every_tool() -> None:
    """Arguments a tool does not take are refused even when its schema does not forbid them."""
    client = FakeClient(tool_reply(tool_block("check_integrity", {"force": True})), final_reply(verdict_text()))
    session = FakeSession()
    agent_, _ = make_agent(client)
    run(agent_, session)
    assert session.calls == []
    assert "unknown argument force" in tool_results(client.requests[1])[0]["content"]


@pytest.mark.parametrize("arguments", [{}, {"paths": None}, {"paths": []}])
def test_approving_everything_at_once_is_refused(arguments: dict[str, Any]) -> None:
    """approve_changes needs an explicit list of paths; the user is not even asked otherwise."""
    approver = Approver(True)
    client = FakeClient(tool_reply(tool_block("approve_changes", arguments)), final_reply(verdict_text()))
    session = FakeSession()
    agent_, _ = make_agent(client, approve=approver)
    run(agent_, session)
    assert approver.asked == [] and session.calls == []


def test_a_denied_call_is_not_asked_again() -> None:
    """Repeating an action the user refused is refused without asking again."""
    approver = Approver(False)
    call = {"path": "auth.py"}
    client = FakeClient(
        tool_reply(tool_block("restore_file", call, "one")),
        tool_reply(tool_block("restore_file", call, "two")),
        final_reply(verdict_text()),
    )
    agent_, _ = make_agent(client, approve=approver)
    run(agent_, FakeSession())
    assert len(approver.asked) == 1
    assert tool_results(client.requests[2])[0]["content"] == agent.REPEATED_NOTE


def test_passwords_are_hidden_in_events() -> None:
    """The password sent to the breach check never appears in an event."""
    client = FakeClient(
        tool_reply(tool_block("check_password_breach", {"password": "hunter2"})), final_reply(verdict_text())
    )
    session = FakeSession()
    agent_, events = make_agent(client)
    run(agent_, session)
    assert session.calls == [("check_password_breach", {"password": "hunter2"})]
    assert "hunter2" not in repr(events.events)
    assert events.of(AgentEvent.TOOL_CALL)[0]["input"] == {"password": agent.HIDDEN}


def test_tools_not_marked_read_only_need_approval() -> None:
    """A tool the server does not mark as harmless is treated like the approval tools."""
    plain = SimpleNamespace(annotations=None)
    read_only = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=True, destructiveHint=None))
    additive = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False, destructiveHint=False))
    writer = SimpleNamespace(annotations=SimpleNamespace(readOnlyHint=False, destructiveHint=True))
    assert agent._may_change_things(plain) and agent._may_change_things(writer)
    assert not agent._may_change_things(read_only) and not agent._may_change_things(additive)


def test_duplicate_verdicts_are_merged() -> None:
    """Two entries for one file become one: the worse verdict, and manual_review if they disagree."""
    text = verdict_text(
        file_entry("a.py"),
        file_entry("a\\b.py", "malicious", 0.8, "quarantine"),
        file_entry("a.py", "suspicious", 0.6, "manual_review"),
    )
    agent_, _ = make_agent(FakeClient(final_reply(text)))
    result = run(agent_, FakeSession(), ("a.py", "a/b.py"))
    by_path = {verdict.path: verdict for verdict in result.verdicts}
    assert set(by_path) == {"a.py", "a/b.py"}
    assert by_path["a.py"].verdict == "suspicious"
    assert by_path["a.py"].recommended_action == "manual_review"
    assert by_path["a.py"].confidence == 0.6
    assert by_path["a/b.py"].verdict == "malicious"
