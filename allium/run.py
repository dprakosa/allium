"""A local run: the worker agent works on the task in one staged sandbox; the operator at the terminal is the session's
approver.

The agent loop runs in a worker thread (ConnectOnion ``Agent.input``); this thread relays its events. An
``approval_needed`` event goes to the approver callback, and the answer goes back on the agent's IO, the same shape a
remote ConnectOnion participant's ``APPROVAL_RESPONSE`` takes. Ctrl-C interrupts the turn (the running command's
scope is killed); the operator can then resume with guidance or stop. Nothing is applied here: the run ends with
the changes staged, for review and an explicit ``apply``.
"""

from __future__ import annotations

import queue
import threading
import traceback
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .agent import build_agent
from .errors import AlliumError
from .profile import Profile
from .session import Session, operator
from .text import final_text

RESUME_PROMPT = ("The operator interrupted you{guidance}. Continue the task from where you stopped; re-check the "
                 "current state before acting.")


class RunAborted(AlliumError):
    pass


@dataclass
class RunUI:
    """How a run talks to its operator. Defaults are silent and non-interactive (requests are refused)."""
    approve: Callable[[dict], dict] = lambda event: {"approved": False, "feedback": "no approver is available"}
    event: Callable[[dict], None] = lambda e: None
    note: Callable[[str], None] = lambda text: None           # messages for the operator (e.g. likely secrets)
    resume: Callable[[], str | None] = lambda: None          # guidance to continue with, or None to stop
    interrupt_when: Callable[[dict], bool] | None = None      # interrupt when an event matches
    interrupt_signal: threading.Event | None = None           # set from any thread to interrupt (like Ctrl-C)
    record: Callable[[dict], None] | None = None             # each journal record, as it is written


@dataclass
class RunResult:
    session: Session
    summary: str
    error: str | None
    changes: list[tuple[str, str]] = field(default_factory=list)
    capture_error: str | None = None
    turns: int = 0


def execute(start: Path, task: str, llm, profile: Profile, ui: RunUI | None = None, net: list[str] = (),
            model_label: str = "") -> RunResult:
    from connectonion.network.io import WebSocketIO

    ui = ui or RunUI()
    session, _ws, warnings = Session.open(start)
    if ui.record:
        session.journal.subscribe(ui.record)
    authority = session.authority()
    session.journal.append("run.start", task=task, model=model_label or getattr(llm, "model", "?"),
                           approver=operator(), likely_secrets=warnings)
    for w in warnings:
        ui.note(f"{w} looks like a secret and is readable inside the sandbox")
    with session.live(profile, authority) as live:
        if net:
            req = authority.request(list(net), {"run": task}, requested_by=operator())
            authority.decide(req, operator(), True, "session", "granted on the command line")
        agent = build_agent(live, authority, llm)
        agent.current_session = {"messages": [{"role": "system", "content": agent.system_prompt}], "trace": [],
                                 "turn": 0, "requester": {"participant": operator()}}
        prompt, turns, summary, error = task, 0, "", None
        while True:
            turns += 1
            session.journal.append("turn.start", turn=turns, prompt=prompt)
            io = _SessionIO(WebSocketIO)
            summary, error, interrupted = _turn(agent, prompt, io, ui, session)
            summary = final_text(summary)
            session.journal.append("turn.end", turn=turns, interrupted=interrupted, error=error, summary=summary)
            if interrupted and error is None:
                guidance = ui.resume()
                if guidance is not None:
                    prompt = RESUME_PROMPT.format(guidance=f" and said: {guidance}" if guidance else "")
                    continue
            break
        ch, err = live.changes()
    session.journal.append("run.end", turns=turns, error=error, staged_count=len(ch), capture_error=err)
    return RunResult(session, summary, error, ch, err, turns)


def _SessionIO(base):
    """ConnectOnion's WebSocketIO (interruptible receive, interrupt protocol) with a synchronous event callback.

    The host reads the outgoing log asynchronously; an in-process run needs every message the agent emits as it
    happens, so this overrides the private ``_append_agent_message`` hook all of them pass through. A fresh IO per
    turn: WebSocketIO delivers at most one interrupt per instance."""
    class SessionIO(base):
        def __init__(self):
            super().__init__()
            self.events: queue.Queue[dict] = queue.Queue()

        def _append_agent_message(self, message):
            super()._append_agent_message(message)
            self.events.put(dict(message))
    return SessionIO()


def _turn(agent, prompt: str, io, ui: RunUI, session: Session) -> tuple[str, str | None, bool]:
    agent.io = io
    holder: dict = {}
    interrupted = False

    def work():
        try:
            holder["result"] = agent.input(prompt)
        except BaseException as e:               # surfaced, never swallowed
            holder["error"] = f"{type(e).__name__}: {e}"
            holder["trace"] = traceback.format_exc()

    def interrupt(source: str) -> None:
        nonlocal interrupted
        if not interrupted:
            interrupted = True
            io.request_interrupt()
            session.journal.append("interrupt", source=source)

    t = threading.Thread(target=work, name="allium-agent", daemon=True)
    t.start()
    while t.is_alive() or not io.events.empty():
        try:
            try:
                e = io.events.get(timeout=0.1)
            except queue.Empty:
                if ui.interrupt_signal is not None and ui.interrupt_signal.is_set():
                    ui.interrupt_signal.clear()
                    interrupt("signal")
                continue
            ui.event(e)
            if ui.interrupt_when and ui.interrupt_when(e):
                interrupt("hook")
            if e.get("type") == "approval_needed" and not interrupted:
                io.send_to_agent(ui.approve(e))
        except KeyboardInterrupt:
            if interrupted:
                session.journal.append("run.abort", reason="second Ctrl-C")
                raise RunAborted("stopped") from None
            interrupt("ctrl-c")
    t.join()
    if "error" in holder:
        session.journal.append("agent.error", error=holder["error"], trace=holder.get("trace"))
    return str(holder.get("result") or ""), holder.get("error"), interrupted

