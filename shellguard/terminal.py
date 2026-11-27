"""The interactive Human–Agent client for `shellguard investigate`, on connectonion.connect().

The operator's RemoteAgent sends the task (INPUT). ConnectOnion streams the
turn back, and this module prints it from ``RemoteAgent.ui``. ConnectOnion
calls ``on_approval`` for every ``approval_needed``: the operator answers at
the terminal, and the reply travels as a signed APPROVAL_RESPONSE. Ctrl-C
calls ``RemoteAgent.stop()`` (INTERRUPT); the operator can then resume, which
sends another INPUT in the same ConnectOnion session.
"""

from __future__ import annotations

import sys
import threading
import time
from typing import Optional, TextIO

from .agent.approvers import TerminalApprover
from .remote import parse_verification
from .runtime import RESUME_PROMPT, ShellGuardAgent

DIM, BOLD, RED, GREEN, YELLOW, RESET = "\033[2m", "\033[1m", "\033[31m", "\033[32m", "\033[33m", "\033[0m"


def _short(text: str, n: int = 600) -> str:
    text = (text or "").rstrip()
    return text if len(text) <= n else text[:n] + f"… [{len(text) - n} more chars]"


class Printer:
    """Prints new RemoteAgent.ui items (ConnectOnion's client-side view of the event stream)."""

    def __init__(self, out: TextIO = sys.stdout):
        self.out = out
        self.color = out.isatty()
        self.done: set = set()

    def c(self, code: str, s: str) -> str:
        return f"{code}{s}{RESET}" if self.color else s

    def update(self, ui: list) -> None:
        for item in list(ui):
            key = (item.get("id"), item.get("status"))
            if key in self.done:
                continue
            t = item.get("type")
            if t == "tool_call" and item.get("status") in ("done", "error"):
                args = {k: v for k, v in (item.get("args") or {}).items() if k != "summary"}
                shown = args.get("command") or args.get("path") or args or ""
                self.out.write(self.c(BOLD, f"→ {item.get('name')}") + f" {shown}\n")
                res = str(item.get("result") or "")
                code = RED if ("DENIED" in res or res.rstrip().endswith("permission denied")) else DIM
                self.out.write(self.c(code, _short(res)) + "\n")
                self.done.add(key)
            elif t == "approval_needed":
                self.out.write(self.c(YELLOW, f"⏸ approval requested: {item.get('tool')}") + "\n")
                self.done.add(key)
        self.out.flush()


def summarize(result: str, out: TextIO = sys.stdout) -> bool:
    """Print the agent's report and ShellGuard's verification trailer. Returns verification passed."""
    text = result.split(ShellGuardAgent.TRAILER, 1)[0].strip()
    v = parse_verification(result) or {}
    p = Printer(out)
    out.write("\n" + p.c(BOLD, "Agent report: ") + _short(text, 2000) + "\n")
    for name, chk in (v.get("checks") or {}).items():
        mark = p.c(GREEN, "pass") if chk.get("ok") else p.c(RED, "FAIL")
        out.write(f"  [{mark}] {name}" + (f" status={chk.get('status')}" if name == "health" else "") + "\n")
    if v:
        out.write(("Verified: " + (p.c(GREEN, "resolved") if v.get("passed") else p.c(RED, "not resolved")))
                  + f"  (audit head {str(v.get('audit_head'))[:16]}…)\n")
    return bool(v.get("passed"))


def drive(remote, task: str, *, label: str = "operator", timeout: float = 900.0,
          out: TextIO = sys.stdout, on_turn=None) -> Optional[str]:
    """Interactive loop: input, live progress, approvals at the terminal, Ctrl-C → stop, optional resume."""
    printer = Printer(out)
    approver = TerminalApprover(label, stdout=out)
    prompt: Optional[str] = task
    result: Optional[str] = None
    while prompt is not None:
        box: dict = {}

        def work(p=prompt):
            try:
                box["response"] = remote.input(p, timeout=timeout, on_approval=approver)
            except BaseException as e:  # surfaced below
                box["error"] = e

        t = threading.Thread(target=work, daemon=True)
        t.start()
        interrupted = False
        while t.is_alive():
            try:
                printer.update(remote.ui)
                time.sleep(0.3)
            except KeyboardInterrupt:
                if interrupted:
                    out.write("! second Ctrl-C: leaving; the turn may still be stopping on the host\n")
                    return result
                interrupted = True
                out.write("! interrupt sent (ConnectOnion INTERRUPT); Ctrl-C again to leave\n")
                threading.Thread(target=remote.stop, daemon=True).start()
        printer.update(remote.ui)
        if "error" in box:
            raise box["error"]
        result = box["response"].text
        if on_turn:
            on_turn(remote, result)
        if interrupted:
            out.write("Interrupted. Resume in the same ConnectOnion session? [y/N] ")
            out.flush()
            prompt = RESUME_PROMPT if sys.stdin.readline().strip().lower() in ("y", "yes") else None
        else:
            prompt = None
    return result
