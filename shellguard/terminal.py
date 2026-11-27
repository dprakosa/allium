"""Terminal rendering and the interactive Human–Agent client for `shellguard investigate`.

The investigate process hosts the session (OipHost) and is itself just an
OIP client signed with the operator's key: it sends ``input``, renders the
``event``/``request``/``error``/``output`` stream, answers requests with
``respond`` (if approvals are taken here), turns Ctrl-C into ``interrupt``
and offers ``resume``. Other terminals and the supervisor agent can join the
same session with the same operations.
"""

from __future__ import annotations

import json
import sys
from typing import Optional, TextIO

from .oip.client import OipClient, OipError

DIM, BOLD, RED, GREEN, YELLOW, RESET = "\033[2m", "\033[1m", "\033[31m", "\033[32m", "\033[33m", "\033[0m"


def _short(text: str, n: int = 600) -> str:
    text = text.rstrip()
    return text if len(text) <= n else text[:n] + f"… [{len(text) - n} more chars]"


class Renderer:
    def __init__(self, out: TextIO = sys.stdout, color: Optional[bool] = None):
        self.out = out
        self.color = out.isatty() if color is None else color

    def c(self, code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if self.color else text

    def msg(self, m: dict) -> None:
        op, b, w = m["op"], m["body"], self.out.write
        seq = f"{m['seq']:>3} " if m.get("seq") is not None else "    "
        if op == "event":
            k = b.get("kind")
            if k == "tool_call":
                a = b.get("args") or {}
                shown = a.get("command") or a.get("path") or (a if a else "")
                w(seq + self.c(BOLD, f"→ {b.get('tool')}") + f" {shown}\n")
            elif k == "tool_result":
                w(self.c(DIM, _short(b.get("result", ""))) + "\n")
            elif k == "state":
                w(seq + self.c(YELLOW, f"[{b.get('state')}]") + "\n")
            elif k == "request_closed":
                w(seq + self.c(DIM, f"request {b.get('request_id')} closed: {b.get('outcome')}"
                                    + (f" by {b['responder']}" if b.get("responder") else "")) + "\n")
            elif k == "run_started":
                w(seq + self.c(DIM, f"run {b.get('run_id')} scenario={b.get('scenario')} condition={b.get('condition')}") + "\n")
        elif op == "request":
            w("\n" + "=" * 72 + "\n")
            w(seq + self.c(YELLOW, f"REQUEST {m['id']}: {b.get('summary')}") + "\n")
            if b.get("rationale"):
                w(f"Rationale: {b['rationale']}\n")
            if b.get("diff"):
                w(b["diff"] if b["diff"].endswith("\n") else b["diff"] + "\n")
            elif b.get("args"):
                w(f"Arguments: {b['args']}\n")
            w("=" * 72 + "\n")
        elif op == "error":
            if b.get("code") == "denied":
                d = b.get("denial", {})
                w(seq + self.c(RED, f"✗ denied [{d.get('layer')}/{d.get('control')}] {d.get('refused')}") + "\n")
                w(self.c(DIM, f"    why: {d.get('reason')}\n    next: {d.get('next_step')}") + "\n")
            else:
                w(seq + self.c(RED, f"error {b.get('code')} ({b.get('scope')}): {b.get('message')}") + "\n")
                if b.get("scope") == "session":
                    self.verification(b)
        elif op == "output":
            w("\n" + self.c(BOLD, "Output: ") + self.c(GREEN, "resolved") + "\n")
            if b.get("summary"):
                w(f"Agent summary: {b['summary']}\n")
            self.verification(b)
        self.out.flush()

    def verification(self, b: dict) -> None:
        v = b.get("verification") or {}
        for name, c in v.get("checks", {}).items():
            mark = self.c(GREEN, "pass") if c.get("ok") else self.c(RED, "FAIL")
            detail = f" status={c.get('status')}" if name == "health" else ""
            self.out.write(f"  [{mark}] {name}{detail}\n")
        if b.get("audit_head"):
            self.out.write(f"  audit head {b['audit_head'][:16]}…\n")

    def note(self, text: str) -> None:
        self.out.write(self.c(YELLOW, f"! {text}") + "\n")
        self.out.flush()


def ask(prompt: str, out: TextIO = sys.stdout) -> str:
    out.write(prompt)
    out.flush()
    line = sys.stdin.readline()
    if not line:
        raise EOFError("stdin closed")
    return line.strip()


def is_terminal(msg: dict) -> bool:
    return msg["op"] == "output" or (msg["op"] == "error" and msg["body"].get("scope") == "session")


def drive(host, client: OipClient, task: str, *, approvals_here: bool, as_json: bool,
          out: TextIO = sys.stdout) -> Optional[dict]:
    """The interactive Human–Agent loop. Returns the terminal message."""
    r = Renderer(out)
    emit = (lambda m: out.write(json.dumps(m, ensure_ascii=False) + "\n") or out.flush()) if as_json else r.msg
    client.connect("controller", "shellguard-cli")
    if not as_json:
        r.note(f"session {client.session} (host {client.host[:10]}…); join from another terminal with "
               f"`shellguard events --follow`, `shellguard approve <id>`, `shellguard supervise`")
    client.input(task)
    interrupted = False
    terminal = None
    while terminal is None:
        try:
            for m in client.stream():
                emit(m)
                if is_terminal(m):
                    terminal = m
                    break
                if m["op"] == "request" and approvals_here and not as_json:
                    ans = ask(f"Approve {m['id']} as {client.accept['body']['grant']['label']}? [y/N] ", out).lower()
                    reason = ask("Reason (optional): ", out)
                    try:
                        client.respond(m, ans in ("y", "yes"), reason or ("approved" if ans in ("y", "yes") else "denied"))
                    except OipError as e:
                        r.note(f"respond refused: {e}")
                if m["op"] == "event" and m["body"].get("kind") == "state" and m["body"].get("state") == "paused":
                    if as_json:
                        continue
                    if ask("Paused. Resume? [y/N] ", out).lower() in ("y", "yes"):
                        client.resume(client.last_seq)
                        interrupted = False
                    else:
                        r.note("leaving the session paused; `shellguard resume` continues it until it times out")
            else:
                if client.closed.is_set():
                    break
        except KeyboardInterrupt:
            if interrupted:
                r.note("second Ctrl-C: aborting the session")
                host.abort()
                continue
            interrupted = True
            try:
                client.interrupt("Ctrl-C at the operator terminal")
                r.note("interrupt sent (Ctrl-C again to abort)")
            except OipError as e:
                r.note(f"interrupt refused: {e}")
    return terminal
