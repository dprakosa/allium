"""Answers to ConnectOnion approval requests.

An approval request is ConnectOnion's ``approval_needed`` event (``tool``,
``arguments``, plus ShellGuard's ``summary``/``rationale``/``diff``). The answer
is ConnectOnion's approval reply, the same dict a client's ``on_approval``
callback returns:

* approve: ``{"approved": True, "scope": "once"}``
* deny:    ``{"approved": False, "scope": "once", "mode": "reject_soft", "feedback": <reason>}``

An approver also has an ``address``, the identity the session host attests
to. In a hosted session this is the session owner whose signed frames the
host verified; in-process it is this approver's key.
"""

from __future__ import annotations

import sys
from collections.abc import Callable
from typing import TextIO


def approve(reason: str = "approved") -> dict:
    return {"approved": True, "scope": "once", "feedback": reason}


def deny(reason: str) -> dict:
    return {"approved": False, "scope": "once", "mode": "reject_soft", "feedback": reason}


class PolicyApprover:
    """A deterministic decision function (tests, the experiment)."""

    def __init__(self, ident: dict, label: str, decide: Callable[[dict], tuple[bool, str]]):
        self.ident, self.label, self.decide = ident, label, decide
        self.address = ident["address"]

    def __call__(self, event: dict) -> dict:
        ok, reason = self.decide(event)
        return approve(reason) if ok else deny(reason)


def approve_all(event: dict) -> tuple[bool, str]:
    return True, "approved by test policy"


def render_request(event: dict) -> str:
    lines = ["=" * 72, f"APPROVAL REQUEST {event.get('id', '')}: {event.get('summary') or event.get('tool')}"]
    if event.get("rationale"):
        lines.append(f"Rationale: {event['rationale']}")
    if event.get("diff"):
        lines.append(event["diff"].rstrip("\n"))
    elif event.get("arguments"):
        lines.append(f"Arguments: {event['arguments']}")
    lines.append("=" * 72)
    return "\n".join(lines) + "\n"


class TerminalApprover:
    """A person at the terminal (used as a ConnectOnion ``on_approval`` callback)."""

    def __init__(self, label: str = "operator", stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout):
        self.label, self.stdin, self.stdout = label, stdin, stdout

    def _ask(self, prompt: str) -> str:
        self.stdout.write(prompt)
        self.stdout.flush()
        line = self.stdin.readline()
        if not line:
            raise EOFError("stdin closed while waiting for an approval decision")
        return line.strip()

    def __call__(self, event: dict) -> dict:
        self.stdout.write("\n" + render_request(event))
        ok = self._ask(f"Approve as {self.label}? [y/N] ").lower() in ("y", "yes")
        reason = self._ask("Reason (optional): ")
        return approve(reason or "approved") if ok else deny(reason or "denied")
