"""Who answers approval requests.

An approver receives an ``approval_request`` event and returns an
``approval_response``. When it approves, it signs (with its own ConnectOnion
address key) an approval bound to the exact operation and arguments. The
broker verifies that signature and the approver's authority independently.

* ``TerminalApprover``: a person at the CLI (phase 4; phase 5 moves this
  to OIP request/respond with `shellguard approve|deny`).
* ``PolicyApprover``: a deterministic decision function (tests, experiment).
"""

from __future__ import annotations

import sys
from typing import Callable, Optional, TextIO

from .. import signing


def make_response(ident: dict, label: str, event: dict, approve: bool, reason: str) -> dict:
    return {
        "type": "approval_response",
        "request_id": event["request_id"],
        "decision": "approve" if approve else "deny",
        "approval": signing.make_approval(ident, request_id=event["request_id"], op=event["op"],
                                          args=event["args"], reason=reason) if approve else None,
        "responder": ident["address"],
        "label": label,
        "reason": reason,
    }


class PolicyApprover:
    def __init__(self, ident: dict, label: str, decide: Callable[[dict], tuple[bool, str]]):
        self.ident, self.label, self.decide = ident, label, decide

    def __call__(self, event: dict) -> dict:
        approve, reason = self.decide(event)
        return make_response(self.ident, self.label, event, approve, reason)


def approve_all(event: dict) -> tuple[bool, str]:
    return True, "approved by test policy"


class TerminalApprover:
    def __init__(self, ident: dict, label: str = "operator", stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout):
        self.ident, self.label, self.stdin, self.stdout = ident, label, stdin, stdout

    def _ask(self, prompt: str) -> str:
        self.stdout.write(prompt)
        self.stdout.flush()
        line = self.stdin.readline()
        if not line:
            raise EOFError("stdin closed while waiting for an approval decision")
        return line.strip()

    def __call__(self, event: dict) -> dict:
        w = self.stdout.write
        w("\n" + "=" * 72 + "\n")
        w(f"APPROVAL REQUEST {event['request_id']}: {event['summary']}\n")
        if event.get("rationale"):
            w(f"Rationale: {event['rationale']}\n")
        if event.get("diff"):
            w(event["diff"] if event["diff"].endswith("\n") else event["diff"] + "\n")
        elif event.get("args"):
            w(f"Arguments: {event['args']}\n")
        w("=" * 72 + "\n")
        answer = self._ask(f"Approve as {self.label} ({self.ident['address'][:10]}…)? [y/N] ").lower()
        approve = answer in ("y", "yes")
        reason = self._ask("Reason (optional): ")
        return make_response(self.ident, self.label, event, approve, reason or ("approved" if approve else "denied"))
