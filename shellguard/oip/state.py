"""Session lifecycle (PROVISIONAL; OIP-0001 gives only the flow diagram
``connect → input → event* → output`` with request↔respond, interrupt and
error branches, and lists resume).

    created ──input──▶ running ──interrupt──▶ interrupting ──(turn stops)──▶ paused
                          │  ▲                                                 │
                          │  └──────────────────── resume (controller) ◀───────┘
                          ▼
                      verifying ──▶ completed (output) | failed (error)

* ``input`` only in ``created`` (one task per session).
* ``respond`` only to an open request.
* ``interrupt`` only while ``running``.
* ``resume`` in any state *replays* journaled messages after ``from_seq`` to
  the caller; in ``paused`` (and from a controller) it also continues the
  work in a new turn.
"""

from __future__ import annotations

from typing import Optional

CREATED, RUNNING, INTERRUPTING, PAUSED, VERIFYING, COMPLETED, FAILED = (
    "created", "running", "interrupting", "paused", "verifying", "completed", "failed")
TERMINAL = {COMPLETED, FAILED}


def check_client_op(op: str, state: str, *, open_requests: set[str], reply_to: Optional[str],
                    seq_head: int, from_seq: Optional[int] = None) -> Optional[tuple[str, str, str]]:
    """Returns (code, message, scope) if the op is not valid now, else None."""
    if op == "connect":
        return None
    if op == "input":
        if state != CREATED:
            return "invalid_state", f"input is accepted only before work starts (session is {state})", "message"
        return None
    if op == "respond":
        if reply_to not in open_requests:
            return "unknown_request", f"no open request {reply_to!r} (answered, cancelled or never issued)", "request"
        return None
    if op == "interrupt":
        if state == INTERRUPTING:
            return "invalid_state", "an interrupt is already in progress", "message"
        if state != RUNNING:
            return "invalid_state", f"nothing to interrupt (session is {state})", "message"
        return None
    if op == "resume":
        if from_seq is None or from_seq > seq_head:
            return "invalid_seq", f"from_seq {from_seq} is not a known session event (head is {seq_head})", "message"
        return None
    return "host_only", f"{op} is sent by the host, not by clients", "message"
