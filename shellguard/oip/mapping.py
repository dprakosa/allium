"""ConnectOnion oip/0.1 frames → OIP-0001 operations.

Frame shapes as implemented in connectonion 1.9.6 (``network/connect.py``
builds client frames; ``network/host/ws_router/session.py`` dispatches
them; the agent's trace events come from ``core/agent.py`` and
``core/tool_executor.py``).

``classify(frame)`` names the OIP-0001 operation a frame realises.
``check(frame)`` lists what is missing from it for that operation's purpose.
Gaps are not patched here; they are reported (see OIP-NOTES.md).
"""

from __future__ import annotations

OPS = ("connect", "input", "event", "request", "respond", "interrupt", "resume", "output", "error")

# Frame types that are lifecycle events (agent → client trace stream).
EVENT_TYPES = {"user_input", "llm_call", "llm_result", "tool_call", "tool_result", "turn_result", "plan",
               "session_sync", "thinking", "compact", "host_notice", "mode_changed", "files_received",
               "user_message", "agent_image"}

# operation → (direction, required fields for its purpose, what OIP-0001 says it is for)
SPEC = {
    "connect": ("both", ["from", "signature", "payload"], "authenticate participants and negotiate protocol capabilities"),
    "input": ("client→host", ["prompt", "from", "signature", "payload"], "start or continue a task within a session"),
    "event": ("host→client", ["type", "id"], "report ordered, observable progress"),
    "request": ("host→client", ["type", "id"], "ask for information, confirmation, or approval"),
    "respond": ("client→host", ["request_id"], "answer one identified request"),
    "interrupt": ("client→host", ["type"], "request that current work stop"),
    "resume": ("client→host", ["session_id", "last_msg_id"], "continue from a known session event"),
    "output": ("host→client", ["result", "session_id"], "complete a task successfully"),
    "error": ("host→client", ["message"], "report a structured failure and its scope"),
}

# What oip/0.1 does not carry, per operation (reported, not invented).
GAPS = {
    "event": "no sequence number; ordering is the position in an in-memory per-turn log",
    "input": "the client's input_id is not read by the host: no turn identity",
    "interrupt": "no acknowledgement; the turn ends as a normal OUTPUT",
    "resume": "only within the turn currently running; an unknown last_msg_id replays from 0",
    "output": "no slot for verification evidence (ShellGuard appends it to result)",
    "error": "no scope field",
    "respond": "carries no approver signature of its own; the host authenticates the session owner",
}


def classify(frame: dict) -> str:
    t = frame.get("type")
    if t == "CONNECT":
        return "resume" if frame.get("session_id") and frame.get("last_msg_id") else "connect"
    if t in ("CONNECTED", "AGENT_PROFILE"):
        return "connect"
    if t == "INPUT":
        return "input"
    if t in ("approval_needed", "ask_user"):
        return "request"
    if t in ("APPROVAL_RESPONSE", "ASK_USER_RESPONSE"):
        return "respond"
    if t == "INTERRUPT":
        return "interrupt"
    if t == "OUTPUT":
        return "output"
    if t == "ERROR":
        return "error"
    if t in EVENT_TYPES:
        return "event"
    raise ValueError(f"frame type {t!r} has no OIP-0001 operation")


def check(frame: dict) -> list[str]:
    """Problems with a frame for the operation it realises (empty = fine)."""
    op = classify(frame)
    _direction, required, _purpose = SPEC[op]
    if op == "connect" and frame.get("type") in ("CONNECTED", "AGENT_PROFILE"):
        required = ["session_id"]
    return [f"{op}: missing {f}" for f in required if frame.get(f) in (None, "")]


def describe(frame: dict) -> dict:
    """A machine-readable view of one frame for the CLI's --json output."""
    op = classify(frame)
    return {"oip_op": op, "problems": check(frame), "gap": GAPS.get(op), "frame": frame}


def table() -> list[dict]:
    return [{"op": op, "direction": SPEC[op][0], "purpose": SPEC[op][2], "gap": GAPS.get(op)} for op in OPS]
