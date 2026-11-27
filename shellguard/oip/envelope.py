"""Message envelope, signing and validation for the nine OIP-0001 operations.

PROVISIONAL envelope (OIP-0001 defines none)::

    {"oip": PROFILE, "op": <one of nine>, "id": str, "session": str,
     "turn": int|null, "seq": int|null, "ts": float,
     "from": "0x…", "to": "0x…" | <session id>, "reply_to": str|null,
     "body": {...}, "sig": hex}

* ``sig``: Ed25519 (ConnectOnion address key) over canonical JSON of every
  other field (sorted keys, compact, UTF-8). PROVISIONAL.
* ``to``: the recipient address for messages to one party; host messages
  streamed to every participant are addressed to the session id.
  PROVISIONAL (OIP-0001 says commands bind to the recipient but does not say
  how a one-to-many event stream is addressed).
* ``seq``: assigned by the host to every journaled message, strictly
  increasing per session; clients send null. PROVISIONAL.
* ``reply_to``: correlation. ``respond`` → the request id; ``error`` → the
  offending message id when there is one. PROVISIONAL.

Direction (PROVISIONAL): clients send connect, input, respond, interrupt,
resume; the host sends connect (the accept reply), event, request, output,
error.
"""

from __future__ import annotations

import re
import secrets
import time
from typing import Any, Optional

from .. import signing

PROFILE = "OIP-0001-draft+shellguard/0"
OPS = ("connect", "input", "event", "request", "respond", "interrupt", "resume", "output", "error")
CLIENT_OPS = frozenset({"connect", "input", "respond", "interrupt", "resume"})
HOST_OPS = frozenset({"connect", "event", "request", "output", "error"})
ERROR_SCOPES = ("message", "action", "request", "turn", "session")
ROLES = ("observer", "approver", "controller")
FRESHNESS_SECONDS = 300
ADDRESS = re.compile(r"^0x[0-9a-f]{64}$")
SESSION = re.compile(r"^ses_[0-9a-z]{6,40}$")


def new_id(prefix: str = "msg") -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def make(ident: dict, op: str, *, session: str, to: str, body: dict, reply_to: Optional[str] = None,
         turn: Optional[int] = None, seq: Optional[int] = None, msg_id: Optional[str] = None) -> dict:
    return signing.sign_obj(ident, {
        "oip": PROFILE, "op": op, "id": msg_id or new_id(), "session": session, "turn": turn, "seq": seq,
        "ts": round(time.time(), 6), "from": ident["address"], "to": to, "reply_to": reply_to, "body": body,
    })


# --------------------------------------------------------------- validation
def _is_int(v: Any, minimum: int = 0) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= minimum


def _body_errors(op: str, body: dict, msg: dict) -> list[str]:
    e: list[str] = []
    req = lambda k, t, name=None: e.append(f"body.{k} must be {name or t.__name__}") if not isinstance(body.get(k), t) else None
    if op == "connect":
        if "role" in body:  # client → host
            if body["role"] not in ROLES:
                e.append(f"body.role must be one of {ROLES}")
            req("client", str)
            if "replay_from" in body and not _is_int(body["replay_from"]):
                e.append("body.replay_from must be a non-negative integer")
        elif "accepted" in body:  # host → client
            if body["accepted"] is not True:
                e.append("body.accepted must be true")
            for k, t in (("profile", str), ("state", str), ("seq_head", int), ("open_requests", list), ("ops", list)):
                req(k, t)
        else:
            e.append("connect body needs 'role' (client) or 'accepted' (host)")
    elif op == "input":
        if not isinstance(body.get("text"), str) or not body["text"].strip():
            e.append("body.text must be a non-empty string")
    elif op == "event":
        req("kind", str)
    elif op == "request":
        if body.get("kind") != "approval":
            e.append("body.kind must be 'approval'")
        req("op", str)
        req("args", dict)
        req("summary", str)
    elif op == "respond":
        if not isinstance(msg.get("reply_to"), str):
            e.append("respond needs reply_to (the request id)")
        if body.get("decision") not in ("approve", "deny"):
            e.append("body.decision must be 'approve' or 'deny'")
        if not isinstance(body.get("reason", ""), str):
            e.append("body.reason must be a string")
        if body.get("decision") == "approve" and not isinstance(body.get("approval"), dict):
            e.append("an approving respond must carry body.approval (a signed approval)")
        if body.get("decision") == "deny" and body.get("approval") is not None:
            e.append("a denying respond must not carry an approval")
    elif op == "interrupt":
        if "reason" in body and not isinstance(body["reason"], str):
            e.append("body.reason must be a string")
    elif op == "resume":
        if not _is_int(body.get("from_seq")):
            e.append("body.from_seq must be a non-negative integer")
        if "text" in body and not isinstance(body["text"], str):
            e.append("body.text must be a string")
    elif op == "output":
        if body.get("status") != "resolved":
            e.append("body.status must be 'resolved' (failures are reported with error)")
        req("verification", dict)
        req("audit_head", str)
    elif op == "error":
        req("code", str)
        req("message", str)
        if body.get("scope") not in ERROR_SCOPES:
            e.append(f"body.scope must be one of {ERROR_SCOPES}")
        if "retryable" in body and not isinstance(body["retryable"], bool):
            e.append("body.retryable must be a boolean")
    return e


def validate(msg: Any) -> list[str]:
    """Structural validation of one message. Returns a list of problems (empty = valid)."""
    if not isinstance(msg, dict):
        return ["message must be a JSON object"]
    e: list[str] = []
    if msg.get("oip") != PROFILE:
        e.append(f"oip must be {PROFILE!r}")
    op = msg.get("op")
    if op not in OPS:
        return e + [f"op must be one of {OPS}"]
    if not isinstance(msg.get("id"), str) or not (1 <= len(msg["id"]) <= 64):
        e.append("id must be a string of 1-64 characters")
    if not isinstance(msg.get("session"), str) or not SESSION.match(msg["session"]):
        e.append("session must look like ses_<id>")
    if msg.get("turn") is not None and not _is_int(msg["turn"]):
        e.append("turn must be null or a non-negative integer")
    if msg.get("seq") is not None and not _is_int(msg["seq"]):
        e.append("seq must be null or a non-negative integer")
    if not isinstance(msg.get("ts"), (int, float)) or isinstance(msg.get("ts"), bool):
        e.append("ts must be a number")
    if not isinstance(msg.get("from"), str) or not ADDRESS.match(msg["from"]):
        e.append("from must be a 0x-prefixed 64-hex address")
    to = msg.get("to")
    if not isinstance(to, str) or not (ADDRESS.match(to) or to == msg.get("session")):
        e.append("to must be an address or the session id")
    if msg.get("reply_to") is not None and not isinstance(msg["reply_to"], str):
        e.append("reply_to must be null or a string")
    if not isinstance(msg.get("sig"), str) or not re.fullmatch(r"[0-9a-f]{128}", msg["sig"]):
        e.append("sig must be 128 lowercase hex characters")
    if not isinstance(msg.get("body"), dict):
        return e + ["body must be an object"]
    return e + _body_errors(op, msg["body"], msg)


def authenticate(msg: dict, *, expect_to: str, seen: set, now: Optional[float] = None,
                 direction: str = "client") -> Optional[tuple[str, str]]:
    """Validate, verify signature, recipient, freshness and replay. Returns (code, message) or None."""
    problems = validate(msg)
    if problems:
        return "invalid_message", "; ".join(problems)
    allowed = CLIENT_OPS if direction == "client" else HOST_OPS
    if msg["op"] not in allowed:
        return "wrong_direction", f"{msg['op']} is not sent by a {direction}"
    if not signing.verify_obj(msg, "from"):
        return "bad_signature", "signature does not verify against the sender address"
    if msg["to"] != expect_to:
        return "wrong_recipient", f"message is addressed to {msg['to']}, not {expect_to}"
    now = time.time() if now is None else now
    if abs(now - msg["ts"]) > FRESHNESS_SECONDS:
        return "stale_message", f"timestamp outside ±{FRESHNESS_SECONDS}s"
    if msg["id"] in seen:
        return "replayed_message", f"message id {msg['id']} was already accepted"
    seen.add(msg["id"])
    return None
