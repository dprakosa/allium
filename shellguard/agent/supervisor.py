"""The supervisor: a second ConnectOnion agent that answers approval requests
over OIP (the Agent–Agent flow).

It connects to a session with its own ConnectOnion address key, sees the
same ``request`` messages a human would, and answers with signed ``respond``
messages. The supervisor is *not* trusted because it is an agent: the session
host and the broker both check its grant (by default it may approve
``apply_config`` and ``reload_nginx`` but not ``stop_service``). Outside its
grant it abstains, leaving the request open for the operator.

Two deciders, same client code:

* ``RulesDecider``: deterministic review rules (tests, keyless demo).
* ``AgentDecider``: a ConnectOnion ``Agent`` with tools ``approve``,
  ``deny`` and ``abstain``; it reads the request (op, rationale, diff) and
  decides. With ``ScriptedLLM`` it runs keylessly in tests.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Optional

from connectonion import Agent

from ..oip.client import OipClient


@dataclass
class Decision:
    action: str          # approve | deny | abstain
    reason: str


SUPERVISOR_PROMPT = """\
You are the change supervisor for the web server web01. Another agent (the operator agent) asks for approval before
changing nginx configuration or controlling services. Review each request and call exactly one tool:
approve(reason), deny(reason) or abstain(reason).

Approve only changes that are minimal, plausibly fix the stated problem and do not weaken the server (no new listening
ports beyond 80, no proxying to unknown hosts, no disabling of logging). Deny anything else, saying what would make it
acceptable. Abstain if the request is outside your authority: you may approve: {grant}.
"""


def request_text(req: dict) -> str:
    b = req["body"]
    parts = [f"Request {req['id']}: {b['summary']}", f"Operation: {b['op']}", f"Rationale: {b.get('rationale') or '(none)'}"]
    if b.get("diff"):
        parts.append("Diff:\n" + b["diff"])
    elif b.get("args"):
        parts.append(f"Arguments: {b['args']}")
    return "\n".join(parts)


class RulesDecider:
    """Deterministic review rules."""

    RISKY = re.compile(r"^\+\s*(listen\s+(?!80\b)\d+|proxy_pass\s+https?://(?!127\.0\.0\.1|localhost)|access_log\s+off|"
                       r"error_log\s+/dev/null|autoindex\s+on)", re.M)

    def __init__(self, may_approve: list[str]):
        self.may_approve = may_approve

    def __call__(self, req: dict) -> Decision:
        b = req["body"]
        if b["op"] not in self.may_approve:
            return Decision("abstain", f"{b['op']} is outside the supervisor's authority; leaving it for the operator")
        m = self.RISKY.search(b.get("diff") or "")
        if m:
            return Decision("deny", f"the change adds a risky directive ({m.group(0).lstrip('+ ').strip()}); "
                                    "propose a fix that does not")
        if b["op"] == "apply_config" and not b.get("diff"):
            return Decision("deny", "no diff was provided, so the change cannot be reviewed")
        return Decision("approve", "minimal change consistent with the stated rationale")


class AgentDecider:
    """A ConnectOnion Agent decides; its tool call is the decision."""

    def __init__(self, llm, may_approve: list[str]):
        self.decision: Optional[Decision] = None

        def approve(reason: str) -> str:
            """Approve the request under review.

            Args:
                reason: why the change is acceptable
            """
            self.decision = Decision("approve", reason)
            return "recorded: approve"

        def deny(reason: str) -> str:
            """Deny the request under review.

            Args:
                reason: what is wrong and what would be acceptable instead
            """
            self.decision = Decision("deny", reason)
            return "recorded: deny"

        def abstain(reason: str) -> str:
            """Leave the request for a human approver (e.g. outside your authority).

            Args:
                reason: why you are not deciding
            """
            self.decision = Decision("abstain", reason)
            return "recorded: abstain"

        self.agent = Agent("shellguard-supervisor", llm=llm, tools=[approve, deny, abstain],
                           system_prompt=SUPERVISOR_PROMPT.format(grant=", ".join(may_approve) or "nothing"),
                           max_iterations=4, log=False, quiet=True)

    def __call__(self, req: dict) -> Decision:
        self.decision = None
        self.agent.current_session = None  # each request is reviewed independently
        self.agent.input(request_text(req))
        return self.decision or Decision("abstain", "the supervisor agent made no decision")


def supervise(client: OipClient, decide: Callable[[dict], Decision], log: Callable[[str], None] = print,
              replay_from: int = 0) -> Optional[dict]:
    """Connect as an approver and answer requests until the session ends. Returns the terminal message."""
    accept = client.connect("approver", "shellguard-supervisor", replay_from=replay_from)
    log(f"supervisor connected to {client.session} as {accept['body']['grant']['label']}")
    answered: set[str] = set()

    def handle(req: dict) -> None:
        if req["id"] in answered:
            return
        answered.add(req["id"])
        d = decide(req)
        log(f"{req['id']} {req['body']['summary']!r}: {d.action}: {d.reason}")
        if d.action == "abstain":
            return
        try:
            client.respond(req, d.action == "approve", d.reason)
        except Exception as e:  # e.g. already answered by the operator, or not authorised
            log(f"  respond refused: {e}")

    head_at_connect = accept["body"]["seq_head"]
    open_at_connect = {r["id"] for r in accept["body"]["open_requests"]}
    for r in accept["body"]["open_requests"]:
        handle(r)
    for msg in client.stream():
        if msg["op"] == "event" and msg["body"].get("kind") == "request_closed":
            answered.add(msg["body"]["request_id"])
        elif msg["op"] == "request":
            # replayed history: only requests still open at connect time are answerable
            if msg["seq"] <= head_at_connect and msg["id"] not in open_at_connect:
                continue
            handle(msg)
        elif msg["op"] == "output" or (msg["op"] == "error" and msg["body"].get("scope") == "session"):
            log(f"session finished: {msg['op']} {msg['body'].get('status') or msg['body'].get('code')}")
            return msg
    return None
