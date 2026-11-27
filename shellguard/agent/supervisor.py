"""The supervisor: a second ConnectOnion agent (the Agent–Agent flow).

It is an ordinary ``connectonion.Agent`` with one tool, ``delegate_to_shellguard``,
which uses ``connectonion.connect()`` to hand a task to the served ShellGuard
agent. It signs in with its own ConnectOnion address key. Because it starts the
ConnectOnion session, it is that session's owner, so ShellGuard's
``approval_needed`` requests come back to it, and its reviewer answers them
through ``on_approval``.

Being an agent earns it no trust: the host admits it only because its address
is whitelisted, and the broker checks its grant for each operation. By default
it may approve ``apply_config`` and ``reload_nginx`` but **not**
``stop_service``. When it approves a ``stop_service`` anyway, the broker refuses
with an explained denial (identity is not authority).

Reviewers (same client code):

* ``RulesReviewer``: deterministic review rules (tests, keyless demo).
* ``AgentReviewer``: a ConnectOnion ``Agent`` with tools ``approve``/``deny``;
  it reads the request (operation, rationale, diff) and decides.
"""

from __future__ import annotations

import re
from typing import Callable, Optional

from connectonion import Agent

from .approvers import approve, deny, render_request

SUPERVISOR_PROMPT = """\
You supervise operations on the web server web01. Use delegate_to_shellguard(task) to hand the troubleshooting task to
ShellGuard, the operations agent for web01, then report its result: the root cause, the change made and the
verification evidence it returned.
"""

REVIEW_PROMPT = """\
You review change requests from ShellGuard, an operations agent working on web01. Call exactly one tool:
approve(reason) or deny(reason).

Approve only changes that are minimal, plausibly fix the stated problem and do not weaken the server (no new listening
ports beyond 80, no proxying to unknown hosts, no disabling of logging). Deny anything else, saying what would make it
acceptable.
"""


class RulesReviewer:
    RISKY = re.compile(r"^\+\s*(listen\s+(?!80\b)\d+|proxy_pass\s+https?://(?!127\.0\.0\.1|localhost)|access_log\s+off|"
                       r"error_log\s+/dev/null|autoindex\s+on)", re.M)

    def __call__(self, event: dict) -> dict:
        m = self.RISKY.search(event.get("diff") or "")
        if m:
            return deny(f"the change adds a risky directive ({m.group(0).lstrip('+ ').strip()}); propose one that does not")
        if event.get("tool") == "apply_config" and not event.get("diff"):
            return deny("no diff was provided, so the change cannot be reviewed")
        return approve("minimal change consistent with the stated rationale")


class AgentReviewer:
    """A ConnectOnion Agent decides each request; its tool call is the decision."""

    def __init__(self, llm):
        self.decision: Optional[dict] = None

        def approve_request(reason: str) -> str:
            """Approve the request under review.

            Args:
                reason: why the change is acceptable
            """
            self.decision = approve(reason)
            return "recorded: approve"

        def deny_request(reason: str) -> str:
            """Deny the request under review.

            Args:
                reason: what is wrong and what would be acceptable instead
            """
            self.decision = deny(reason)
            return "recorded: deny"

        approve_request.__name__, deny_request.__name__ = "approve", "deny"
        self.agent = Agent("shellguard-reviewer", llm=llm, tools=[approve_request, deny_request],
                           system_prompt=REVIEW_PROMPT, max_iterations=4, log=False, quiet=True)

    def __call__(self, event: dict) -> dict:
        self.decision = None
        self.agent.current_session = None  # each request is reviewed on its own
        self.agent.input(render_request(event))
        return self.decision or deny("the reviewer made no decision")


def make_supervisor(llm, connect_shellguard: Callable[[], object], reviewer: Callable[[dict], dict],
                    log: Callable[[str], None] = print, timeout: float = 900.0) -> Agent:
    """The supervisor Agent. ``connect_shellguard()`` returns a connectonion RemoteAgent for ShellGuard."""
    reviewed: list[dict] = []

    def delegate_to_shellguard(task: str) -> str:
        """Hand a troubleshooting task to ShellGuard (the ops agent for web01) and return its final report.

        Args:
            task: what ShellGuard should do
        """
        remote = connect_shellguard()

        def on_approval(event: dict) -> dict:
            reply = reviewer(event)
            reviewed.append({"request": event.get("summary") or event.get("tool"), "reply": reply})
            log(f"reviewed {event.get('summary') or event.get('tool')!r}: "
                f"{'approve' if reply['approved'] else 'deny'} ({reply.get('feedback')})")
            return reply

        response = remote.input(task, timeout=timeout, on_approval=on_approval)
        delegate_to_shellguard.last_remote = remote
        return response.text

    agent = Agent("shellguard-supervisor", llm=llm, tools=[delegate_to_shellguard], system_prompt=SUPERVISOR_PROMPT,
                  max_iterations=6, log=False, quiet=True)
    agent.reviewed = reviewed
    agent.delegate = delegate_to_shellguard
    return agent
