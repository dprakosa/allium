"""Serving a session to remote participants with ConnectOnion's ``host()``.

ConnectOnion establishes *who* a participant is: signed frames from an address key, admitted only if the address is
one of the operator's configured participants (``trust="strict"`` with a whitelist). Allium decides *what that
participant may cause*: its capability requests and any attempt to apply changes are checked against the
participant's local grant (``authz``), whatever it approves.

The first participant to send a task owns the session: it receives the worker's capability requests and, at the end
of each turn, a request to apply the staged change set. Without the ``apply`` grant that attempt is refused and the
change set stays staged for the local operator.

Only the agent conversation is served. ConnectOnion's REM pages and message channels are switched off, the relay is
used only with ``--relay``, and ``host()`` is kept from editing ``~/.claude`` and ``~/.codex``.
"""

from __future__ import annotations

import contextlib
from pathlib import Path

from connectonion import Agent

from .agent import SYSTEM_PROMPT, build_tools, identity_of, journal_tool_calls, project_instructions
from .authz import Participant, Unauthorised
from .bundle import risks
from .config import data_dir
from .errors import AlliumError
from .profile import Profile
from .session import Live, Session
from .text import final_text, visible
from .ui import plural, short

MAX_DIFF = 16 * 1024


class HostedWorker(Agent):
    """The worker agent as a hosted session: ownership, and an apply request to the owner after each turn."""

    def __init__(self, live: Live, llm, max_iterations: int = 60):
        authority = live.authority
        super().__init__("allium-worker", llm=llm, tools=build_tools(live, authority),
                         system_prompt=SYSTEM_PROMPT + project_instructions(live.session.workspace),
                         max_iterations=max_iterations, plugins=[journal_tool_calls(live.session.journal)],
                         log=False, quiet=True)
        self.live = live
        self.owner: str | None = None

    def input(self, prompt: str, *args, **kwargs) -> str:
        # host() hands the turn's session (with the requester it authenticated) to input(); current_session is
        # only set from it inside Agent.input.
        who = identity_of(kwargs.get("session") or {}) or "unknown"
        journal = self.live.session.journal
        if self.owner is None:
            self.owner = who
            journal.append("participant.joined", participant=who)
        elif who != self.owner:
            journal.append("participant.refused", participant=who, reason="the session has another owner")
            return "This Allium session is driven by another participant."
        if self.live.closed:
            return "This session's changes were already applied; the session is closed."
        journal.append("turn.start", participant=who, prompt=prompt)
        try:
            result = final_text(super().input(prompt, *args, **kwargs))
        except BaseException as e:               # e.g. the model provider failed; the staged work is kept
            journal.append("agent.error", participant=who, error=f"{type(e).__name__}: {e}")
            journal.append("turn.end", participant=who, error=f"{type(e).__name__}: {e}")
            raise
        tail = self._offer_apply(who)
        journal.append("turn.end", participant=who, summary=result)
        return f"{result}\n\n{tail}"

    def _offer_apply(self, who: str) -> str:
        changes, err = self.live.changes()
        if err:
            return f"Allium: the staged changes cannot be captured ({err})."
        if not changes:
            return "Allium: no staged changes."
        b, diff = self.live.review()
        summary = f"{plural(len(changes), 'staged change')}, change set {b.digest[:16]}"
        io = getattr(self, "io", None)
        if io is None:
            return f"Allium: {summary}."
        flagged = risks(b.manifest)
        io.send({"type": "approval_needed", "id": f"apply_{b.digest[:12]}", "tool": "apply", "digest": b.digest,
                 "changes": [[code, visible(path)] for code, path in changes], "diff": diff[:MAX_DIFF], "risks": flagged,
                 "arguments": {"digest": b.digest},
                 "description": f"apply {summary} to the operator's workspace"})
        reply = io.receive()
        if not reply.get("approved"):
            return f"Allium: {summary}; not applied (declined). It stays staged for the operator."
        try:
            self.live.apply(b.digest, who)
        except Unauthorised:
            return (f"Allium: {summary}; not applied: {short(who)} may not apply (identity is not authority). "
                    f"It stays staged for the operator (allium apply {b.digest[:16]}).")
        return f"Allium: applied {summary} on behalf of {who}."


def host_identity() -> tuple[Path, str]:
    """Allium's ConnectOnion host directory (key and a locked-down host.yaml) and its address."""
    from connectonion import address

    co_dir = data_dir() / "host"
    co_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    ident = address.load(co_dir)
    if ident is None:
        if (co_dir / "keys" / "agent.key").exists():
            raise AlliumError(f"the host key in {co_dir} exists but cannot be loaded")
        address.save(address.generate(), co_dir)
        ident = address.load(co_dir)
    # REM pages off; only the operator's participants may connect. (No permissions block: nothing is added to
    # ConnectOnion's direct-execution whitelist.)
    (co_dir / "host.yaml").write_text("trust: strict\nrem: false\n")
    return co_dir, ident["address"]


def _keep_home_instruction_files_untouched() -> None:
    """``host()`` refreshes a command block in ``~/.claude/CLAUDE.md`` and ``~/.codex/AGENTS.md``; serving a session
    has no business editing the operator's assistant instructions."""
    from connectonion.cli.commands import agent_index

    agent_index.refresh = lambda app=None: []


def serve(start: Path, llm, profile: Profile, participants: list[Participant], *, port: int, relay: bool = False,
          on_ready=lambda info: None) -> Session:
    """Serve the workspace's session until interrupted (blocks). Returns the session, for the operator's review."""
    from connectonion import host

    if not participants:
        raise AlliumError("no participants are configured: add [participants.NAME] with an address and a grant to "
                          "~/.config/allium/config.toml")
    _keep_home_instruction_files_untouched()
    co_dir, address = host_identity()
    session, _ws, warnings = Session.open(start)
    authority = session.authority(participants)
    with session.live(profile, authority) as live:
        worker = HostedWorker(live, llm)
        session.journal.append("host.start", address=address, port=port, relay=relay,
                               participants=[{"name": p.name, "id": p.id, "may_grant": list(p.may_grant)}
                                             for p in participants], likely_secrets=warnings)
        on_ready({"address": address, "port": port, "session": session.id, "warnings": warnings,
                  "journal": str(session.journal.path)})
        # ConnectOnion's banner, connection log and tracebacks go to the session's host.log; the terminal shows the
        # journal (its live view holds the original stderr).
        with open(session.dir / "host.log", "a", encoding="utf-8") as log, contextlib.redirect_stdout(log), \
                contextlib.redirect_stderr(log):
            try:
                host(worker, port=port, co_dir=co_dir, trust="strict", whitelist=[p.id.removeprefix("co:")
                                                                                  for p in participants],
                     listen=[], **({} if relay else {"relay_url": None}))
            finally:
                session.journal.append("host.stop")
    return session
