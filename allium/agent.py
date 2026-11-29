"""The worker agent: a ConnectOnion ``Agent`` whose only powers are two tools that run inside the sandbox.

* ``shell(command, network=[], reason="")`` runs a command in the staged sandbox. With ``network``, it first asks for
  outbound access to those hosts *for this execution*: an ``approval_needed`` event on the agent's IO, answered by the
  session's approver (the operator at the terminal for a local run; a remote ConnectOnion participant later). The
  answer is then checked against the approver's local grant (``authz``) before anything takes effect.
* ``read_file(path)`` prints a file, also inside the sandbox.

Neither tool can reach the host, credentials, grants or the journal; nothing in the workspace can change them.
Tools are agent-aware (``agent`` parameter), so an interrupt cancels a running command and an unanswered request.
"""

from __future__ import annotations

import os
import shlex
from collections.abc import Callable
from pathlib import Path
from typing import Optional

from connectonion import Agent
from connectonion.core.events import before_each_tool

from .authz import Authority
from .proxy import Refusal
from .session import ExecOutcome, Live

MAX_TOOL_OUTPUT = 32 * 1024

SYSTEM_PROMPT = """\
You are a software engineering agent working autonomously in a Git repository.

Your environment:
- Every command runs in a sandbox over a staged copy of the repository. Edit, build and test freely: nothing you do
  reaches the real files until a human reviews the staged change set and applies it.
- There is no network access by default and no credentials (no SSH keys, tokens or cloud logins). If a command needs
  to download something (e.g. `pip install`, `npm install`), call shell with `network` set to the hostnames it needs
  and a short `reason`; a person or supervising agent decides. If it is refused, continue without it if you can.
- Your own processes and files inside the sandbox are yours to manage; the host is not visible.

Work methodically: understand the problem, make the smallest correct change, and verify it (run the tests).
When you are done, reply with a short summary: what was wrong, what you changed, and how you verified it.
"""


def project_instructions(workspace: Path) -> str:
    """AGENTS.md, if present: the project's own guidance. Untrusted, like any workspace content."""
    p = workspace / "AGENTS.md"
    try:
        text = p.read_text(errors="replace")[:16_000] if p.is_file() and not p.is_symlink() else ""
    except OSError:
        text = ""
    return f"\n\nProject instructions from AGENTS.md (written by the repository's authors):\n{text}" if text else ""


def format_outcome(out: ExecOutcome) -> str:
    r = out.result
    parts = [f"exit code: {r.exit_code}"]
    for name, text, cut in (("stdout", r.stdout, r.stdout_truncated), ("stderr", r.stderr, r.stderr_truncated)):
        if text:
            if len(text) > MAX_TOOL_OUTPUT:
                text, cut = text[:MAX_TOOL_OUTPUT // 2] + "\n[...]\n" + text[-MAX_TOOL_OUTPUT // 2:], True
            parts.append(f"{name}:\n{text.rstrip()}" + (f"\n[{name} truncated]" if cut else ""))
    if r.timed_out:
        parts.append("note: the command was stopped at its time limit")
    if r.report.get("oom_kills"):
        parts.append("note: the sandbox's memory limit killed a process")
    for refusal in out.net_refusals or []:
        host = refusal.split(":", 1)[0]
        parts.append(f"note: network refused: {refusal}. If this command needs it, run it again with "
                     f"network=[\"{host}\"] and a reason.")
    return "\n".join(parts)


def _cancel_fn(agent) -> Callable[[], bool] | None:
    fn = getattr(getattr(agent, "io", None), "is_cancelled", None)
    return fn if callable(fn) else None


def approver_of(agent) -> str | None:
    """The identity answering this turn's requests (see ``identity_of``)."""
    return identity_of(getattr(agent, "current_session", None) or {})


def identity_of(session: dict) -> str | None:
    """The identity a session authenticated, never one the agent claims: the local operator for `allium run`, or
    the ConnectOnion address ConnectOnion verified for a served session (``co:0x…``)."""
    req = session.get("requester") or {}
    if req.get("participant"):
        return req["participant"]
    addr = str(req.get("address") or "").lower()
    return f"co:{addr}" if addr.startswith("0x") else None


def build_tools(live: Live, authority: Authority) -> list:
    # Optional[...], not `list[str] | None`: ConnectOnion 1.9.6 advertises the PEP 604 form as a plain string.
    def shell(command: str, network: Optional[list[str]] = None, reason: str = "", agent=None) -> str:  # noqa: UP045
        """Run a shell command (POSIX sh) in the sandboxed repository. Changes stay staged for human review.

        Args:
            command: the command line to run
            network: hostnames this command must reach over HTTP/HTTPS, e.g. ["pypi.org", "files.pythonhosted.org"].
                Leave empty unless the command needs to download something; it requires approval.
            reason: why this command needs that network access (shown to the approver)
        """
        grant = None
        if network:
            try:
                req = authority.request(list(network), {"command": command, "reason": reason})
            except Refusal as e:
                return f"Not run: {e}"
            missing = [c for c in req.capabilities if c not in authority.covered(req.capabilities)]
            if missing:
                io = getattr(agent, "io", None)
                if io is None:
                    return "Not run: no approver is connected to this session."
                io.send({"type": "approval_needed", "id": req.id, "tool": "network", "capabilities": missing,
                         "command": command, "reason": reason,
                         "arguments": {"capabilities": missing, "command": command},
                         "description": f"outbound access to {', '.join(missing)} for one command"})
                reply = io.receive()                  # an interrupt raises UserInterrupt here
                approver = approver_of(agent) or "unknown"
                if reply.get("type") == "io_closed":
                    authority.decide(req, approver, False, reason="the approver disconnected")
                    return "Not run: the approver disconnected before answering."
                grant = authority.decide(req, approver, bool(reply.get("approved")), reply.get("scope", "once"),
                                         reply.get("feedback") or "")
                if not grant.approved:
                    hosts = ", ".join(c.removeprefix("net:") for c in missing)
                    return f"Not run: network access to {hosts} was not granted ({grant.reason})."
        return format_outcome(live.run(command, grant=grant, cancel=_cancel_fn(agent)))

    def read_file(path: str, agent=None) -> str:
        """Print a file from the sandboxed repository.

        Args:
            path: the file's path (relative to the repository root, or absolute)
        """
        return format_outcome(live.run(f"cat -- {shlex.quote(path)}", cancel=_cancel_fn(agent)))

    return [shell, read_file]


def journal_tool_calls(journal) -> list:
    """A ConnectOnion plugin: record every tool call before it runs."""
    def record(agent) -> None:
        pending = agent.current_session.get("pending_tool") or {}
        args = {k: v for k, v in (pending.get("arguments") or {}).items() if k != "summary"}
        journal.append("agent.tool_call", name=pending.get("name"), args=args, tool_id=pending.get("id"))
    return [before_each_tool(record)]


def build_agent(live: Live, authority: Authority, llm, max_iterations: int = 60) -> Agent:
    return Agent("allium-worker", llm=llm, tools=build_tools(live, authority),
                 system_prompt=SYSTEM_PROMPT + project_instructions(live.session.workspace),
                 max_iterations=max_iterations, plugins=[journal_tool_calls(live.session.journal)],
                 log=False, quiet=True)


GOOGLE_RETRIES = 16          # about two and a half minutes of backoff
KEYS_FILE = "~/.co/keys.env"  # ConnectOnion loads provider keys from here at import


def make_llm(model: str):
    """The live model through ConnectOnion. ``co/`` models need ``OPENONION_API_KEY`` (``co auth``); ``gemini-…`` and
    ``gemma-…`` models use Google AI Studio with ``GEMINI_API_KEY``."""
    from connectonion.core.llm import GeminiLLM, create_llm

    from .errors import AlliumError

    if model.startswith("co/") and not os.environ.get("OPENONION_API_KEY"):
        raise AlliumError(f"{model} needs OPENONION_API_KEY: run `co auth`, or pass --model with another provider's key")
    if model.startswith(("gemini", "gemma")) and not (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")):
        raise AlliumError(f"{model} needs GEMINI_API_KEY (a Google AI Studio key) in the environment or {KEYS_FILE}")
    if model.startswith("gpt-") and not os.environ.get("OPENAI_API_KEY"):
        raise AlliumError(f"{model} needs OPENAI_API_KEY in the environment or {KEYS_FILE}")
    # Gemma is not in ConnectOnion's model registry; it uses the same endpoint as Gemini.
    try:
        llm = GeminiLLM(model=model) if model.startswith("gemma") else create_llm(model)
    except ValueError as e:                      # an unknown model or a provider key ConnectOnion could not find
        raise AlliumError(f"{model}: {e}") from None
    if isinstance(llm, GeminiLLM):
        # AI Studio rate-limits per minute (429) and sheds load (503); the OpenAI client retries both with backoff,
        # but its default of 2 retries ends the turn within seconds.
        llm.client = llm.client.with_options(max_retries=GOOGLE_RETRIES)
    if model.startswith("gpt-6"):
        # OpenAI's chat-completions endpoint refuses tools for these models unless reasoning_effort is "none".
        complete = llm.complete

        def complete_with_tools(messages, tools=None, **kwargs):
            return complete(messages, tools=tools, **{"reasoning_effort": "none", **kwargs})
        llm.complete = complete_with_tools
    return llm
