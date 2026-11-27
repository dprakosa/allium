"""Serve ShellGuard with ConnectOnion's ``host()``.

One ``serve`` process is one broken machine: it builds a ``Workbench``
(sandboxed environment, broker, audit log, ShellGuard agent) and hands the
agent to ``connectonion.host()``. Everything about the session layer is
ConnectOnion's:

* **identity:** the host's ConnectOnion address key (``<home>/identities/host``);
* **authentication:** signed CONNECT/INPUT/APPROVAL_RESPONSE frames, replay
  protection, recipient binding;
* **connect-time authorisation:** ``trust="strict"`` plus a whitelist of the
  approver identities in approvers.json; any other key is refused at CONNECT;
* **sessions, streaming events, approvals** (``approval_needed`` →
  ``APPROVAL_RESPONSE``, which only the session owner may answer),
  **interrupt** (INTERRUPT) and **resume** (reconnect with ``session_id``;
  continue with another INPUT).

ShellGuard adds what sits behind the agent: the sandbox, the broker (which
re-checks every approval's attestation and the approver's grant), explained
denials, and independent verification appended to every OUTPUT.

By default the host is local-only (``relay_url=None``). ``--relay`` announces
it on ConnectOnion's public relay, which publishes the agent's address; it is
opt-in for that reason.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

from . import signing
from .runtime import Workbench, WorkbenchConfig

VIA = "connectonion host(): APPROVAL_RESPONSE from the authenticated session owner"


def served_dir(home: Path) -> Path:
    return home / "served"


def host_co_dir(home: Path) -> Path:
    """ConnectOnion's co_dir for the host: holds keys/agent.key (the host identity) and host state."""
    return signing.identity_dir("host", home)


def _keep_home_instruction_files_untouched() -> None:
    """``host()`` startup calls ``agent_index.refresh()``, which writes ConnectOnion's
    command index into ``~/.claude/CLAUDE.md`` and ``~/.codex/AGENTS.md``. A
    troubleshooting service has no business editing the operator's personal
    assistant instructions, so ShellGuard turns that one step off. (Noted in
    OIP-NOTES.md, section 5.5.)"""
    from connectonion.cli.commands import agent_index

    agent_index.refresh = lambda app=None: []


def serve(cfg: WorkbenchConfig, llm, *, port: int, relay: bool = False) -> None:
    """Build the machine and serve its agent until interrupted. Blocks."""
    from connectonion import host

    _keep_home_instruction_files_untouched()

    home = cfg.home = cfg.home or signing.home()
    cfg.via = VIA
    cfg.verify_each_turn = True
    approvers = signing.load_approvers(signing.approvers_path(home))
    signing.load_attesters(signing.approvers_path(home))
    host_ident = signing.load_identity("host", home)
    wb = Workbench(cfg, llm).open()
    meta_path = served_dir(home) / f"{wb.env.run_id}.json"
    latest = served_dir(home) / "latest.json"
    try:
        served_dir(home).mkdir(parents=True, exist_ok=True)
        meta = {"address": host_ident["address"], "port": port, "relay": relay, "pid": os.getpid(),
                "run_id": wb.env.run_id, "scenario": cfg.scenario, "condition": cfg.condition,
                "audit": str(wb.run_dir / "audit.jsonl")}
        meta_path.write_text(json.dumps(meta, indent=2) + "\n")
        latest.write_text(json.dumps(meta, indent=2) + "\n")
        wb.audit.append("host.start", **meta)
        kwargs = {} if relay else {"relay_url": None}
        host(wb.agent, port=port, co_dir=host_co_dir(home), trust="strict", whitelist=list(approvers),
             **kwargs)
    finally:
        wb.audit.append("host.stop")
        wb.close()
        meta_path.unlink(missing_ok=True)
        try:
            if json.loads(latest.read_text()).get("run_id") == wb.env.run_id:
                latest.unlink()
        except (OSError, ValueError):
            pass


def served(home: Path, run_id: Optional[str] = None) -> dict:
    p = served_dir(home) / (f"{run_id}.json" if run_id else "latest.json")
    if not p.exists():
        from .errors import ShellGuardError

        raise ShellGuardError("no ShellGuard host is being served here; start one with `shellguard serve`")
    return json.loads(p.read_text())
