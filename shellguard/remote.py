"""Clients of a served ShellGuard, built on ``connectonion.connect()`` (``RemoteAgent``).

Everything on the wire is ConnectOnion's (oip/0.1). Two thin adaptations,
both noted as mismatches in OIP-NOTES.md:

* **Local-only hosts.** ``RemoteAgent`` finds a host's direct endpoint through
  the relay registry. For a host served without the relay, we set the
  resolved endpoint ourselves (``ws://127.0.0.1:<port>/ws``) and point the
  relay fallback at a closed local port, so nothing leaves the machine.
* **Re-attaching from another process.** ``respond_to_approval()`` and
  ``stop()`` are designed for exactly this ("an earlier call left running on
  the Host"), but a *new* RemoteAgent has no public way to be told the session
  id and the pending request. We persist both after every call and restore
  them before the next one.

Session state lives in ``<home>/sessions/<session_id>.json`` (and ``latest.json``).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from connectonion import connect

from .errors import ShellGuardError
from .runtime import ShellGuardAgent

NO_RELAY = "ws://127.0.0.1:9"  # discard port: a relay fallback here fails fast and stays local


def remote_agent(ident: dict, meta: dict):
    r = connect(meta["address"], keys=ident, relay_url=None if meta.get("relay") else NO_RELAY)
    if not meta.get("relay"):
        r._resolved_endpoint = f"ws://127.0.0.1:{meta['port']}/ws"   # see module docstring
        r._endpoint_resolved = True
    return r


def sessions_dir(home: Path) -> Path:
    return home / "sessions"


def save_state(home: Path, meta: dict, r, *, pending: Optional[dict] = None, result: Optional[str] = None,
               done: Optional[bool] = None, role: str = "operator") -> dict:
    sid = getattr(r, "_session_id", None) or (r.current_session or {}).get("session_id")
    if not sid:
        raise ShellGuardError("the host did not name a session")
    path = sessions_dir(home) / f"{sid}.json"
    state = json.loads(path.read_text()) if path.exists() else {}
    state.update({"session_id": sid, "host": meta, "role": role, "pending": pending,
                  "last_event_id": getattr(r, "_last_event_id", None)})
    if result is not None:
        state.update({"result": result, "done": done, "verification": parse_verification(result)})
    sessions_dir(home).mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2) + "\n")
    (sessions_dir(home) / "latest.json").write_text(json.dumps(state, indent=2) + "\n")
    return state


def load_state(home: Path, session: Optional[str] = None) -> dict:
    p = sessions_dir(home) / (f"{session}.json" if session else "latest.json")
    if not p.exists():
        raise ShellGuardError(f"no session {session or ''} recorded under {sessions_dir(home)}".replace("  ", " "))
    return json.loads(p.read_text())


def attach(ident: dict, state: dict):
    """A RemoteAgent bound to an existing session (and its pending request, if any)."""
    r = remote_agent(ident, state["host"])
    r._session_id = state["session_id"]          # see module docstring
    r._last_event_id = state.get("last_event_id")
    r._pending_request = state.get("pending")
    return r


def parse_verification(result: str) -> Optional[dict]:
    marker = ShellGuardAgent.TRAILER
    if not result or marker not in result:
        return None
    line = result.split(marker, 1)[1].split("\n", 1)[0]
    try:
        v = json.loads(line)
    except ValueError:
        return None
    head = result.rsplit("audit-head ", 1)[1].strip() if "audit-head " in result else None
    return {**v, "audit_head": head}
