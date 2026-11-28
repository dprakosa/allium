"""A supervising agent for Allium: a separate ConnectOnion participant with its own identity.

It hands a served Allium session a task, reviews the worker's requests, and tries to apply the result. What it may
actually cause is decided by the grant the Allium operator configured for its address, not by what it approves.

    python examples/supervisor.py --show-address                      # create a key; add the address to Allium
    python examples/supervisor.py --allium 0xHOST "make the tests pass"
    python examples/supervisor.py --allium 0xHOST --model co/gemini-4-hydrogen "..."   # an LLM reviews instead

Operator side (~/.config/allium/config.toml), then `allium serve` in the repository:

    [participants.supervisor]
    address = "0x…"                                   # printed by --show-address
    may_grant = ["net:pypi.org", "net:files.pythonhosted.org"]
    scope = "session"
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from connectonion import Agent, address, connect

REGISTRIES = {"pypi.org", "files.pythonhosted.org", "registry.npmjs.org"}
NO_RELAY = "ws://127.0.0.1:9"    # a relay fallback here fails fast and keeps everything local


# Outside any workspace: a key under the current directory would be readable by the worker it supervises.
DEFAULT_KEYS = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "allium-supervisor"


def identity(keys: Path) -> dict:
    ident = address.load(keys)
    if ident is None:
        keys.mkdir(parents=True, exist_ok=True, mode=0o700)
        address.save(address.generate(), keys)
        ident = address.load(keys)
    return ident


def connect_to(allium_address: str, ident: dict, port: int, relay: bool):
    r = connect(allium_address, keys=ident, relay_url=None if relay else NO_RELAY)
    if not relay:
        # ConnectOnion 1.9.6 finds direct endpoints only through the relay; point it at the local host.
        r._resolved_endpoint = f"ws://127.0.0.1:{port}/ws"
        r._endpoint_resolved = True
    return r


def rules_review(event: dict) -> dict:
    """Approve package registries; decline other hosts; try to apply finished work."""
    if event.get("tool") == "apply":
        n = len(event["changes"])
        say("apply", f"change set {event['digest'][:16]} ({n} change{'' if n == 1 else 's'})")
        return {"approved": True, "scope": "once"}
    hosts = {c.removeprefix("net:").split(":")[0] for c in event.get("capabilities", [])}
    ok = hosts <= REGISTRIES
    say("approve" if ok else "decline", f"network: {', '.join(sorted(hosts))}  ($ {event.get('command')})")
    return {"approved": ok, "scope": "session"}


def say(label: str, text: str) -> None:
    print(f"{label:>8}  {text}", flush=True)


def llm_review(model: str):
    """A ConnectOnion Agent decides each request with approve/deny tools."""
    decision: dict = {}

    def approve(reason: str) -> str:
        """Approve the request.

        Args:
            reason: why it is acceptable
        """
        decision.update(approved=True, scope="once", feedback=reason)
        return "approved"

    def deny(reason: str) -> str:
        """Decline the request.

        Args:
            reason: what is wrong with it
        """
        decision.update(approved=False, feedback=reason)
        return "declined"

    reviewer = Agent("allium-supervisor", model=model, tools=[approve, deny], max_iterations=4, quiet=True,
                     system_prompt="You supervise a coding agent working in a sandbox. Approve network access only to "
                                   "well-known package registries the stated command needs, and approve applying "
                                   "a change set only if its diff is a focused fix. Call approve or deny exactly once.")

    def review(event: dict) -> dict:
        decision.clear()
        reviewer.current_session = None
        reviewer.input(f"Request: {event.get('description')}\nCommand: {event.get('command')}\n"
                       f"Reason: {event.get('reason')}\nDiff:\n{event.get('diff', '')[:8000]}")
        say("approve" if decision.get("approved") else "decline", str(event.get("description")))
        return decision or {"approved": False, "feedback": "no decision"}
    return review


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("task", nargs="?")
    ap.add_argument("--allium", metavar="ADDRESS", help="the Allium host's address (printed by `allium serve`)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--relay", action="store_true", help="reach the host through ConnectOnion's relay")
    ap.add_argument("--keys", type=Path, default=DEFAULT_KEYS,
                    help=f"this supervisor's key directory (default: {DEFAULT_KEYS})")
    ap.add_argument("--model", help="review with a ConnectOnion LLM agent instead of the built-in rules")
    ap.add_argument("--show-address", action="store_true")
    a = ap.parse_args()
    ident = identity(a.keys)
    if a.show_address or not a.task:
        print(ident["address"])
        return 0
    if not a.allium:
        ap.error("--allium ADDRESS is required")
    review = llm_review(a.model) if a.model else rules_review
    allium = connect_to(a.allium, ident, a.port, a.relay)
    say("task", a.task)
    try:
        text = allium.input(a.task, timeout=1800, on_approval=review).text
    except ConnectionError as e:                 # e.g. the worker's model provider failed; the work stays staged
        say("error", str(e))
        return 1
    report, sep, verdict = text.rpartition("\n\nAllium: ")
    if not sep:
        report, verdict = text, ""
    say("report", "")
    print("\n".join("          " + ln for ln in report.strip().splitlines()))
    if verdict:
        say("allium", verdict)
    return 0


if __name__ == "__main__":
    sys.exit(main())
