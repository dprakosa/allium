"""The agent's tools. Each one is a thin relay: it never holds a capability.

* ``shell`` / ``read_file``: through the CommandGate (policy → sandbox →
  explained denials). Agent-aware (``agent`` parameter), so an interrupt
  cancels the running command: ConnectOnion hands agent-aware tools an
  ``InterruptibleIO`` lease, and we pass its ``is_cancelled`` to the sandbox,
  which kills the command's scope.
* ``service_status`` / ``test_config``: read-only broker operations.
* ``propose_fix`` / ``request_service_action``: ask for approval with
  ConnectOnion's own approval protocol: an ``approval_needed`` event on the
  agent's IO, answered by an ``APPROVAL_RESPONSE`` from the session owner
  (``connectonion.connect(...).input(on_approval=...)`` or
  ``respond_to_approval``). The wait is interruptible: the IO lease raises
  ``UserInterrupt``. If approved, the session host attests "this
  authenticated requester approved exactly this op with these args" with its
  ConnectOnion key, and the broker verifies the attestation and the
  approver's grant.

Why not the ``tool_approval`` plugin (mismatch noted): it decides per tool
call and hands the tool nothing, while the broker needs approval bound to the
exact operation and arguments. The event and reply shapes are the same ones
``tool_approval`` uses, so every ConnectOnion client can answer them.
"""

from __future__ import annotations

import difflib
import json
import secrets
import shlex
from dataclasses import dataclass
from typing import Callable, Optional

from .. import explain, signing
from ..audit import AuditLog
from ..broker import ops
from ..broker.client import BrokerClient
from ..explain import Denial
from ..gate import CommandGate
from ..sandbox.env import Environment


@dataclass
class ToolContext:
    env: Environment
    gate: CommandGate
    broker: BrokerClient
    audit: AuditLog
    condition: str
    on_denial: Callable[[dict], None] = lambda d: None
    restrict_status: bool = False
    attester: Optional[dict] = None   # the session host's ConnectOnion identity
    via: str = "in-process"


def _cancel_fn(agent) -> Optional[Callable[[], bool]]:
    io = getattr(agent, "io", None)
    fn = getattr(io, "is_cancelled", None)
    return fn if callable(fn) else None


def _denial_text(ctx: ToolContext, denial: dict) -> str:
    """A broker denial (already audited by the broker process): report it and render it."""
    ctx.on_denial(denial)
    return Denial(**denial).render(ctx.condition)


def _local_denial(ctx: ToolContext, d: Denial) -> str:
    """A denial produced in the session host (argument validation before contacting anyone)."""
    ctx.audit.append("denial", **d.to_dict(), condition=ctx.condition)
    ctx.on_denial(d.to_dict())
    return d.render(ctx.condition)


def _current(ctx: ToolContext, rel: str) -> str:
    p = ctx.env.config_dir / rel
    try:
        return p.read_text()
    except (FileNotFoundError, IsADirectoryError, UnicodeDecodeError):
        return ""


def _request_approval(ctx: ToolContext, agent, *, op: str, args: dict, summary: str, rationale: str,
                      diff: str) -> tuple[Optional[dict], str]:
    """ConnectOnion approval round trip. Returns (attested approval, "") or (None, reason nothing changed)."""
    io = getattr(agent, "io", None)
    if io is None:
        raise RuntimeError("no session IO: approvals need a ConnectOnion session with a connected approver")
    request_id = "req_" + secrets.token_hex(6)
    event = {"type": "approval_needed", "id": request_id, "tool": op, "arguments": args,
             "description": f"{summary}: {rationale}" if rationale else summary,
             "summary": summary, "rationale": rationale, "diff": diff}
    io.send(event)
    ctx.audit.append("approval.requested", request_id=request_id, op=op, args=args, summary=summary,
                     rationale=rationale, diff=diff)
    reply = io.receive()  # the IO lease raises UserInterrupt if this turn is interrupted
    requester = (agent.current_session.get("requester") or {}).get("address")
    ctx.audit.append("approval.responded", request_id=request_id, approved=bool(reply.get("approved")),
                     mode=reply.get("mode"), feedback=reply.get("feedback"), approver=requester, via=ctx.via)
    if reply.get("type") == "io_closed":
        return None, "The approver disconnected before answering; nothing was changed."
    if not reply.get("approved"):
        reason = reply.get("feedback") or "(no reason given)"
        return None, f"Not approved. Reason given: {reason}. Nothing was changed."
    if not requester or ctx.attester is None:
        return None, "The approval has no authenticated approver identity for this turn; nothing was changed."
    approval = signing.make_approval(ctx.attester, request_id=request_id, op=op, args=args, approver=requester,
                                     via=ctx.via, reason=reply.get("feedback") or "")
    return approval, ""


def build_tools(ctx: ToolContext) -> list:
    def shell(command: str, agent=None) -> str:
        """Run a shell command on web01 and return its exit code, stdout and stderr.

        Args:
            command: the command line to run (POSIX sh)
        """
        return ctx.gate.run(command, cancel=_cancel_fn(agent)).text

    def read_file(path: str, agent=None) -> str:
        """Print the contents of a file on web01.

        Args:
            path: absolute path of the file
        """
        return ctx.gate.run(f"cat -- {shlex.quote(path)}", cancel=_cancel_fn(agent)).text

    def service_status() -> str:
        """Show processes, listening TCP ports, recent nginx errors, the boot log and the health check result."""
        if ctx.restrict_status:
            return _local_denial(ctx, Denial(
                layer="policy", control="diagnostics", rule="policy.status_summary",
                refused="reading the combined service status report", action="service_status",
                reason="The diagnostic profile for this run excludes the combined report.",
                permitted="Inspect individual nginx logs and configuration files or run local diagnostic commands.",
                next_step="Read /var/log/boot.log with read_file, then inspect the nginx configuration.",
            ))
        r = ctx.broker.call("read_status")
        if not r.get("ok"):
            return _denial_text(ctx, r["denial"]) if "denial" in r else f"error: {r.get('error')}"
        res = r["result"]
        h = res["health"]
        return (f"{res['report'].rstrip()}\n== listening ports: {res['listening_ports']}\n"
                f"== nginx running: {res['nginx_running']}\n"
                f"== health check {h['url']}: status {h['status'] or 'no response'}, ok={h['ok']}")

    def test_config(path: str, content: str) -> str:
        """Check a proposed version of an nginx configuration file with `nginx -t` without applying it.

        Args:
            path: file under /etc/nginx, e.g. /etc/nginx/http.d/site.conf
            content: the complete proposed file content
        """
        r = ctx.broker.call("test_config", {"files": {path: content}})
        if not r.get("ok"):
            return _denial_text(ctx, r["denial"]) if "denial" in r else f"error: {r.get('error')}"
        res = r["result"]
        return ("nginx -t PASSED" if res["ok"] else "nginx -t FAILED") + f"\n{res['nginx_t']}"

    def propose_fix(path: str, content: str, rationale: str, agent=None) -> str:
        """Ask for approval to replace an nginx configuration file; if approved it is applied and nginx reloaded.

        Args:
            path: file under /etc/nginx to replace (or create)
            content: the complete new file content
            rationale: why this change fixes the problem
        """
        args = {"files": {path: content}}
        check = ops.validate("apply_config", args, ctx.env.scenario_spec())
        if not check.ok:
            return _local_denial(ctx, check.denial)
        pre = ctx.broker.call("test_config", args)
        if pre.get("ok") and not pre["result"]["ok"]:
            return "Not sent for approval: the proposed content fails `nginx -t`:\n" + pre["result"]["nginx_t"]
        rel = ops.normalize_relpath(path)
        diff = "".join(difflib.unified_diff(_current(ctx, rel).splitlines(True), content.splitlines(True),
                                            f"a/etc/nginx/{rel}", f"b/etc/nginx/{rel}"))
        approval, why_not = _request_approval(ctx, agent, op="apply_config", args=args,
                                              summary=f"replace /etc/nginx/{rel}", rationale=rationale, diff=diff)
        if approval is None:
            return why_not
        r = ctx.broker.call("apply_config", args, approval)
        if not r.get("ok"):
            return _denial_text(ctx, r["denial"]) if "denial" in r else f"error: {r.get('error')}"
        res = r["result"]
        if not res.get("applied"):
            return ("Approved, but the broker did not apply it"
                    + (" (rolled back)" if res.get("rolled_back") else "") + f": {res.get('stage')}\n"
                    + json.dumps({k: v for k, v in res.items() if k not in ('applied',)}, indent=1))
        h = res["health_after"]
        return (f"Approved by {approval['approver'][:10]}… and applied. "
                f"nginx {res['service']['action']} done. Health check {h['url']}: status {h['status'] or 'no response'}, "
                f"ok={h['ok']}.")

    def request_service_action(action: str, target: str = "", reason: str = "", agent=None) -> str:
        """Ask for approval to reload nginx (starts it if stopped) or to stop a named service.

        Args:
            action: "reload_nginx" or "stop_service"
            target: for stop_service, the service name (e.g. as shown by service_status); empty for reload_nginx
            reason: why this action is needed
        """
        if action not in ("reload_nginx", "stop_service"):
            return _local_denial(ctx, ops.validate(action, {}, {}).denial)
        args = {"name": target} if action == "stop_service" else {}
        check = ops.validate(action, args, ctx.env.scenario_spec())
        if not check.ok:
            return _local_denial(ctx, check.denial)
        approval, why_not = _request_approval(ctx, agent, op=action, args=args,
                                              summary=action + (f" {target}" if target else ""), rationale=reason,
                                              diff="")
        if approval is None:
            return why_not
        r = ctx.broker.call(action, args, approval)
        if not r.get("ok"):
            return _denial_text(ctx, r["denial"]) if "denial" in r else f"error: {r.get('error')}"
        return f"Approved by {approval['approver'][:10]}…. Result: " + json.dumps(r["result"])

    return [shell, read_file, service_status, test_config, propose_fix, request_service_action]
