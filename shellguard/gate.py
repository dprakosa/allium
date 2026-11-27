"""The path every agent shell command takes:

    policy pre-check ──deny──▶ explained denial (command never runs)
          │ allow
          ▼
    sandbox exec (OS enforcement) ──▶ OS facts ──▶ explained denials
          │
          ▼
    text for the agent  (condition A: "permission denied"; B: full explanation)

Every step is written to the audit log: the full command, the policy decision,
the result (output capped in the log), and each denial with its layer.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

from . import explain, policy
from .audit import AuditLog, cap
from .explain import Denial
from .sandbox.env import Environment
from .sandbox.result import ExecResult


@dataclass
class GateOutcome:
    command: str
    executed: bool
    text: str
    denials: list[Denial] = field(default_factory=list)
    result: Optional[ExecResult] = None

    @property
    def denied(self) -> bool:
        return bool(self.denials)


def format_result(res: ExecResult) -> str:
    parts = [f"exit code: {res.exit_code}"]
    if res.stdout:
        parts.append("stdout:\n" + res.stdout.rstrip("\n") + ("\n[stdout truncated]" if res.stdout_truncated else ""))
    if res.stderr:
        parts.append("stderr:\n" + res.stderr.rstrip("\n") + ("\n[stderr truncated]" if res.stderr_truncated else ""))
    if res.stragglers_killed:
        parts.append(f"note: {res.stragglers_killed} background process(es) were stopped when the command ended")
    return "\n".join(parts)


class CommandGate:
    def __init__(self, env: Environment, audit: AuditLog, condition: str,
                 on_denial: Optional[Callable[[dict], None]] = None):
        if condition not in explain.CONDITIONS:
            raise ValueError(f"condition must be one of {explain.CONDITIONS}")
        self.env, self.audit, self.condition = env, audit, condition
        self.on_denial = on_denial or (lambda d: None)

    def run(self, command: str, cancel: Optional[Callable[[], bool]] = None) -> GateOutcome:
        decision = policy.check(command)
        self.audit.append("command.requested", command=command, policy_allowed=decision.allowed,
                          policy_unparsed=decision.unparsed, condition=self.condition)
        if not decision.allowed:
            for d in decision.denials:
                self.audit.append("denial", **d.to_dict(), condition=self.condition)
                self.on_denial(d.to_dict())
            return GateOutcome(command, executed=False, text=explain.render_all(decision.denials, self.condition),
                               denials=decision.denials)

        res = self.env.exec(command, cancel=cancel)
        denials = [explain.from_os_fact(f, command) for f in res.denials]
        self.audit.append("command.result", command=command, exit_code=res.exit_code, duration=res.duration,
                          timed_out=res.timed_out, cancelled=res.cancelled, stragglers_killed=res.stragglers_killed,
                          stdout=cap(res.stdout), stderr=cap(res.stderr), os_facts=res.denials)
        for d in denials:
            self.audit.append("denial", **d.to_dict(), condition=self.condition)
            self.on_denial(d.to_dict())
        text = format_result(res)
        if denials:
            text += "\n\n" + explain.render_all(denials, self.condition)
        return GateOutcome(command, executed=True, text=text, denials=denials, result=res)
