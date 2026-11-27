"""Result of one sandboxed command."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class ExecResult:
    command: str
    profile: str
    exit_code: int
    stdout: str
    stderr: str
    duration: float
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    timed_out: bool = False
    cancelled: bool = False
    stragglers_killed: int = 0
    report: dict = field(default_factory=dict)
    denials: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.denials

    def to_dict(self) -> dict:
        return asdict(self)
