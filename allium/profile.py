"""The sandbox profile for a session: defaults, then the operator's config file, then command-line flags.

Only the operator decides these (the agent cannot), and nothing in the workspace can change them:

    # ~/.config/allium/config.toml
    [sandbox]
    ro = ["~/.local/share/uv/python", "~/.cargo", "~/.rustup"]   # read-only shares (toolchains)
    path = ["~/.cargo/bin", "/usr/local/go/bin"]                  # prepended to PATH inside the sandbox
    [sandbox.env]
    CI = "1"                                                     # explicit values only; visible to the agent
    [limits]
    timeout = 600
    memory = "50%"        # of physical RAM (default), or an absolute size such as "6G"
    tasks = 4096

    [participants.reviewer]                 # someone who may join a served session (`allium serve`)
    address = "0x…"                         # their ConnectOnion address: who they are
    may_grant = ["net:pypi.org"]            # what they may authorise; add "apply" to let them apply changes
    scope = "session"                       # widest scope they may give: "once" (default) or "session"
    ttl = 1800                              # seconds a session-scope grant lasts
"""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import config
from .errors import AlliumError


@dataclass(frozen=True)
class Profile:
    ro: tuple[str, ...] = ()
    path: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    timeout: float = config.WORKSPACE_TIMEOUT
    memory: str = config.WORKSPACE_MEMORY
    tasks: int = config.WORKSPACE_TASKS

    def limits(self) -> config.Limits:
        return config.workspace_limits(self.timeout, self.memory, self.tasks)

    def memory_bytes(self) -> int:
        return config.memory_bytes(self.memory)

    def ro_paths(self) -> list[Path]:
        return [Path(p).expanduser() for p in self.ro]

    def path_entries(self) -> list[str]:
        return [str(Path(p).expanduser()) for p in self.path]

    def to_dict(self) -> dict:
        return {**asdict(self), "memory_bytes": self.memory_bytes()}

    def digest(self) -> str:
        return hashlib.sha256(json.dumps(self.to_dict(), sort_keys=True).encode()).hexdigest()


def load(*, ro: list[str] = (), path: list[str] = (), env: list[str] = (), timeout: float | None = None,
         memory: str | None = None, config_path: Path | None = None) -> Profile:
    data: dict = {}
    cfg = config_path or config.config_file()
    if cfg.exists():
        try:
            data = tomllib.loads(cfg.read_text())
        except tomllib.TOMLDecodeError as e:
            raise AlliumError(f"{cfg}: {e}") from None
    sb, lim = data.get("sandbox", {}), data.get("limits", {})
    envs = {str(k): str(v) for k, v in sb.get("env", {}).items()}
    for kv in env:
        if "=" not in kv:
            raise AlliumError(f"--env expects NAME=VALUE, got {kv!r}")
        k, v = kv.split("=", 1)
        envs[k] = v
    prof = Profile(
        ro=tuple([*sb.get("ro", []), *ro]),
        path=tuple([*path, *sb.get("path", [])]),
        env=envs,
        timeout=float(timeout or lim.get("timeout", config.WORKSPACE_TIMEOUT)),
        memory=str(memory or lim.get("memory", config.WORKSPACE_MEMORY)),
        tasks=int(lim.get("tasks", config.WORKSPACE_TASKS)),
    )
    prof.memory_bytes()
    return prof


ADDRESS = re.compile(r"^0x[0-9a-f]{64}$")


def load_participants(config_path: Path | None = None) -> list:
    """Participants from the operator's config: a ConnectOnion address (identity) and a grant (authority)."""
    from .authz import Participant, parse_net

    cfg = config_path or config.config_file()
    data = tomllib.loads(cfg.read_text()) if cfg.exists() else {}
    out = []
    for name, p in (data.get("participants") or {}).items():
        addr = str(p.get("address", "")).lower()
        if not ADDRESS.match(addr):
            raise AlliumError(f"{cfg}: participants.{name}.address must be a ConnectOnion address (0x + 64 hex)")
        grants = [str(g) for g in p.get("may_grant", [])]
        for g in grants:
            if g == "*":
                raise AlliumError(f"{cfg}: participants.{name}: \"*\" is reserved for the local operator")
            if g != "apply":
                try:
                    parse_net(g, pattern=True)
                except Exception as e:
                    raise AlliumError(f"{cfg}: participants.{name}: {g!r}: {e}") from None
        scope = str(p.get("scope", "once"))
        if scope not in ("once", "session"):
            raise AlliumError(f"{cfg}: participants.{name}.scope must be \"once\" or \"session\"")
        out.append(Participant(f"co:{addr}", tuple(grants), scope, float(p.get("ttl", 1800)), name))
    return out
