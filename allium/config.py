"""Paths and resource ceilings: one source of truth for the sandbox, its session budget and Allium's state."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

SLICE_PREFIX = "allium"  # systemd turns '-' into hierarchy: allium.slice/allium-<run>.slice


def runtime_dir() -> Path:
    """Per-user tmpfs (0700) for per-run state; never under $HOME."""
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if not xdg:
        from .errors import SandboxUnavailable

        raise SandboxUnavailable(
            "XDG_RUNTIME_DIR is not set (no systemd user session?)",
            "log in through a systemd-managed session so /run/user/$UID exists",
        )
    return Path(xdg) / "allium"


@dataclass(frozen=True)
class Limits:
    """Resource ceilings. Enforced by cgroup v2 (via systemd scopes) and rlimits."""

    memory_max: str = "256M"
    tasks_max: int = 64
    cpu_quota: str = "100%"
    runtime_max_sec: int = 60       # systemd RuntimeMaxSec backstop
    wall_timeout: float = 30.0      # host-side timeout; the primary time ceiling
    cpu_seconds: int = 20           # RLIMIT_CPU (SIGXCPU then SIGKILL)
    file_size_bytes: int = 64 * 1024 * 1024  # RLIMIT_FSIZE
    open_files: int = 256           # RLIMIT_NOFILE
    output_cap_bytes: int = 64 * 1024  # per stream, kept in memory


@dataclass(frozen=True)
class EnvLimits:
    """Ceilings for the sandbox's own init process (idle; it only keeps the namespaces alive)."""

    memory_max: str = "256M"
    tasks_max: int = 128
    cpu_quota: str = "100%"
    runtime_max_sec: int = 1800     # environment lifetime ceiling
    tmp_size_bytes: int = 64 * 1024 * 1024
    run_size_bytes: int = 16 * 1024 * 1024


@dataclass(frozen=True)
class SandboxConfig:
    env_limits: EnvLimits = field(default_factory=EnvLimits)
    boot_timeout: float = 10.0
    slice_memory_max: str | None = None     # aggregate ceilings for the whole session (workspace sandbox)
    slice_tasks_max: int | None = None


# ------------------------------------------------------------------ workspace sandbox
def state_dir() -> Path:
    """Sessions, staged trees, change sets and journals. Never inside a workspace; never mounted in a sandbox."""
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "allium"


def data_dir() -> Path:
    """Allium's ConnectOnion host identity. Never inside a workspace (host() also reads a .env beside it)."""
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "allium"


def config_file() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "allium" / "config.toml"


# Session resource budget. Real builds, package managers and test suites need far more than a small fixed
# per-command ceiling (ordinary tools were OOM-killed under 256 MiB). The memory budget scales with the
# machine: by default half of physical RAM for everything a session starts, so the host always keeps the other half.
WORKSPACE_TIMEOUT = 600.0
WORKSPACE_MEMORY = "50%"          # of physical RAM, or an absolute size such as "6G"
WORKSPACE_TASKS = 4096            # processes *and* threads; parallel builds and JVMs use many
MIN_MEMORY = 256 * 1024**2
_UNITS = {"K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}


def mem_total() -> int:
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) * 1024
    raise OSError("MemTotal not found in /proc/meminfo")


def memory_bytes(spec: str | int) -> int:
    """'50%' (of physical RAM), '6G', '512M', or a byte count; rounded down to whole pages."""
    from .errors import AlliumError

    s = str(spec).strip().upper().removesuffix("B")
    try:
        if s.endswith("%"):
            pct = float(s[:-1])
            if not 0 < pct <= 100:
                raise ValueError
            n = int(mem_total() * pct / 100)
        elif s and s[-1] in _UNITS:
            n = int(float(s[:-1]) * _UNITS[s[-1]])
        else:
            n = int(s)
    except ValueError:
        raise AlliumError(f"invalid memory limit {spec!r} (use e.g. \"50%\", \"6G\" or \"512M\")") from None
    if n < MIN_MEMORY:
        raise AlliumError(f"memory limit {spec!r} is below {MIN_MEMORY // 1024**2} MiB: too small to be useful")
    return n // 4096 * 4096


def workspace_limits(timeout: float = WORKSPACE_TIMEOUT, memory: str = WORKSPACE_MEMORY,
                     tasks: int = WORKSPACE_TASKS) -> Limits:
    """Per-command ceilings. A single command may use the whole session budget; the session's slice bounds the
    aggregate (background processes included)."""
    return Limits(memory_max=str(memory_bytes(memory)), tasks_max=tasks, cpu_quota="400%",
                  runtime_max_sec=int(timeout) + 30,
                  wall_timeout=timeout, cpu_seconds=int(timeout) * 4, file_size_bytes=4 * 1024**3,
                  open_files=4096, output_cap_bytes=1024 * 1024)
