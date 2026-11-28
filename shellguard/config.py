"""Paths and resource ceilings. All limits live here so SANDBOX.md and the
tests can quote one source of truth."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# Alpine minirootfs pinned by version and sha256 (from
# dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/latest-releases.yaml,
# release date 2026-11-05).
ALPINE_VERSION = "3.24.4"
ALPINE_BRANCH = "v3.24"
ALPINE_ARCH = "x86_64"
ALPINE_TARBALL = f"alpine-minirootfs-{ALPINE_VERSION}-{ALPINE_ARCH}.tar.gz"
ALPINE_URL = (
    f"https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}/releases/{ALPINE_ARCH}/{ALPINE_TARBALL}"
)
ALPINE_SHA256 = "cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012"
ROOTFS_PACKAGES = ("nginx", "curl")

SLICE_PREFIX = "shellguard"  # systemd turns '-' into hierarchy: shellguard.slice/shellguard-<run>.slice


def cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "shellguard"


def base_rootfs() -> Path:
    return cache_dir() / "base-rootfs"


def runtime_dir() -> Path:
    """Per-user tmpfs (0700) for per-run state; never under $HOME."""
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if not xdg:
        from .errors import SandboxUnavailable

        raise SandboxUnavailable(
            "XDG_RUNTIME_DIR is not set (no systemd user session?)",
            "log in through a systemd-managed session so /run/user/$UID exists",
        )
    return Path(xdg) / "shellguard"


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
    """Ceilings for the long-lived target environment (nginx + init)."""

    memory_max: str = "256M"
    tasks_max: int = 128
    cpu_quota: str = "100%"
    runtime_max_sec: int = 1800     # environment lifetime ceiling
    tmp_size_bytes: int = 64 * 1024 * 1024
    run_size_bytes: int = 16 * 1024 * 1024


@dataclass(frozen=True)
class SandboxConfig:
    command_limits: Limits = field(default_factory=Limits)
    env_limits: EnvLimits = field(default_factory=EnvLimits)
    hostname: str = "web01"
    boot_timeout: float = 10.0
    slice_memory_max: str | None = None     # aggregate ceilings for the whole session (workspace sandbox)
    slice_tasks_max: int | None = None


# ------------------------------------------------------------------ workspace sandbox (v0.2)
def state_dir() -> Path:
    """Sessions, staged trees, change sets and journals. Never inside a workspace; never mounted in a sandbox."""
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "shellguard"


def config_file() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "shellguard" / "config.toml"


# Session resource budget. Real builds, package managers and test suites need far more than the legacy demo's
# 256 MiB per command (P1 finding: realistic workloads were OOM-killed there). The memory budget scales with the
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
    from .errors import ShellGuardError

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
        raise ShellGuardError(f"invalid memory limit {spec!r} (use e.g. \"50%\", \"6G\" or \"512M\")") from None
    if n < MIN_MEMORY:
        raise ShellGuardError(f"memory limit {spec!r} is below {MIN_MEMORY // 1024**2} MiB: too small to be useful")
    return n // 4096 * 4096


def workspace_limits(timeout: float = WORKSPACE_TIMEOUT, memory: str = WORKSPACE_MEMORY,
                     tasks: int = WORKSPACE_TASKS) -> Limits:
    """Per-command ceilings. A single command may use the whole session budget; the session's slice bounds the
    aggregate (background processes included)."""
    return Limits(memory_max=str(memory_bytes(memory)), tasks_max=tasks, cpu_quota="400%",
                  runtime_max_sec=int(timeout) + 30,
                  wall_timeout=timeout, cpu_seconds=int(timeout) * 4, file_size_bytes=4 * 1024**3,
                  open_files=4096, output_cap_bytes=1024 * 1024)
