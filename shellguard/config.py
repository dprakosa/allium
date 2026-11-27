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
