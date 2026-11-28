"""Thin wrappers over `systemd-run --user --scope` and `systemctl --user`.

Why systemd scopes: cgroup v2 limits apply to every process in the cgroup,
and a child cannot leave its cgroup without write access to cgroupfs (which
is not mounted inside the sandbox). So memory/pids/CPU ceilings follow the
whole process tree, including grandchildren and daemonised processes.

Every run gets a slice ``shellguard-<run>.slice``; every process group we start
(environment, each agent command, each broker service operation) is a scope
inside it. Stopping the slice kills everything that run ever started.
"""

from __future__ import annotations

import shutil
import subprocess

from .. import hostcmd
from ..errors import SandboxUnavailable


def require(binary: str, fix: str) -> str:
    path = shutil.which(binary)
    if not path:
        raise SandboxUnavailable(f"`{binary}` not found on PATH", fix)
    return path


def scope_argv(
    *,
    unit: str,
    slice_: str,
    memory_max: str,
    tasks_max: int,
    cpu_quota: str,
    runtime_max_sec: int,
) -> list[str]:
    return [
        require("systemd-run", "install systemd and log in with a user session"),
        "--user", "--scope", "--quiet",
        f"--slice={slice_}",
        f"--unit={unit}",
        "-p", f"MemoryMax={memory_max}",
        "-p", "MemorySwapMax=0",
        "-p", f"TasksMax={tasks_max}",
        "-p", f"CPUQuota={cpu_quota}",
        "-p", f"RuntimeMaxSec={runtime_max_sec}",
        "-p", "CollectMode=inactive-or-failed",  # garbage-collect OOM-killed/timed-out scopes too
        "--",
    ]


def _systemctl(*args: str, check: bool = False) -> subprocess.CompletedProcess:
    return hostcmd.run(["systemctl", "--user", *args], check=check)


def set_slice_limits(slice_: str, memory_max: str | None, tasks_max: int | None) -> None:
    """Aggregate ceilings for everything a session ever starts (all its scopes live in this slice).

    Deliberately no MemoryHigh: with swap disabled, anonymous memory cannot be reclaimed, so a soft limit only
    throttles a runaway into a long stall instead of a prompt, explained OOM kill. MemoryMax already reclaims page
    cache before it kills anything."""
    props = [f"MemoryMax={memory_max}", "MemorySwapMax=0"] if memory_max else []
    props += [f"TasksMax={tasks_max}"] if tasks_max else []
    r = _systemctl("set-property", "--runtime", slice_, *props)
    if r.returncode != 0:
        raise SandboxUnavailable(f"could not set limits on {slice_}: {r.stderr.strip()}",
                                 "check that the systemd user manager delegates memory and pids")


def is_active(unit: str) -> bool:
    return _systemctl("is-active", "--quiet", unit).returncode == 0


def kill_unit(unit: str) -> None:
    """SIGKILL every process in a unit (scope or slice). Idempotent."""
    _systemctl("kill", "--signal=SIGKILL", unit)


def stop_unit(unit: str) -> None:
    """Stop a unit; for a slice this stops (kills) all scopes inside it. Idempotent."""
    _systemctl("stop", unit)


def reset_failed(pattern: str) -> None:
    _systemctl("reset-failed", pattern)


def control_group(unit: str) -> str | None:
    r = _systemctl("show", "-p", "ControlGroup", "--value", unit)
    v = r.stdout.strip()
    return v or None


def list_units(pattern: str) -> list[str]:
    r = _systemctl("list-units", "--all", "--no-legend", "--plain", pattern)
    return [line.split()[0] for line in r.stdout.splitlines() if line.strip()]
