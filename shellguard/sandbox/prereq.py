"""`shellguard doctor`: every prerequisite of the sandbox, checked explicitly.

Each check returns {check, ok, detail, fix}. Callers refuse to run anything if
any check fails; there is no degraded or unsandboxed mode.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from pathlib import Path

from .. import config


def _check(name: str, ok: bool, detail: str, fix: str = "") -> dict:
    return {"check": name, "ok": bool(ok), "detail": detail, "fix": "" if ok else fix}


def _run(argv: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=20)


def check_arch() -> dict:
    m = platform.machine()
    return _check("architecture", m == "x86_64" and platform.system() == "Linux", f"{platform.system()} {m}",
                  "the seccomp filter is only defined for Linux x86_64")


def check_bwrap() -> dict:
    path = shutil.which("bwrap")
    if not path:
        return _check("bubblewrap", False, "bwrap not found", "sudo apt install bubblewrap")
    v = _run([path, "--version"]).stdout.strip()
    return _check("bubblewrap", True, f"{path} ({v})")


def check_strace() -> dict:
    path = shutil.which("strace")
    return _check("strace (kernel denial observation)", bool(path), path or "strace not found",
                  "sudo apt install strace")


def check_userns() -> dict:
    if not shutil.which("bwrap"):
        return _check("unprivileged user namespaces", False, "bwrap missing", "sudo apt install bubblewrap")
    r = _run(["bwrap", "--unshare-all", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "true"])
    return _check("unprivileged user namespaces", r.returncode == 0,
                  "bwrap can create user/pid/net/mount namespaces" if r.returncode == 0 else r.stderr.strip(),
                  "enable kernel.unprivileged_userns_clone, or install the distro's bwrap AppArmor profile")


def check_systemd_user() -> dict:
    if not shutil.which("systemctl"):
        return _check("systemd user session", False, "systemctl not found", "a systemd-based distro is required")
    state = _run(["systemctl", "--user", "is-system-running"]).stdout.strip()
    ok = state in ("running", "degraded")
    return _check("systemd user session", ok, f"state={state or 'unknown'}",
                  "log in through a systemd user session (loginctl enable-linger $USER for headless use)")


def check_cgroup_delegation() -> dict:
    uid = os.getuid()
    p = Path(f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/cgroup.subtree_control")
    if not Path("/sys/fs/cgroup/cgroup.controllers").exists():
        return _check("cgroup v2 delegation", False, "cgroup v2 not mounted at /sys/fs/cgroup",
                      "boot with systemd.unified_cgroup_hierarchy=1")
    try:
        ctrl = set(p.read_text().split())
    except OSError as e:
        return _check("cgroup v2 delegation", False, f"cannot read {p}: {e}", "systemd user manager must be running")
    need = {"memory", "pids", "cpu"}
    return _check("cgroup v2 delegation", need <= ctrl, f"delegated controllers: {' '.join(sorted(ctrl))}",
                  "add Delegate=cpu memory pids to user@.service (systemctl edit user@.service)")


def check_scope_limits() -> dict:
    if not shutil.which("systemd-run"):
        return _check("transient scopes with limits", False, "systemd-run not found", "install systemd")
    r = _run(["systemd-run", "--user", "--scope", "--quiet", "-p", "TasksMax=7", "-p", "MemoryMax=32M", "--",
              "sh", "-c", "cg=$(cut -d: -f3 /proc/self/cgroup); cat /sys/fs/cgroup$cg/pids.max"])
    ok = r.returncode == 0 and r.stdout.strip() == "7"
    return _check("transient scopes with limits", ok, "pids.max applied in a user scope" if ok else (r.stderr or r.stdout).strip(),
                  "check that the systemd user manager can create transient scopes")


def check_yama() -> dict:
    p = Path("/proc/sys/kernel/yama/ptrace_scope")
    try:
        v = int(p.read_text())
    except OSError:
        return _check("yama ptrace_scope", False, "Yama LSM not present",
                      "the agent and nginx share a uid; Yama (ptrace_scope>=1) is relied on to stop /proc/<pid>/mem tampering")
    return _check("yama ptrace_scope", v >= 1, f"ptrace_scope={v}", "sudo sysctl kernel.yama.ptrace_scope=1")


def check_runtime_dir() -> dict:
    x = os.environ.get("XDG_RUNTIME_DIR")
    return _check("XDG_RUNTIME_DIR", bool(x) and Path(x).is_dir(), x or "unset",
                  "needs a systemd login session providing /run/user/$UID")


def check_rootfs() -> dict:
    from .rootfs import MANIFEST

    b = config.base_rootfs()
    ok = (b / MANIFEST).exists()
    return _check("base rootfs", ok, str(b) if ok else f"not built at {b}", "run `shellguard setup`")


def check_end_to_end() -> dict:
    """Boot the baseline environment and verify confinement from inside."""
    from .env import Environment

    try:
        with Environment.create("baseline") as env:
            r = env.exec("grep CapEff /proc/self/status; cat /proc/net/dev | tail -n +3 | cut -d: -f1 | tr -d ' '")
    except Exception as e:
        return _check("end-to-end confinement", False, f"{type(e).__name__}: {e}", "fix the failures above first")
    lines = r.stdout.split()
    ok = r.exit_code == 0 and "0000000000000000" in lines and lines[-1] == "lo" and lines.count("lo") == 1
    return _check("end-to-end confinement", ok, "joined env: no capabilities, loopback only" if ok else r.stdout + r.stderr,
                  "report this as a bug")


def run_all() -> list[dict]:
    results = [check_arch(), check_bwrap(), check_strace(), check_userns(), check_systemd_user(), check_cgroup_delegation(),
               check_scope_limits(), check_yama(), check_runtime_dir(), check_rootfs()]
    if all(r["ok"] for r in results):
        results.append(check_end_to_end())
    return results
