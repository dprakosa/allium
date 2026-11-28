"""`shellguard doctor`: every prerequisite of the staged sandbox, checked explicitly.

(``check_strace``, ``check_yama`` and ``check_rootfs`` serve only the legacy v0.1 nginx demo.)

Each check returns {check, ok, detail, fix}. Callers refuse to run anything if
any check fails; there is no degraded or unsandboxed mode.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from pathlib import Path

from .. import config, hostcmd


def _check(name: str, ok: bool, detail: str, fix: str = "") -> dict:
    return {"check": name, "ok": bool(ok), "detail": detail, "fix": "" if ok else fix}


def _run(argv: list[str]) -> subprocess.CompletedProcess:
    return hostcmd.run(argv, timeout=20)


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


def check_bwrap_overlay() -> dict:
    """bubblewrap >= 0.8 with overlay mounts inside an unprivileged user namespace (the staged workspace)."""
    import tempfile

    if not shutil.which("bwrap"):
        return _check("overlay in a user namespace", False, "bwrap missing", "sudo apt install bubblewrap")
    with tempfile.TemporaryDirectory() as t:
        low, up, wk = (Path(t) / n for n in ("low", "up", "wk"))
        for d in (low, up, wk):
            d.mkdir()
        r = _run(["bwrap", "--unshare-user", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
                  "--overlay-src", str(low), "--overlay", str(up), str(wk), str(low),
                  "sh", "-c", f"echo x > {low}/f"])
        ok = r.returncode == 0 and (up / "f").exists() and not (low / "f").exists()
        detail = "writes land in the upper layer; the lower layer is untouched" if ok else (r.stderr or "").strip()
        for root, dirs, _ in os.walk(wk):
            for d in dirs:
                os.chmod(os.path.join(root, d), 0o700)
    return _check("overlay in a user namespace", ok, detail,
                  "needs bubblewrap >= 0.8 and a kernel with unprivileged overlayfs (>= 5.11)")


def check_staged_sandbox() -> dict:
    """Start a real staged sandbox on a throwaway Git workspace and check confinement from inside."""
    import tempfile

    from dulwich.repo import Repo

    from ..profile import Profile
    from .staged import StagedSandbox

    with tempfile.TemporaryDirectory(dir=config.state_dir().parent if config.state_dir().parent.exists() else None) as t:
        ws, up, wk = Path(t) / "ws", Path(t) / "up", Path(t) / "wk"
        ws.mkdir()
        Repo.init(str(ws)).close()
        try:
            with StagedSandbox.start(ws, up, wk, Profile(timeout=30)) as sb:
                r = sb.run("grep CapEff /proc/self/status; cat /proc/net/dev | tail -n +3 | cut -d: -f1 | tr -d ' '; "
                           "ls -A $HOME; echo staged > probe.txt")
                sb.freeze()
                sb.thaw()
                pids = (sb._cgroup() / "pids.max").read_text().strip()
        except Exception as e:
            return _check("staged sandbox", False, f"{type(e).__name__}: {e}", "fix the failures above first")
        finally:
            for root, dirs, _ in os.walk(t):
                for d in dirs:
                    os.chmod(os.path.join(root, d), 0o700)
        lines = r.stdout.split()
        # $HOME is an empty tmpfs; only the workspace's own ancestors appear in it (as empty directories).
        from .view import home
        rel = ws.resolve().relative_to(home()).parts[0] if ws.resolve().is_relative_to(home()) else None
        home_entries = lines[lines.index("lo") + 1:] if "lo" in lines else ["?"]
        ok = (r.exit_code == 0 and "0000000000000000" in lines and lines.count("lo") == 1 and "eth0" not in lines
              and home_entries in ([], [rel]) and (up / "probe.txt").exists() and not (ws / "probe.txt").exists()
              and pids != "max")
    return _check("staged sandbox", ok,
                  "no capabilities, loopback only, empty home, writes staged, session limits set, freezer works"
                  if ok else (r.stdout + r.stderr)[-400:], "report this as a bug")


def check_state_dir() -> dict:
    d = config.state_dir()
    try:
        d.mkdir(parents=True, exist_ok=True)
        ok = os.access(d, os.W_OK)
    except OSError as e:
        return _check("state directory", False, f"{d}: {e.strerror}", "make $XDG_STATE_HOME writable")
    return _check("state directory", ok, str(d), "make $XDG_STATE_HOME writable")


def toolchain_suggestions() -> dict | None:
    """PATH entries the sandbox cannot see, as `ro`/`path` config the operator may choose to add."""
    from ..profile import load
    from .view import Refused, canonical_ro, home

    prof = load()
    visible = ("/usr/", "/bin", "/sbin", "/lib")
    ro, path = [], []
    for entry in os.environ.get("PATH", "").split(":"):
        if not entry or entry.startswith(visible) or entry in prof.path_entries():
            continue
        real = os.path.realpath(entry)
        if not os.path.isdir(real) or real.startswith(visible):
            continue
        if real.startswith("/snap/") or any(real.startswith(str(r)) for r in prof.ro_paths()):
            continue                                # snap binaries need snapd: they cannot run in a sandbox
        share = real
        parent = os.path.dirname(real)
        if os.path.basename(real) == "bin" and parent not in (str(home()), str(home() / ".local")):
            share = parent                          # e.g. node's bin/ needs its sibling lib/
        try:
            canonical_ro(share)
        except Refused:
            continue
        shown_ro, shown_path = (x.replace(str(home()), "~", 1) for x in (share, real))
        if shown_ro not in ro:
            ro.append(shown_ro)
        if shown_path not in path:
            path.append(shown_path)
    return {"ro": ro, "path": path} if ro else None


def run_all() -> list[dict]:
    results = [check_arch(), check_bwrap(), check_userns(), check_bwrap_overlay(), check_systemd_user(),
               check_cgroup_delegation(), check_scope_limits(), check_runtime_dir(), check_state_dir()]
    if all(r["ok"] for r in results):
        results.append(check_staged_sandbox())
    return results
