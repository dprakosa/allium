"""Enter a running target environment and execute one command under full confinement.

Executed as ``python -I -m shellguard.sandbox.launch ...`` in a fresh,
single-threaded interpreter (``setns(CLONE_NEWUSER)`` refuses multithreaded
callers), already placed in its own cgroup v2 scope by ``systemd-run``.

Subcommands
-----------
``exec --pid P --profile agent|service --report-fd F [limits] -- argv...``
    1. open this scope's cgroup counters (memory.events, pids.events) *before*
       leaving the host mount namespace, so they can be re-read afterwards;
    2. setns into the user namespace that **owns** the environment's
       namespaces (bwrap nests two user namespaces; the inner one owns nothing),
       then net, ipc, uts, cgroup, pid and mnt, then the inner user namespace;
    3. setrlimit (CPU, FSIZE, NOFILE, CORE=0) — inherited by every descendant;
    4. drop every capability (bounding set, then capset to zero) and set
       PR_SET_NO_NEW_PRIVS;
    5. load the libseccomp filter for the profile;
    6. fork + execve the command with a clean environment. The child is
       created inside the environment's PID namespace.
    It then waits, re-reads the cgroup counters, and writes one JSON report
    line to ``--report-fd``.

``sysctl --pid P``
    Join the owning user namespace and the environment's *network* namespace
    and set ``net.ipv4.ip_unprivileged_port_start=0`` there, so an
    unprivileged nginx can bind :80 inside the sandbox. This sysctl is per
    network namespace; the host's value is untouched.

Everything this module needs is imported at the top: after ``setns`` into the
environment's mount namespace the host filesystem (and Python's stdlib) is no
longer reachable.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import errno
import fcntl
import json
import os
import resource
import signal
import sys
import time

from . import seccomp

NS_GET_USERNS = 0xB701
CLONE_NEWCGROUP = 0x02000000  # not exported by the os module
PR_SET_NO_NEW_PRIVS = 38
PR_CAPBSET_DROP = 24
LINUX_CAPABILITY_VERSION_3 = 0x20080522
CAP_LAST_CAP_FALLBACK = 63

CLEAN_ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/tmp",
    "TERM": "dumb",
    "LANG": "C.UTF-8",
    "PWD": "/",
}

_libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
_libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
_libc.prctl.restype = ctypes.c_int


class _CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _CapData(ctypes.Structure):
    _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32), ("inheritable", ctypes.c_uint32)]


def _prctl(option: int, arg2: int = 0, arg3: int = 0) -> None:
    if _libc.prctl(option, arg2, arg3, 0, 0) != 0:
        e = ctypes.get_errno()
        raise OSError(e, f"prctl({option}) failed: {os.strerror(e)}")


def _cap_last() -> int:
    try:
        with open("/proc/sys/kernel/cap_last_cap") as f:
            return int(f.read())
    except OSError:
        return CAP_LAST_CAP_FALLBACK


def drop_all_capabilities(cap_last: int) -> None:
    for cap in range(cap_last + 1):
        if _libc.prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0 and ctypes.get_errno() != errno.EINVAL:
            e = ctypes.get_errno()
            raise OSError(e, f"PR_CAPBSET_DROP({cap}): {os.strerror(e)}")
    hdr = _CapHeader(LINUX_CAPABILITY_VERSION_3, 0)
    data = (_CapData * 2)()
    if _libc.capset(ctypes.byref(hdr), data) != 0:
        e = ctypes.get_errno()
        raise OSError(e, f"capset: {os.strerror(e)}")
    _prctl(PR_SET_NO_NEW_PRIVS, 1)


def prepare_seccomp(profile: str):
    """Build the libseccomp filter while the host filesystem (and libseccomp.so) is still visible."""
    return seccomp.build_filter(profile)


def install_seccomp(prepared) -> None:
    prepared.load()  # libseccomp: seccomp(SECCOMP_SET_MODE_FILTER) with NO_NEW_PRIVS


def _open_ns(pid: int) -> dict[str, int]:
    names = ("user", "net", "ipc", "uts", "cgroup", "pid", "mnt")
    return {n: os.open(f"/proc/{pid}/ns/{n}", os.O_RDONLY | os.O_CLOEXEC) for n in names}


def join_environment(pid: int) -> None:
    fds = _open_ns(pid)
    owner = fcntl.ioctl(fds["net"], NS_GET_USERNS)
    os.setns(owner, os.CLONE_NEWUSER)
    os.close(owner)
    for name, flag in (
        ("net", os.CLONE_NEWNET),
        ("ipc", os.CLONE_NEWIPC),
        ("uts", os.CLONE_NEWUTS),
        ("cgroup", CLONE_NEWCGROUP),
        ("pid", os.CLONE_NEWPID),
        ("mnt", os.CLONE_NEWNS),
    ):
        os.setns(fds[name], flag)
    os.setns(fds["user"], os.CLONE_NEWUSER)
    for fd in fds.values():
        os.close(fd)
    os.chdir("/")


def _open_cgroup_counters() -> dict[str, int]:
    """fds onto this process's own cgroup counter files (host view)."""
    with open("/proc/self/cgroup") as f:
        path = f.read().strip().split("::", 1)[-1]
    out = {"_path": path}  # type: ignore[dict-item]
    for name in ("memory.events", "pids.events"):
        try:
            out[name] = os.open(f"/sys/fs/cgroup{path}/{name}", os.O_RDONLY | os.O_CLOEXEC)
        except OSError:
            pass
    return out


def _read_counters(fds: dict) -> dict[str, dict[str, int]]:
    res: dict[str, dict[str, int]] = {}
    for name, fd in fds.items():
        if name.startswith("_"):
            continue
        try:
            raw = os.pread(fd, 4096, 0).decode()
        except OSError:
            continue
        res[name] = {k: int(v) for k, v in (line.split() for line in raw.splitlines() if line.strip())}
    return res


def cmd_exec(a: argparse.Namespace) -> int:
    report_fd = a.report_fd
    os.set_inheritable(report_fd, False)
    if a.trace_fd is not None:
        os.write(a.trace_fd, f"launcher {os.getpid()}\n".encode())
        os.close(a.trace_fd)
        # A harmless marker verifies that the host actually observes failures.
        try:
            os.close(-1)
        except OSError:
            pass
    counters = _open_cgroup_counters()
    before = _read_counters(counters)
    cap_last = _cap_last()
    prepared = prepare_seccomp(a.profile)
    stage = "join"
    try:
        join_environment(a.pid)
        stage = "rlimit"
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_CPU, (a.cpu_seconds, a.cpu_seconds + 2))
        resource.setrlimit(resource.RLIMIT_FSIZE, (a.fsize, a.fsize))
        resource.setrlimit(resource.RLIMIT_NOFILE, (a.nofile, a.nofile))
        stage = "capabilities"
        drop_all_capabilities(cap_last)
        stage = "seccomp"
        install_seccomp(prepared)
    except Exception as e:  # report every setup failure; never exec unconfined
        os.write(report_fd, (json.dumps({"launcher_error": f"{stage}: {type(e).__name__}: {e}"}) + "\n").encode())
        return 125

    start = time.monotonic()
    child = os.fork()
    if child == 0:
        try:
            # Python ignores SIGPIPE and SIGXFSZ at startup; ignored dispositions
            # survive execve, which would disable RLIMIT_FSIZE enforcement and
            # break pipelines. Restore defaults and unblock everything.
            for sig in (signal.SIGPIPE, signal.SIGXFSZ, signal.SIGXCPU, signal.SIGINT, signal.SIGTERM):
                signal.signal(sig, signal.SIG_DFL)
            signal.pthread_sigmask(signal.SIG_SETMASK, [])
            if a.cwd:
                os.chdir(a.cwd)
            env = dict(kv.split("=", 1) for kv in a.env) if a.env else CLEAN_ENV
            os.execve(a.argv[0], a.argv, env)
        except OSError as e:
            os.write(2, f"launch: exec {a.argv[0]}: {e.strerror}\n".encode())
        os._exit(127)
    # Forward SIGTERM to the child (the agent profile blocks kill(), so in
    # practice the host kills the whole scope; this is just best effort).
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    _, status = os.waitpid(child, 0)
    elapsed = time.monotonic() - start
    after = _read_counters(counters)
    report = {
        "exit_code": os.waitstatus_to_exitcode(status),
        "signaled": os.WIFSIGNALED(status),
        "signal": os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,
        "elapsed": round(elapsed, 4),
        "cgroup": counters.get("_path"),
        "counters_before": before,
        "counters_after": after,
    }
    os.write(report_fd, (json.dumps(report) + "\n").encode())
    code = report["exit_code"]
    return code if code >= 0 else 128 - code


def cmd_sysctl(a: argparse.Namespace) -> int:
    net = os.open(f"/proc/{a.pid}/ns/net", os.O_RDONLY | os.O_CLOEXEC)
    owner = fcntl.ioctl(net, NS_GET_USERNS)
    os.setns(owner, os.CLONE_NEWUSER)
    os.setns(net, os.CLONE_NEWNET)
    with open("/proc/sys/net/ipv4/ip_unprivileged_port_start", "w") as f:
        f.write("0")
    with open("/proc/sys/net/ipv4/ip_unprivileged_port_start") as f:
        value = f.read().strip()
    if value != "0":
        print(f"sysctl did not stick (value={value})", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="shellguard.sandbox.launch")
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("exec")
    e.add_argument("--pid", type=int, required=True)
    e.add_argument("--profile", choices=sorted(seccomp.PROFILES), required=True)
    e.add_argument("--trace-fd", type=int)
    e.add_argument("--report-fd", type=int, required=True)
    e.add_argument("--cpu-seconds", type=int, default=20)
    e.add_argument("--fsize", type=int, default=64 * 1024 * 1024)
    e.add_argument("--nofile", type=int, default=256)
    e.add_argument("--cwd", help="working directory inside the sandbox")
    e.add_argument("--env", action="append", default=[],
                   help="NAME=VALUE; when given, the command's environment is exactly these (constructed by the host)")
    e.add_argument("argv", nargs="+")
    s = sub.add_parser("sysctl")
    s.add_argument("--pid", type=int, required=True)
    a = p.parse_args(argv)
    if a.cmd == "exec":
        return cmd_exec(a)
    return cmd_sysctl(a)


if __name__ == "__main__":
    sys.exit(main())
