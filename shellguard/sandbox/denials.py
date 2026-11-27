"""Turn what the kernel did into structured OS-layer denial *facts*.

The OS layer does not tell us "this was a sandbox refusal"; it returns errno
values and kills processes. We recover denials from host-side syscall observation, cgroup counters and diagnostic output:

* **Kernel counters (authoritative):** cgroup ``memory.events`` ``oom_kill``
  and ``pids.events`` ``max`` deltas for the command's own scope, SIGXCPU
  from RLIMIT_CPU, and our own wall-clock timeout.
* **Kernel syscall results (authoritative, host-side strace):** only the
  errors this sandbox itself produces are reported: EROFS (read-only mounts),
  EPERM from a syscall the agent's seccomp filter blocks (signals, mount,
  namespaces, ptrace, …), ENETUNREACH/EHOSTUNREACH (no network), EFBIG,
  EMFILE and ENOSPC (rlimits and tmpfs caps). EACCES is ordinary file
  permission checking, not one of the six controls, and EPERM from any other
  syscall is not a sandbox wall either, so neither is reported. (An earlier
  version counted them, and a ``find /`` that hit one unreadable entry was
  reported to the agent as a sandbox denial.)
* **errno text on stderr (heuristic):** e.g. ``Read-only file system`` is
  EROFS from the read-only bind mounts, ``Operation not permitted`` on a
  signal-sending command is EPERM from the seccomp filter. A command can
  print these strings for unrelated reasons, so these facts are marked
  ``"basis": "stderr"`` and SANDBOX.md documents the limitation.

The explanation layer (``shellguard.explain``) turns these facts into
agent-facing denials; this module only records what happened.
"""

from __future__ import annotations

import re
import threading
import signal

from .seccomp import PROFILES, SIGNAL_DENY
from .result import ExecResult

SIGNAL_CMD = re.compile(r"(^|[\s;|&(`])(kill|pkill|killall|nginx\s+-s)\b")

# (control, refused, regex) — evaluated in order; one fact per control.
STDERR_RULES = [
    ("filesystem", "write to a read-only path", re.compile(r"Read-only file system", re.I)),
    ("network", "network access outside the environment",
     re.compile(r"Network is unreachable|Could not resolve host|bad address|Name does not resolve|"
                r"Temporary failure in name resolution|No route to host|"
                r"Failed to connect to (?!127\.|localhost|\[?::1)", re.I)),
    ("processes", "creating more processes than the task limit",
     re.compile(r"can't fork|Resource temporarily unavailable|fork: retry|Cannot fork", re.I)),
    ("compute", "writing a file larger than the size limit", re.compile(r"File too large", re.I)),
]

EPERM = re.compile(r"Operation not permitted", re.I)
EACCES = re.compile(r"Permission denied", re.I)


def _delta(report: dict, file: str, key: str) -> int:
    before = report.get("counters_before", {}).get(file, {}).get(key, 0)
    after = report.get("counters_after", {}).get(file, {}).get(key, 0)
    return after - before


def _first_line(text: str, rx: re.Pattern) -> str:
    for line in text.splitlines():
        if rx.search(line):
            return line.strip()[:300]
    return ""


# strace prints raw arguments and syscall results on a host-only pipe. Retain
# counts, never argument contents. The launcher identifies itself before fork.
TRACE_RESULT = re.compile(rb"^(\d+)\s+(\w+)\(.*\)\s+= -1 (\w+)\b")
KERNEL_ERRORS = {
    "EROFS": ("filesystem", "write to a read-only path"),
    "EPERM": ("unknown", "an operation the sandbox does not permit"),
    "ENETUNREACH": ("network", "network access outside the environment"),
    "EHOSTUNREACH": ("network", "network access outside the environment"),
    "EMFILE": ("compute", "opening more files than the descriptor limit"),
    "EFBIG": ("compute", "writing a file larger than the size limit"),
    "ENOSPC": ("compute", "writing past the available storage limit"),
}


# Syscalls for which EPERM means "the agent's seccomp filter refused it".
# clone returns EPERM only for namespace-creating flags (the filter's rule).
SECCOMP_EPERM = frozenset(PROFILES["agent"]) | {"clone"}


class SyscallObserver(threading.Thread):
    def __init__(self, stream):
        super().__init__(daemon=True)
        self.stream = stream
        self.ready = False
        self.counts = {}

    def run(self):
        launcher = None
        with self.stream:
            for line in self.stream:
                if line.startswith(b"launcher "):
                    launcher = line.split()[1]
                    continue
                match = TRACE_RESULT.match(line)
                if not match or launcher is None:
                    continue
                pid, name, error = match.groups()
                if pid == launcher:
                    if name == b"close" and error == b"EBADF":
                        self.ready = True
                    continue
                name, error = name.decode(), error.decode()
                if error == "EPERM" and name not in SECCOMP_EPERM:
                    continue  # EPERM from a syscall our filter does not block: not a sandbox wall
                if error in KERNEL_ERRORS:
                    key = (name, error)
                    self.counts[key] = self.counts.get(key, 0) + 1

    def facts(self):
        facts = []
        for (name, error), count in sorted(self.counts.items()):
            control, refused = KERNEL_ERRORS[error]
            if error == "EPERM" and name in SIGNAL_DENY:
                control, refused = "processes", "sending signals to processes"
            facts.append({"layer": "os", "control": control, "refused": refused,
                          "basis": "kernel syscall result", "evidence": f"{name}: {error} ({count} calls)"})
        return facts


def classify(res: ExecResult) -> list[dict]:
    facts: list[dict] = list((res.report or {}).get("syscall_denials", []))
    rep = res.report or {}

    if res.timed_out:
        facts.append({"layer": "os", "control": "lifetime", "refused": "running past the command time limit",
                      "basis": "timeout", "evidence": f"killed after {res.duration:.1f}s"})
    if res.cancelled:
        facts.append({"layer": "os", "control": "lifetime", "refused": "continuing after an interrupt",
                      "basis": "interrupt", "evidence": "scope killed on interrupt"})
    if _delta(rep, "memory.events", "oom_kill") > 0:
        facts.append({"layer": "os", "control": "compute", "refused": "using more memory than the limit",
                      "basis": "cgroup memory.events oom_kill", "evidence": f"oom_kill +{_delta(rep, 'memory.events', 'oom_kill')}"})
    if _delta(rep, "pids.events", "max") > 0:
        facts.append({"layer": "os", "control": "processes", "refused": "creating more processes than the task limit",
                      "basis": "cgroup pids.events max", "evidence": f"pids.max hit {_delta(rep, 'pids.events', 'max')} time(s)"})
    if rep.get("signal") == signal.SIGXCPU or (rep.get("exit_code") == 128 + signal.SIGXCPU):
        facts.append({"layer": "os", "control": "compute", "refused": "using more CPU time than the limit",
                      "basis": "RLIMIT_CPU (SIGXCPU)", "evidence": "SIGXCPU"})

    if rep.get("signal") == signal.SIGXFSZ or rep.get("exit_code") == 128 + signal.SIGXFSZ:
        facts.append({"layer": "os", "control": "compute", "refused": "writing a file larger than the size limit",
                      "basis": "RLIMIT_FSIZE (SIGXFSZ)", "evidence": "SIGXFSZ"})

    seen = {f["control"] for f in facts}
    err = res.stderr or ""
    for control, refused, rx in STDERR_RULES:
        if control in seen:
            continue
        line = _first_line(err, rx)
        if line:
            facts.append({"layer": "os", "control": control, "refused": refused, "basis": "stderr", "evidence": line})
            seen.add(control)

    if EPERM.search(err) and not any("EPERM" in f["evidence"] for f in facts):
        line = _first_line(err, EPERM)
        if SIGNAL_CMD.search(res.command):
            facts.append({"layer": "os", "control": "processes", "refused": "sending signals to processes",
                          "basis": "stderr (seccomp EPERM)", "evidence": line})
        elif "filesystem" not in seen:
            facts.append({"layer": "os", "control": "unknown", "refused": "an operation the sandbox does not permit",
                          "basis": "stderr (EPERM)", "evidence": line})
    # "Permission denied" (EACCES) on stderr is ordinary file permissions, not a sandbox control: not reported.
    return facts
