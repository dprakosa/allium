"""The sandbox lifecycle: one bubblewrap process per session, commands joined into it.

``start``
    * makes ``$XDG_RUNTIME_DIR/shellguard/<run>/`` (tmpfs, 0700) for the run's host-side scratch state and records
      its owner, so ``cleanup_stale`` never touches a live run;
    * starts ``bwrap`` (options passed over a pipe, so ``/proc/1/cmdline`` reveals nothing) in its own systemd scope,
      inside the run's slice, with the seccomp profile applied to the sandbox's init;
    * applies the session's aggregate limits to the slice, then lets init report ready.

``exec(command)``
    Runs ``/bin/sh -c command`` in a fresh scope through ``launch.py exec``: the launcher joins the sandbox's
    namespaces, sets rlimits, drops every capability and loads the seccomp filter before exec.

``teardown``
    Stops the run's slice (killing every scope it ever contained), waits for systemd, and deletes the run directory.
    Called from ``__exit__`` and ``atexit``; idempotent.

Subclasses provide ``_prepare`` (the run directory), ``_bwrap_args`` (the mount view) and ``_init_script``.
"""

from __future__ import annotations

import atexit
import json
import os
import re
import secrets
import select
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from .. import config, hostcmd
from ..errors import EnvFailure, SandboxUnavailable
from . import seccomp, systemd
from .result import ExecResult


def _new_run_id() -> str:
    return time.strftime("%Y%m%dT%H%M%S") + secrets.token_hex(3)


class _CappedReader(threading.Thread):
    def __init__(self, stream, cap: int):
        super().__init__(daemon=True)
        self.stream, self.cap = stream, cap
        self.buf = bytearray()
        self.truncated = False

    def run(self) -> None:
        for chunk in iter(lambda: self.stream.read1(65536), b""):
            room = self.cap - len(self.buf)
            if room > 0:
                self.buf += chunk[:room]
            if len(chunk) > room:
                self.truncated = True

    def text(self) -> str:
        return self.buf.decode("utf-8", errors="replace")


class Sandbox:
    seccomp_profile = "sandbox"

    def __init__(self, run_id: str, cfg: config.SandboxConfig):
        self.run_id = run_id
        self.cfg = cfg
        self.slice = f"{config.SLICE_PREFIX}-{run_id}.slice"
        self.env_unit = f"{config.SLICE_PREFIX}-{run_id}-env.scope"
        self.run_dir = config.runtime_dir() / run_id
        self.pid: int | None = None
        self._bwrap: subprocess.Popen | None = None
        self._counter = 0
        self._lock = threading.Lock()
        self._torn_down = False

    @property
    def log_dir(self) -> Path:
        return self.run_dir / "varlog"

    # --------------------------------------------------------------- creation
    def _prepare(self) -> None:
        raise NotImplementedError

    def _bwrap_args(self, info_fd: int, seccomp_fd: int) -> list[str]:
        raise NotImplementedError

    def _init_script(self, go_fd: int) -> str:
        raise NotImplementedError

    def _start(self) -> None:
        el = self.cfg.env_limits
        info_r, info_w = os.pipe()
        go_r, go_w = os.pipe()
        sc_r, sc_w = os.pipe()
        args_r, args_w = os.pipe()
        os.write(sc_w, seccomp.export_bpf(self.seccomp_profile))
        os.close(sc_w)
        (self.run_dir / "sg" / "init.sh").write_text(self._init_script(go_r))
        argv = systemd.scope_argv(
            unit=self.env_unit, slice_=self.slice, memory_max=el.memory_max,
            tasks_max=el.tasks_max, cpu_quota=el.cpu_quota, runtime_max_sec=el.runtime_max_sec,
        ) + ["bwrap", "--args", str(args_r), "/bin/sh", "/sg/init.sh"]
        blob = b"".join(a.encode() + b"\0" for a in self._bwrap_args(info_w, sc_r))
        if len(blob) > 60000:
            raise EnvFailure("bwrap argument list too large for a pipe")
        os.write(args_w, blob)
        os.close(args_w)
        self._bwrap = hostcmd.popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                    pass_fds=(info_w, go_r, sc_r, args_r))
        for fd in (info_w, go_r, sc_r, args_r):
            os.close(fd)
        try:
            info = self._read_info(info_r)
        finally:
            os.close(info_r)
        self.pid = int(info["child-pid"])
        time.sleep(0.05)
        if self._bwrap.poll() is not None:
            raise EnvFailure(f"bubblewrap exited during setup: {self._bwrap.stderr.read().decode().strip()}")
        if self.cfg.slice_memory_max or self.cfg.slice_tasks_max:
            systemd.set_slice_limits(self.slice, self.cfg.slice_memory_max, self.cfg.slice_tasks_max)
        os.write(go_w, b"go\n")
        os.close(go_w)
        self._wait_ready()

    def _read_info(self, fd: int) -> dict:
        deadline = time.monotonic() + self.cfg.boot_timeout
        data = b""
        while time.monotonic() < deadline:
            ready, _, _ = select.select([fd], [], [], 0.1)
            if ready:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                data += chunk
                try:
                    return json.loads(data)
                except json.JSONDecodeError:
                    continue
            if self._bwrap and self._bwrap.poll() is not None:
                break
        err = self._bwrap.stderr.read().decode() if self._bwrap and self._bwrap.stderr else ""
        raise SandboxUnavailable(f"bubblewrap did not start the sandbox: {err.strip() or 'no output'}",
                                 "run `shellguard doctor`")

    def _wait_ready(self) -> None:
        boot = self.log_dir / "boot.log"
        deadline = time.monotonic() + self.cfg.boot_timeout
        while time.monotonic() < deadline:
            if boot.exists() and "[boot] ready" in boot.read_text(errors="replace"):
                return
            if self._bwrap and self._bwrap.poll() is not None:
                raise EnvFailure(f"the sandbox exited during boot: {self.boot_log()}")
            time.sleep(0.05)
        raise EnvFailure(f"the sandbox did not finish booting within {self.cfg.boot_timeout}s: {self.boot_log()}")

    def boot_log(self) -> str:
        p = self.log_dir / "boot.log"
        return p.read_text(errors="replace") if p.exists() else ""

    # -------------------------------------------------------------- execution
    def exec(self, command: str, *, limits: config.Limits, env: dict[str, str], cwd: str,
             cancel: Callable[[], bool] | None = None, reap: bool = True) -> ExecResult:
        """Run ``/bin/sh -c command`` inside the sandbox, fully confined, with exactly ``env``.

        ``reap=False`` leaves background processes the command started running (inside the session's slice, until
        teardown)."""
        if self._torn_down or self.pid is None:
            raise EnvFailure("the sandbox is not running")
        if (self._bwrap and self._bwrap.poll() is not None) or not Path(f"/proc/{self.pid}/ns/net").exists():
            raise EnvFailure("the sandbox has exited")
        with self._lock:
            self._counter += 1
            unit = f"{config.SLICE_PREFIX}-{self.run_id}-cmd{os.getpid()}x{self._counter}.scope"
        rep_r, rep_w = os.pipe()
        argv = systemd.scope_argv(
            unit=unit, slice_=self.slice, memory_max=limits.memory_max, tasks_max=limits.tasks_max,
            cpu_quota=limits.cpu_quota, runtime_max_sec=limits.runtime_max_sec,
        ) + [
            sys.executable, "-I", "-m", "shellguard.sandbox.launch", "exec",
            "--pid", str(self.pid), "--profile", self.seccomp_profile, "--report-fd", str(rep_w),
            "--cpu-seconds", str(limits.cpu_seconds), "--fsize", str(limits.file_size_bytes),
            "--nofile", str(limits.open_files), "--cwd", cwd,
            *[f"--env={k}={v}" for k, v in env.items()],
            "--", "/bin/sh", "-c", command,
        ]
        start = time.monotonic()
        try:
            proc = hostcmd.popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 pass_fds=(rep_w,))
        except OSError:
            os.close(rep_r)
            raise
        finally:
            os.close(rep_w)
        out = _CappedReader(proc.stdout, limits.output_cap_bytes)
        err = _CappedReader(proc.stderr, limits.output_cap_bytes)
        out.start()
        err.start()
        timed_out = cancelled = False
        deadline = start + limits.wall_timeout
        while proc.poll() is None:
            if time.monotonic() > deadline:
                timed_out = True
            elif cancel is not None and cancel():
                cancelled = True
            if timed_out or cancelled:
                systemd.kill_unit(unit)
                proc.wait()
                break
            time.sleep(0.02)
        report = self._read_report(rep_r)
        stragglers = self._reap_scope(unit, report.get("cgroup")) if (reap or timed_out or cancelled) else 0
        out.join(timeout=2)
        err.join(timeout=2)
        if "launcher_error" in report:
            raise EnvFailure(f"sandbox launcher failed: {report['launcher_error']}")
        if not report and not (timed_out or cancelled):
            raise EnvFailure(f"sandbox launcher exited without a report (exit {proc.returncode}): {err.text()[-500:]}")
        return ExecResult(
            command=command, profile=self.seccomp_profile, exit_code=report.get("exit_code", -9),
            stdout=out.text(), stderr=err.text(), duration=round(time.monotonic() - start, 3),
            stdout_truncated=out.truncated, stderr_truncated=err.truncated,
            timed_out=timed_out, cancelled=cancelled, stragglers_killed=stragglers, report=report,
        )

    @staticmethod
    def _read_report(fd: int) -> dict:
        data = b""
        try:
            while True:
                ready, _, _ = select.select([fd], [], [], 0.5)
                if not ready:
                    break
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                data += chunk
                if b"\n" in data:
                    break
        finally:
            os.close(fd)
        line = data.decode(errors="replace").strip().splitlines()
        return json.loads(line[-1]) if line else {}

    @staticmethod
    def _reap_scope(unit: str, cgroup: str | None) -> int:
        """Kill anything the command left running in its scope. Returns how many PIDs were killed."""
        count = 0
        if cgroup:
            try:
                count = len(Path(f"/sys/fs/cgroup{cgroup}/cgroup.procs").read_text().split())
            except OSError:
                count = 0
        if count or systemd.is_active(unit):
            systemd.kill_unit(unit)
            deadline = time.monotonic() + 3
            while systemd.is_active(unit) and time.monotonic() < deadline:
                time.sleep(0.02)
        return count

    # ----------------------------------------------------------------- freezer
    def _cgroup(self) -> Path:
        cg = systemd.control_group(self.slice)
        if not cg:
            raise EnvFailure(f"no cgroup for {self.slice}")
        return Path("/sys/fs/cgroup") / cg.lstrip("/")

    def freeze(self, timeout: float = 5.0) -> None:
        """Stop every process in the sandbox (cgroup v2 freezer), e.g. while its files are captured."""
        cg = self._cgroup()
        (cg / "cgroup.freeze").write_text("1")
        deadline = time.monotonic() + timeout
        while "frozen 1" not in (cg / "cgroup.events").read_text():
            if time.monotonic() > deadline:
                raise EnvFailure("the sandbox did not freeze")
            time.sleep(0.01)

    def thaw(self) -> None:
        (self._cgroup() / "cgroup.freeze").write_text("0")

    # --------------------------------------------------------------- teardown
    def is_running(self) -> bool:
        if self._torn_down:
            return False
        if self._bwrap is not None:
            return self._bwrap.poll() is None
        return self.pid is not None and Path(f"/proc/{self.pid}/ns/net").exists()

    def teardown(self) -> None:
        if self._torn_down:
            return
        self._torn_down = True
        systemd.stop_unit(self.slice)
        systemd.reset_failed(f"{config.SLICE_PREFIX}-{self.run_id}*")
        deadline = time.monotonic() + 5
        while systemd.list_units(f"{config.SLICE_PREFIX}-{self.run_id}*") and time.monotonic() < deadline:
            time.sleep(0.05)
        if self._bwrap is not None:
            try:
                self._bwrap.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._bwrap.kill()
                self._bwrap.wait()
            if self._bwrap.stderr:
                self._bwrap.stderr.close()
        if self.run_dir.exists():
            shutil.rmtree(self.run_dir)
        try:
            atexit.unregister(self.teardown)
        except Exception:
            pass

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(self, *exc) -> None:
        self.teardown()


def _process_identity(pid: int) -> dict:
    """pid plus its kernel start time, so a recycled pid is not mistaken for the owner."""
    try:
        start = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        start = None
    return {"pid": pid, "start": start}


def _owner_alive(run_dir: Path) -> bool:
    try:
        owner = json.loads((run_dir / "owner.json").read_text())
    except (OSError, ValueError):
        return False
    return owner.get("start") is not None and _process_identity(int(owner["pid"])) == owner


_RUN_UNIT = re.compile(rf"^{re.escape(config.SLICE_PREFIX)}-([0-9]{{8}}T[0-9]{{6}}[0-9a-f]{{6}})[.-]")


def cleanup_stale() -> list[str]:
    """Remove what crashed runs left behind: their units and run directories.

    Only runs whose owning process is gone are touched; a live run is never stopped."""
    removed = []
    rd = config.runtime_dir()
    stale: set[str] = set()
    live: set[str] = set()
    if rd.exists():
        for child in rd.iterdir():
            if child.is_dir():
                (live if _owner_alive(child) else stale).add(child.name)
    for unit in systemd.list_units(f"{config.SLICE_PREFIX}-*"):
        m = _RUN_UNIT.match(unit)
        if not m or m.group(1) in live:
            continue
        systemd.stop_unit(unit)
        removed.append(unit)
        stale.add(m.group(1))
    for run_id in stale:
        systemd.reset_failed(f"{config.SLICE_PREFIX}-{run_id}*")
        d = rd / run_id
        if d.exists():
            shutil.rmtree(d)
            removed.append(str(d))
    return removed
