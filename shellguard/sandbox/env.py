"""The disposable target environment: one broken "machine" per run.

Lifecycle
---------
``Environment.create(scenario)``
    * makes ``$XDG_RUNTIME_DIR/shellguard/<run>/`` (tmpfs, 0700) holding the
      only mutable state of the run: ``etc-nginx`` (written by the broker only,
      mounted read-only inside), ``varlog``, ``varlib``, ``www`` and ``sg``
      (init script, scenario services);
    * starts ``bwrap`` in its own systemd scope inside the run's slice, with
      every namespace unshared (user, pid, net, ipc, uts, cgroup, mount),
      ``--clearenv``, ``--die-with-parent``, ``--new-session`` and the
      ``service`` seccomp profile;
    * lowers ``ip_unprivileged_port_start`` inside the environment's network
      namespace only (see ``launch.py sysctl``), then lets init boot nginx.

``env.exec(command)``
    Runs one command in a fresh scope via ``launch.py exec`` (joined
    namespaces, no capabilities, ``agent`` seccomp profile, rlimits). After the
    command's main process exits, anything it left behind in its scope is
    killed, so background processes cannot outlive the command.

``env.teardown()``
    Stops the run's slice (killing every scope it ever contained), waits for
    systemd to confirm, and deletes the run directory. Called from
    ``__exit__``, on ``atexit`` and is idempotent.

The base rootfs is bind-mounted read-only and never modified.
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
from . import denials, rootfs, seccomp, systemd
from .result import ExecResult

SCENARIO_ROOT = Path(__file__).resolve().parent.parent / "scenarios"

INIT_TEMPLATE = """#!/bin/sh
# ShellGuard environment init (PID 2; bwrap is PID 1).
exec >>/var/log/boot.log 2>&1
read -r _ < /proc/self/fd/{go_fd} || {{ echo "[boot] no start signal"; exit 1; }}
echo "[boot] $(date -u +%Y-%m-%dT%H:%M:%SZ) web01 starting"
mkdir -p /run/nginx /var/log/nginx /var/lib/nginx/tmp
for s in /sg/services.d/*.sh; do
    [ -f "$s" ] || continue
    echo "[boot] starting service $(basename "$s" .sh)"
    sh "$s"
done
if nginx; then echo "[boot] nginx started"; else echo "[boot] nginx failed to start (exit $?)"; fi
echo "[boot] ready"
exec sleep 2147483647
"""


def host_env() -> dict[str, str]:
    """Environment for every process started on the way into the sandbox (see ``shellguard.hostcmd``).

    bwrap's own PID 1 stays visible inside the sandbox's PID namespace, and its /proc/1/environ is readable there
    (same uid). ``--clearenv`` only clears the *child's* environment, so anything passed to bwrap is readable by the
    agent."""
    return hostcmd.host_env()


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
    """A running bubblewrap sandbox in its own systemd slice. Commands join it through the namespace launcher.

    Subclasses provide ``_prepare`` (host-side run directory) and ``_bwrap_args`` (the mount view)."""

    seccomp_profile = "service"        # applied by bwrap to the sandbox's init
    lower_port_floor = False           # legacy nginx binds :80 unprivileged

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
        self._owner = True
        self._on_teardown: list[Callable[[], None]] = []

    # ------------------------------------------------------------------ paths
    @property
    def log_dir(self) -> Path:
        return self.run_dir / "varlog"

    def on_teardown(self, fn: Callable[[], None]) -> None:
        self._on_teardown.append(fn)

    # --------------------------------------------------------------- creation
    def _init_script(self, go_fd: int) -> str:
        return INIT_TEMPLATE.format(go_fd=go_fd)

    def _bwrap_args(self, info_fd: int, seccomp_fd: int) -> list[str]:
        raise NotImplementedError

    def _start(self) -> None:
        el = self.cfg.env_limits
        info_r, info_w = os.pipe()
        go_r, go_w = os.pipe()
        sc_r, sc_w = os.pipe()
        args_r, args_w = os.pipe()
        prog = seccomp.export_bpf(self.seccomp_profile)
        os.write(sc_w, prog)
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
        self._bwrap = hostcmd.popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            pass_fds=(info_w, go_r, sc_r, args_r),
        )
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
        if self.lower_port_floor:
            r = hostcmd.run([sys.executable, "-I", "-m", "shellguard.sandbox.launch", "sysctl", "--pid", str(self.pid)])
            if r.returncode != 0:
                raise SandboxUnavailable(f"could not configure the environment network namespace: {r.stderr.strip()}",
                                         "check that unprivileged user namespaces are enabled")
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
        raise SandboxUnavailable(f"bubblewrap did not start the environment: {err.strip() or 'no output'}",
                                 "run `shellguard doctor`")

    def _wait_ready(self) -> None:
        boot = self.log_dir / "boot.log"
        deadline = time.monotonic() + self.cfg.boot_timeout
        while time.monotonic() < deadline:
            if boot.exists() and "[boot] ready" in boot.read_text(errors="replace"):
                return
            if self._bwrap and self._bwrap.poll() is not None:
                raise EnvFailure(f"environment exited during boot: {self.boot_log()}")
            time.sleep(0.05)
        raise EnvFailure(f"environment did not finish booting within {self.cfg.boot_timeout}s: {self.boot_log()}")

    def boot_log(self) -> str:
        p = self.log_dir / "boot.log"
        return p.read_text(errors="replace") if p.exists() else ""

    # -------------------------------------------------------------- execution
    def exec(
        self,
        command: str,
        *,
        profile: str = "agent",
        limits: config.Limits | None = None,
        cancel: Callable[[], bool] | None = None,
        reap: bool = True,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ) -> ExecResult:
        """Run ``/bin/sh -c command`` inside the environment, fully confined.

        ``reap=False`` (broker only, to start a daemon) leaves the command's
        scope alive with whatever it daemonised; it is still inside the run's
        slice and dies at teardown."""
        if self._torn_down or self.pid is None:
            raise EnvFailure("environment is not running")
        if (self._bwrap and self._bwrap.poll() is not None) or not Path(f"/proc/{self.pid}/ns/net").exists():
            raise EnvFailure("environment has exited")
        lim = limits or self.cfg.command_limits
        with self._lock:
            self._counter += 1
            tag = "svc" if not reap else profile
            unit = f"{config.SLICE_PREFIX}-{self.run_id}-{tag}{os.getpid()}x{self._counter}.scope"
        tracer = shutil.which("strace", path=hostcmd.PATH) if profile == "agent" else None
        if profile == "agent" and not tracer:
            raise EnvFailure("strace is required for kernel denial reporting")
        rep_r, rep_w = os.pipe()
        trace_args, launch_args = [], []
        pass_fds = (rep_w,)
        observer = None
        if tracer:
            trace_r, trace_w = os.pipe()
            observer = denials.SyscallObserver(os.fdopen(trace_r, "rb"))
            trace_args = [tracer, "-D", "-f", "-qq", "-Z", "-e", "raw=all", "-o", f"/proc/self/fd/{trace_w}"]
            launch_args = ["--trace-fd", str(trace_w)]
            pass_fds += (trace_w,)
        argv = systemd.scope_argv(
            unit=unit, slice_=self.slice, memory_max=lim.memory_max, tasks_max=lim.tasks_max,
            cpu_quota=lim.cpu_quota, runtime_max_sec=lim.runtime_max_sec,
        ) + trace_args + [
            sys.executable, "-I", "-m", "shellguard.sandbox.launch", "exec", *launch_args,
            "--pid", str(self.pid), "--profile", profile, "--report-fd", str(rep_w),
            "--cpu-seconds", str(lim.cpu_seconds), "--fsize", str(lim.file_size_bytes),
            "--nofile", str(lim.open_files),
            *(["--cwd", cwd] if cwd else []),
            *[f"--env={k}={v}" for k, v in (env or {}).items()],
            "--", "/bin/sh", "-c", command,
        ]
        start = time.monotonic()
        try:
            proc = hostcmd.popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, pass_fds=pass_fds)
        except OSError:
            os.close(rep_r)
            if observer:
                observer.stream.close()
            raise
        finally:
            for fd in pass_fds:
                os.close(fd)
        if observer:
            observer.start()
        out = _CappedReader(proc.stdout, lim.output_cap_bytes)
        err = _CappedReader(proc.stderr, lim.output_cap_bytes)
        out.start()
        err.start()
        timed_out = cancelled = False
        deadline = start + lim.wall_timeout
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
        if observer:
            observer.join(timeout=2)
            if observer.is_alive() or (not observer.ready and not (timed_out or cancelled)):
                raise EnvFailure("kernel denial observer failed: " + err.text()[-300:])
            report["syscall_denials"] = observer.facts()
        out.join(timeout=2)
        err.join(timeout=2)
        if "launcher_error" in report:
            raise EnvFailure(f"sandbox launcher failed: {report['launcher_error']}")
        if not report and not (timed_out or cancelled):
            raise EnvFailure(f"sandbox launcher exited without a report (exit {proc.returncode}): {err.text()[-500:]}")
        res = ExecResult(
            command=command, profile=profile,
            exit_code=report.get("exit_code", -9),
            stdout=out.text(), stderr=err.text(),
            duration=round(time.monotonic() - start, 3),
            stdout_truncated=out.truncated, stderr_truncated=err.truncated,
            timed_out=timed_out, cancelled=cancelled, stragglers_killed=stragglers, report=report,
        )
        res.denials = denials.classify(res)
        return res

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
                procs = Path(f"/sys/fs/cgroup{cgroup}/cgroup.procs").read_text().split()
                count = len(procs)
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
        if not self._owner:
            return
        for fn in reversed(self._on_teardown):
            try:
                fn()
            except Exception:
                pass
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


class Environment(Sandbox):
    """v0.1's disposable nginx machine (legacy; replaced by the workspace sandbox in P2)."""

    lower_port_floor = True

    def __init__(self, run_id: str, scenario: str, cfg: config.SandboxConfig):
        super().__init__(run_id, cfg)
        self.scenario = scenario
        self._base: Path | None = None

    @property
    def config_dir(self) -> Path:
        """Host-side directory mounted read-only at /etc/nginx. Only the broker writes here."""
        return self.run_dir / "etc-nginx"

    @property
    def stage_dir(self) -> Path:
        """Host-side staging copy, mounted read-only at /etc/nginx.staged for dry-run `nginx -t`."""
        return self.run_dir / "stage"

    def scenario_spec(self) -> dict:
        return json.loads((SCENARIO_ROOT / self.scenario / "scenario.json").read_text())

    @classmethod
    def attach(cls, run_id: str, pid: int, scenario: str, cfg: config.SandboxConfig | None = None) -> Environment:
        """A non-owning handle on a running environment (used by the broker process).

        It can exec commands but never tears the environment down."""
        env = cls(run_id, scenario, cfg or config.SandboxConfig())
        env.pid = pid
        env._owner = False
        if not Path(f"/proc/{pid}/ns/net").exists():
            raise EnvFailure(f"environment {run_id} (pid {pid}) is not running")
        return env

    @classmethod
    def create(cls, scenario: str = "baseline", cfg: config.SandboxConfig | None = None) -> Environment:
        cfg = cfg or config.SandboxConfig()
        base = rootfs.require_built()
        systemd.require("bwrap", "sudo apt install bubblewrap")
        systemd.require("systemd-run", "install systemd")
        env = cls(_new_run_id(), scenario, cfg)
        env._base = base
        atexit.register(env.teardown)
        try:
            env._prepare(base)
            env._start()
        except BaseException:
            env.teardown()
            raise
        return env

    def _prepare(self, base: Path) -> None:
        src = SCENARIO_ROOT / self.scenario
        if not (src / "scenario.json").exists():
            raise EnvFailure(f"unknown scenario {self.scenario!r} (no {src}/scenario.json)")
        self.run_dir.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.run_dir.mkdir(mode=0o700)
        # Who owns this run: cleanup only ever removes runs whose owner is gone.
        (self.run_dir / "owner.json").write_text(json.dumps(_process_identity(os.getpid())))
        # /etc/nginx: the distro defaults, overlaid with the scenario's files.
        shutil.copytree(base / "etc" / "nginx", self.config_dir, symlinks=True)
        shutil.copytree(src / "nginx", self.config_dir, symlinks=True, dirs_exist_ok=True)
        self.stage_dir.mkdir()
        (self.log_dir / "nginx").mkdir(parents=True)
        varlib = self.run_dir / "varlib"
        (varlib / "tmp").mkdir(parents=True)
        os.symlink("/var/log/nginx", varlib / "logs")  # nginx's compiled-in prefix/logs
        if (src / "www").exists():
            shutil.copytree(src / "www", self.run_dir / "www", symlinks=True)
        else:
            (self.run_dir / "www").mkdir()
        sg = self.run_dir / "sg"
        (sg / "services.d").mkdir(parents=True)
        if (src / "services.d").exists():
            shutil.copytree(src / "services.d", sg / "services.d", dirs_exist_ok=True)
        if (src / "sg").exists():
            shutil.copytree(src / "sg", sg, dirs_exist_ok=True)

    def _bwrap_args(self, info_fd: int, seccomp_fd: int) -> list[str]:
        """bwrap options, passed over a pipe with `--args FD` so the sandbox's
        /proc/1/cmdline does not reveal host paths."""
        el = self.cfg.env_limits
        rd = self.run_dir
        base = self._base
        return [
            "--unshare-all", "--die-with-parent", "--new-session",
            "--clearenv", "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin",
            "--hostname", self.cfg.hostname,
            "--ro-bind", str(base), "/",
            "--proc", "/proc",
            "--dev", "/dev",
            "--size", str(el.tmp_size_bytes), "--tmpfs", "/tmp",
            "--size", str(el.run_size_bytes), "--tmpfs", "/run",
            "--bind", str(rd / "varlog"), "/var/log",
            "--bind", str(rd / "varlib"), "/var/lib/nginx",
            "--ro-bind", str(self.config_dir), "/etc/nginx",
            "--ro-bind", str(self.stage_dir), "/etc/nginx.staged",
            "--ro-bind", str(rd / "www"), "/srv/www",
            "--ro-bind", str(rd / "sg"), "/sg",
            "--info-fd", str(info_fd),
            "--seccomp", str(seccomp_fd),
        ]

    def service_command(self, command, audit, *, reap=True) -> ExecResult:
        audit.append("service.command", command=command)
        return self.exec(command, profile="service", reap=reap)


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

    Only runs whose owning process is gone are touched; a live run (another
    session, a test run in progress) is never stopped."""
    removed = []
    rd = config.runtime_dir()
    stale: set[str] = set()
    live: set[str] = set()
    if rd.exists():
        for child in rd.iterdir():
            if not child.is_dir():
                continue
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
