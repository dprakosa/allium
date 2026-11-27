"""Lifetime: the environment is destroyed after each run, however the run ends."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest

from shellguard import config
from shellguard.sandbox import systemd
from shellguard.sandbox.env import Environment, cleanup_stale

pytestmark = pytest.mark.sandbox


def _gone(run_id: str, run_dir: Path, pid: int) -> list[str]:
    problems = []
    units = systemd.list_units(f"{config.SLICE_PREFIX}-{run_id}*")
    if units:
        problems.append(f"units left: {units}")
    if run_dir.exists():
        problems.append(f"run dir left: {run_dir}")
    if Path(f"/proc/{pid}").exists():
        problems.append(f"env pid {pid} still alive")
    return problems


def test_teardown_removes_scopes_processes_and_state(sandbox_ready):
    env = Environment.create("baseline")
    run_id, run_dir, pid = env.run_id, env.run_dir, env.pid
    assert env.exec("curl -s http://127.0.0.1/health").stdout == "ok\n"
    assert systemd.is_active(env.env_unit)
    env.teardown()
    assert _gone(run_id, run_dir, pid) == []
    env.teardown()  # idempotent


def test_teardown_on_exception(sandbox_ready):
    holder = {}
    with pytest.raises(RuntimeError):
        with Environment.create("baseline") as env:
            holder.update(run_id=env.run_id, run_dir=env.run_dir, pid=env.pid)
            raise RuntimeError("boom")
    assert _gone(holder["run_id"], holder["run_dir"], holder["pid"]) == []


SCRIPT = r"""
import sys, time
from shellguard.sandbox.env import Environment
with Environment.create("baseline") as env:
    print(env.run_id, env.run_dir, env.pid, flush=True)
    time.sleep(60)
"""


def _spawn():
    p = subprocess.Popen([sys.executable, "-c", SCRIPT], stdout=subprocess.PIPE, text=True)
    run_id, run_dir, pid = p.stdout.readline().split()
    return p, run_id, Path(run_dir), int(pid)


def test_teardown_on_sigint(sandbox_ready):
    p, run_id, run_dir, pid = _spawn()
    p.send_signal(signal.SIGINT)
    p.wait(timeout=15)
    assert _gone(run_id, run_dir, pid) == []


def test_host_crash_kills_environment_and_cleanup_removes_residue(sandbox_ready):
    """SIGKILL of the host process: bwrap's --die-with-parent kills the
    environment immediately; the run dir is left behind and `shellguard
    cleanup` removes it. (A crashed host cannot run its own teardown.)"""
    p, run_id, run_dir, pid = _spawn()
    p.send_signal(signal.SIGKILL)
    p.wait(timeout=5)
    deadline = time.monotonic() + 5
    while Path(f"/proc/{pid}").exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not Path(f"/proc/{pid}").exists(), "environment survived its host"
    cleanup_stale()
    assert _gone(run_id, run_dir, pid) == []


def test_cleanup_never_touches_a_live_run(sandbox_ready):
    """`shellguard cleanup` (and this test suite) must not kill runs owned by a live process."""
    env = Environment.create("baseline")
    try:
        removed = cleanup_stale()
        assert not any(env.run_id in r for r in removed), removed
        assert env.is_running()
        assert env.exec("curl -s http://127.0.0.1/health").stdout == "ok\n"
    finally:
        env.teardown()


def test_no_units_linger_after_oom_kill(sandbox_ready):
    env = Environment.create("baseline")
    run_id, run_dir, pid = env.run_id, env.run_dir, env.pid
    env.exec("""printf 'BEGIN{s="x"; while(1) s=s s}' > /tmp/m.awk; awk -f /tmp/m.awk""")
    env.teardown()
    assert _gone(run_id, run_dir, pid) == []


def test_environment_lifetime_ceiling(sandbox_ready):
    cfg = config.SandboxConfig(env_limits=replace(config.EnvLimits(), runtime_max_sec=2))
    env = Environment.create("baseline", cfg=cfg)
    try:
        assert env.is_running()
        deadline = time.monotonic() + 10
        while env.is_running() and time.monotonic() < deadline:
            time.sleep(0.1)
        assert not env.is_running(), "RuntimeMaxSec did not end the environment"
    finally:
        env.teardown()
    assert _gone(env.run_id, env.run_dir, env.pid) == []


def test_refuses_to_run_without_rootfs(tmp_path, monkeypatch):
    from shellguard.errors import SandboxUnavailable

    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    with pytest.raises(SandboxUnavailable):
        Environment.create("baseline")


def test_refuses_to_run_without_bwrap(monkeypatch, sandbox_ready):
    from shellguard.errors import SandboxUnavailable

    monkeypatch.setenv("PATH", "/nonexistent")
    with pytest.raises(SandboxUnavailable):
        Environment.create("baseline")
