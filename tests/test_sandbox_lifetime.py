"""Lifetime: a sandbox is destroyed however its controller ends, and cleanup never touches a live run."""

from __future__ import annotations

import signal
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest

from shellguard import config
from shellguard.profile import Profile
from shellguard.sandbox import systemd
from shellguard.sandbox.base import cleanup_stale
from shellguard.sandbox.staged import StagedSandbox

from .conftest import make_repo

pytestmark = pytest.mark.sandbox


def _gone(run_id: str, run_dir: Path, pid: int) -> list[str]:
    problems = []
    units = systemd.list_units(f"{config.SLICE_PREFIX}-{run_id}*")
    if units:
        problems.append(f"units left: {units}")
    if run_dir.exists():
        problems.append(f"run dir left: {run_dir}")
    if Path(f"/proc/{pid}").exists():
        problems.append(f"sandbox pid {pid} still alive")
    return problems


@pytest.fixture()
def start(tmp_path, staged_ready):
    ws = make_repo(tmp_path / "ws", {"a": "a\n"})

    def go() -> StagedSandbox:
        return StagedSandbox.start(ws, tmp_path / "upper", tmp_path / "work", Profile(timeout=30))
    return go


def test_teardown_removes_scopes_processes_and_state(start):
    sb = start()
    run_id, run_dir, pid = sb.run_id, sb.run_dir, sb.pid
    sb.run("sleep 300 >/dev/null 2>&1 &")                 # a background process that would outlive the command
    assert systemd.is_active(sb.env_unit)
    sb.teardown()
    assert _gone(run_id, run_dir, pid) == []
    sb.teardown()                                          # idempotent


def test_teardown_on_exception(start):
    holder = {}
    with pytest.raises(RuntimeError):
        with start() as sb:
            holder.update(run_id=sb.run_id, run_dir=sb.run_dir, pid=sb.pid)
            raise RuntimeError("boom")
    assert _gone(holder["run_id"], holder["run_dir"], holder["pid"]) == []


SCRIPT = r"""
import sys, time
from pathlib import Path
from shellguard.profile import Profile
from shellguard.sandbox.staged import StagedSandbox
ws, up, wk = (Path(p) for p in sys.argv[1:4])
with StagedSandbox.start(ws, up, wk, Profile(timeout=30)) as sb:
    print(sb.run_id, sb.run_dir, sb.pid, flush=True)
    time.sleep(60)
"""


def _spawn(tmp_path: Path):
    ws = make_repo(tmp_path / "ws", {"a": "a\n"})
    p = subprocess.Popen([sys.executable, "-c", SCRIPT, str(ws), str(tmp_path / "up"), str(tmp_path / "wk")],
                         stdout=subprocess.PIPE, text=True)
    run_id, run_dir, pid = p.stdout.readline().split()
    return p, run_id, Path(run_dir), int(pid)


def test_teardown_on_sigint(tmp_path, staged_ready):
    p, run_id, run_dir, pid = _spawn(tmp_path)
    p.send_signal(signal.SIGINT)
    p.wait(timeout=15)
    assert _gone(run_id, run_dir, pid) == []


def test_controller_crash_kills_the_sandbox_and_cleanup_removes_residue(tmp_path, staged_ready):
    """SIGKILL of the controller: bwrap's --die-with-parent ends the sandbox at once; the run directory is left behind
    and `shellguard doctor --fix` removes it. (A crashed controller cannot run its own teardown.)"""
    p, run_id, run_dir, pid = _spawn(tmp_path)
    p.send_signal(signal.SIGKILL)
    p.wait(timeout=5)
    deadline = time.monotonic() + 5
    while Path(f"/proc/{pid}").exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not Path(f"/proc/{pid}").exists(), "the sandbox survived its controller"
    cleanup_stale()
    assert _gone(run_id, run_dir, pid) == []


def test_cleanup_never_touches_a_live_run(start):
    sb = start()
    try:
        removed = cleanup_stale()
        assert not any(sb.run_id in r for r in removed), removed
        assert sb.is_running() and sb.run("echo alive").stdout == "alive\n"
    finally:
        sb.teardown()


def test_sandbox_lifetime_ceiling(tmp_path, staged_ready):
    ws = make_repo(tmp_path / "ws", {"a": "a\n"})
    sb = StagedSandbox(ws, tmp_path / "upper", tmp_path / "work", Profile(timeout=30))
    sb.cfg = replace(sb.cfg, env_limits=replace(config.EnvLimits(), runtime_max_sec=2))
    try:
        sb._prepare()
        sb._start()
        deadline = time.monotonic() + 10
        while sb.is_running() and time.monotonic() < deadline:
            time.sleep(0.1)
        assert not sb.is_running(), "RuntimeMaxSec did not end the sandbox"
    finally:
        sb.teardown()
    assert _gone(sb.run_id, sb.run_dir, sb.pid) == []


def test_refuses_to_run_without_bwrap(tmp_path, monkeypatch, staged_ready):
    from shellguard.errors import SandboxUnavailable
    monkeypatch.setenv("PATH", "/nonexistent")
    ws = make_repo(tmp_path / "ws", {"a": "a\n"})
    with pytest.raises(SandboxUnavailable):
        StagedSandbox.start(ws, tmp_path / "upper", tmp_path / "work", Profile(timeout=30))
