"""Spike S2: the v0.1 session machinery (systemd scope, bwrap PID 1, setns launcher) with the S1 host view and an
overlay workspace. Throwaway: it subclasses v0.1's Environment only to reuse its lifecycle."""

from __future__ import annotations

import atexit
import json
import os
import subprocess
from pathlib import Path

from shellguard import config
from shellguard.sandbox import env as v01
from shellguard.sandbox.env import Environment, _new_run_id, _process_identity, host_env
from spikes.hostview import View, bwrap_argv

# FINDING F-2: v0.1's init uses `read -r _ <&{go_fd}`. busybox ash accepts multi-digit fds; dash (the host's
# /bin/sh) rejects fd numbers >= 10, so init dies whenever the caller has more fds open (e.g. under pytest).
HOST_INIT = """#!/bin/sh
exec >>/var/log/boot.log 2>&1
read -r _ < /proc/self/fd/{go_fd} || {{ echo "[boot] no start signal"; exit 1; }}
echo "[boot] ready"
exec sleep 2147483647
"""


class OverlayEnvironment(Environment):
    ws: Path
    upper: Path
    work: Path

    @classmethod
    def create_overlay(cls, ws: Path) -> OverlayEnvironment:
        env = cls(_new_run_id(), "overlay", config.SandboxConfig())
        env.ws = ws
        env.upper, env.work = ws.parent / "upper", ws.parent / "work"
        v01.INIT_TEMPLATE = HOST_INIT
        atexit.register(env.teardown)
        try:
            env._prepare(Path("/"))
            env._start(Path("/"))
        except BaseException:
            env.teardown()
            raise
        return env

    def _prepare(self, base: Path) -> None:
        self.run_dir.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.run_dir.mkdir(mode=0o700)
        (self.run_dir / "owner.json").write_text(json.dumps(_process_identity(os.getpid())))
        for d in (self.log_dir, self.run_dir / "sg", self.run_dir / "synth", self.upper, self.work):
            d.mkdir(parents=True, exist_ok=True)

    def _bwrap_args(self, base: Path, info_fd: int, seccomp_fd: int) -> list[str]:
        argv = bwrap_argv(View(self.ws, overlay=(self.upper, self.work)), self.run_dir / "synth")[1:]
        return argv + ["--dir", "/var", "--bind", str(self.log_dir), "/var/log",
                       "--ro-bind", str(self.run_dir / "sg"), "/sg",
                       "--info-fd", str(info_fd), "--seccomp", str(seccomp_fd)]

    def slice_cgroup(self) -> Path:
        r = subprocess.run(["systemctl", "--user", "show", "-p", "ControlGroup", "--value", self.slice],
                           capture_output=True, text=True, env=host_env(), check=True)
        return Path("/sys/fs/cgroup") / r.stdout.strip().lstrip("/")
