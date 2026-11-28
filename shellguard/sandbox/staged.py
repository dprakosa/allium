"""The staged workspace sandbox: the host view from ``view.py`` with the workspace as an overlay.

Writes land in the session's upper directory; the real workspace is the read-only lower layer and changes only
through ``apply``. The controller reads the sandbox's merged view through ``/proc/<pid>/root`` while the sandbox is
frozen, to capture exactly what the agent left behind.
"""

from __future__ import annotations

import atexit
import json
import os
from pathlib import Path

from .. import config
from ..profile import Profile
from . import systemd, view
from .env import Sandbox, _new_run_id, _process_identity
from .result import ExecResult

INIT = """#!/bin/sh
exec >>/var/log/boot.log 2>&1
read -r _ < /proc/self/fd/{go_fd} || {{ echo "[boot] no start signal"; exit 1; }}
echo "[boot] ready"
exec sleep 2147483647
"""


class StagedSandbox(Sandbox):
    seccomp_profile = "sandbox"

    def __init__(self, workspace: Path, upper: Path, work: Path, profile: Profile):
        cfg = config.SandboxConfig(slice_memory_max=str(profile.memory_bytes()), slice_tasks_max=profile.tasks)
        super().__init__(_new_run_id(), cfg)
        self.workspace, self.upper, self.work, self.profile = workspace, upper, work, profile
        self.env = view.sandbox_env(workspace=workspace, path_prepend=profile.path_entries(), extra=profile.env)

    @classmethod
    def start(cls, workspace: Path, upper: Path, work: Path, profile: Profile) -> StagedSandbox:
        systemd.require("bwrap", "sudo apt install bubblewrap")
        systemd.require("systemd-run", "install systemd and log in with a user session")
        sb = cls(workspace, upper, work, profile)
        atexit.register(sb.teardown)
        try:
            sb._prepare()
            sb._start()
        except BaseException:
            sb.teardown()
            raise
        return sb

    def _prepare(self) -> None:
        self.run_dir.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.run_dir.mkdir(mode=0o700)
        (self.run_dir / "owner.json").write_text(json.dumps(_process_identity(os.getpid())))
        for d in (self.log_dir, self.run_dir / "sg", self.upper, self.work):
            d.mkdir(parents=True, exist_ok=True)

    def _init_script(self, go_fd: int) -> str:
        return INIT.format(go_fd=go_fd)

    def _bwrap_args(self, info_fd: int, seccomp_fd: int) -> list[str]:
        return view.bwrap_options(workspace=self.workspace, upper=self.upper, work=self.work,
                                  ro=self.profile.ro_paths(), synth_dir=self.run_dir / "etc") + [
            "--dir", "/var", "--bind", str(self.log_dir), "/var/log",
            "--ro-bind", str(self.run_dir / "sg"), "/sg",
            "--chdir", str(self.workspace),
            "--info-fd", str(info_fd), "--seccomp", str(seccomp_fd),
        ]

    def run(self, command: str, cancel=None) -> ExecResult:
        """One command in the sandbox. Background processes it starts live until the session's sandbox ends.

        ``result.report["oom_kills"]`` counts processes the session's memory limit killed during the command."""
        before = self._oom_kills()
        res = self.exec(command, profile="sandbox", limits=self.profile.limits(), cancel=cancel, reap=False,
                        env=self.env, cwd=str(self.workspace))
        res.report["oom_kills"] = max(0, self._oom_kills() - before)
        return res

    def _oom_kills(self) -> int:
        """OOM kills anywhere in the session (the command's scope and background processes)."""
        try:
            events = (self._cgroup() / "memory.events").read_text()
        except OSError:
            return 0
        return int(dict(line.split() for line in events.splitlines()).get("oom_kill", 0))

    @property
    def merged(self) -> Path:
        return Path(f"/proc/{self.pid}/root") / str(self.workspace).lstrip("/")
