"""Start a broker for an environment and talk to it."""

from __future__ import annotations

import json
import secrets
import socket
import subprocess
import sys
from pathlib import Path
from typing import Optional

from ..errors import ShellGuardError
from ..sandbox.env import Environment, host_env


class BrokerError(ShellGuardError):
    pass


class BrokerClient:
    def __init__(self, sock_path: Path, timeout: float = 60.0):
        self.sock_path = Path(sock_path)
        self.timeout = timeout

    def call(self, op: str, args: Optional[dict] = None, approval: Optional[dict] = None) -> dict:
        req = {"id": "brq_" + secrets.token_hex(6), "op": op, "args": args or {}, "approval": approval}
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(self.timeout)
            s.connect(str(self.sock_path))
            s.sendall((json.dumps(req) + "\n").encode())
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
        if not buf:
            raise BrokerError(f"broker closed the connection without answering {op}")
        return json.loads(buf)


class BrokerProcess:
    """The broker as a child process tied to one environment's lifetime."""

    def __init__(self, env: Environment, approvers: Path, audit_path: Path):
        self.env = env
        self.socket = env.run_dir / "broker.sock"
        argv = [sys.executable, "-I", "-m", "shellguard.broker.server",
                "--run-id", env.run_id, "--pid", str(env.pid), "--scenario", env.scenario,
                "--approvers", str(Path(approvers).resolve()), "--audit", str(Path(audit_path).resolve()),
                "--socket", str(self.socket)]
        env_vars = host_env()
        self.proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env_vars)
        line = self.proc.stdout.readline().strip()
        if line != "ready":
            err = self.proc.stderr.read() if self.proc.poll() is not None else ""
            self.stop()
            raise BrokerError(f"broker failed to start: {line} {err.strip()}")
        env.on_teardown(self.stop)
        self.client = BrokerClient(self.socket)

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        for f in (self.proc.stdout, self.proc.stderr):
            if f:
                f.close()
