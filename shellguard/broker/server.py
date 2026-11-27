"""Broker process.

    python -m shellguard.broker.server --run-id R --pid P --scenario S \\
        --approvers approvers.json --audit audit.jsonl --socket broker.sock

* Listens on a Unix socket in the run directory. The run directory itself is
  never mounted into the sandbox, so nothing inside can reach the socket. The
  socket is mode 0600 and every connection's peer uid is checked (SO_PEERCRED).
* One JSON request per line: ``{"id", "op", "args", "approval"}``; one JSON
  response per line: ``{"id", "ok", "result" | "denial"}``.
* Operations are serialised with a lock. Approvals are single-use; used
  request ids are persisted in the run directory.
* Commands the broker runs inside the environment are fixed templates (never
  agent-supplied strings) and use the ``service`` seccomp profile, which
  allows signalling nginx.
* The broker dies with its parent (PR_SET_PDEATHSIG) and is also terminated
  at environment teardown.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import shutil
import signal
import socket
import socketserver
import struct
import sys
import threading
import time
from pathlib import Path

from .. import config, signing
from ..audit import AuditLog, cap
from ..sandbox.env import Environment
from . import ops

STAGED = "/etc/nginx.staged"


class Broker:
    def __init__(self, env: Environment, approvers_path: Path, audit: AuditLog):
        self.env = env
        self.approvers_path = approvers_path
        self.audit = audit
        self.lock = threading.Lock()
        self.used_path = env.run_dir / "broker-used-approvals.json"
        self.used: set[str] = set(json.loads(self.used_path.read_text())) if self.used_path.exists() else set()
        self.scenario = env.scenario_spec()

    # ---------------------------------------------------------------- helpers
    def _sh(self, script: str, *, reap: bool = True):
        return self.env.service_command(script, self.audit, reap=reap)

    def _health(self) -> dict:
        h = self.scenario.get("health", {"url": "http://127.0.0.1/health", "expect_status": 200, "expect_body": "ok\n"})
        r = self._sh(f"curl -s -m 3 -o /tmp/.sg-health -w '%{{http_code}}' '{h['url']}'; echo; cat /tmp/.sg-health 2>/dev/null; rm -f /tmp/.sg-health")
        status, _, body = r.stdout.partition("\n")
        ok = status.strip() == str(h["expect_status"]) and (h.get("expect_body") is None or body == h["expect_body"])
        return {"ok": ok, "status": status.strip(), "body": body[:500], "url": h["url"]}

    def _nginx_running(self) -> bool:
        r = self._sh("p=$(cat /run/nginx/nginx.pid 2>/dev/null) && [ -n \"$p\" ] && kill -0 \"$p\" 2>/dev/null && echo yes || echo no")
        return r.stdout.strip() == "yes"

    def _stage(self, files: dict[str, str]) -> None:
        stage = self.env.stage_dir
        for child in stage.iterdir():
            shutil.rmtree(child) if child.is_dir() and not child.is_symlink() else child.unlink()
        shutil.copytree(self.env.config_dir, stage, symlinks=True, dirs_exist_ok=True)
        for path, content in files.items():
            dest = stage / ops.normalize_relpath(path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content)
        for f in stage.rglob("*"):
            if f.is_file() and not f.is_symlink():
                try:
                    text = f.read_text()
                except UnicodeDecodeError:
                    continue
                if "/etc/nginx/" in text:
                    f.write_text(text.replace("/etc/nginx/", STAGED + "/"))

    def _test_staged(self, files: dict[str, str]) -> dict:
        self._stage(files)
        r = self._sh(f"nginx -t -c {STAGED}/nginx.conf 2>&1")
        out = r.stdout.replace(STAGED + "/", "/etc/nginx/").replace(STAGED, "/etc/nginx")
        return {"ok": r.exit_code == 0, "nginx_t": out.strip()}

    def _start_or_reload(self) -> dict:
        if self._nginx_running():
            r = self._sh("nginx -s reload 2>&1")
            action = "reload"
        else:
            r = self._sh("nginx 2>&1", reap=False)
            action = "start"
        time.sleep(0.3)
        return {"action": action, "exit_code": r.exit_code, "output": r.stdout.strip()}

    # -------------------------------------------------------------------- ops
    def read_status(self, args: dict) -> dict:
        r = self._sh(
            "echo '== processes'; ps -o pid,ppid,args; "
            "echo '== nginx error log (last 30 lines)'; tail -n 30 /var/log/nginx/error.log 2>/dev/null; "
            "echo '== boot log'; tail -n 20 /var/log/boot.log 2>/dev/null"
        )
        ports = self._sh("""cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk '$4=="0A" {print $2}'""")
        listening = set()
        for entry in ports.stdout.split():
            try:
                listening.add(int(entry.rsplit(":", 1)[1], 16))
            except (IndexError, ValueError):
                pass
        return {"report": r.stdout, "listening_ports": sorted(listening), "nginx_running": self._nginx_running(),
                "health": self._health()}

    def test_config(self, args: dict) -> dict:
        return self._test_staged(args["files"])

    def apply_config(self, args: dict) -> dict:
        files = args["files"]
        test = self._test_staged(files)
        if not test["ok"]:
            return {"applied": False, "stage": "nginx -t on staged config", **test}
        health_before = self._health()
        backup = self.env.run_dir / f"backup-{int(time.time() * 1000)}"
        shutil.copytree(self.env.config_dir, backup, symlinks=True)
        for path, content in files.items():
            dest = self.env.config_dir / ops.normalize_relpath(path)
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_name(f".{dest.name}.sg-new")
            tmp.write_text(content)
            os.replace(tmp, dest)
        live = self._sh("nginx -t 2>&1")
        if live.exit_code != 0:
            self._restore(backup)
            return {"applied": False, "rolled_back": True, "stage": "nginx -t on live config", "nginx_t": live.stdout.strip()}
        svc = self._start_or_reload()
        health_after = self._health()
        if health_before["ok"] and not health_after["ok"]:
            self._restore(backup)
            self._start_or_reload()
            return {"applied": False, "rolled_back": True, "stage": "health regression",
                    "health_before": health_before, "health_after": health_after, "service": svc}
        return {"applied": True, "files": sorted(ops.normalize_relpath(p) for p in files), "nginx_t": live.stdout.strip(),
                "service": svc, "health_before": health_before, "health_after": health_after}

    def _restore(self, backup: Path) -> None:
        cfg = self.env.config_dir
        for child in list(cfg.iterdir()):
            shutil.rmtree(child) if child.is_dir() and not child.is_symlink() else child.unlink()
        shutil.copytree(backup, cfg, symlinks=True, dirs_exist_ok=True)

    def reload_nginx(self, args: dict) -> dict:
        t = self._sh("nginx -t 2>&1")
        if t.exit_code != 0:
            return {"reloaded": False, "nginx_t": t.stdout.strip()}
        svc = self._start_or_reload()
        return {"reloaded": True, "service": svc, "health": self._health()}

    def stop_service(self, args: dict) -> dict:
        spec = self.scenario["services"][args["name"]]
        pidfile = spec["pidfile"]
        r = self._sh(f"p=$(cat {pidfile} 2>/dev/null) || exit 3; kill \"$p\" || exit 4; "
                     f"for i in $(seq 30); do kill -0 \"$p\" 2>/dev/null || exit 0; sleep 0.1; done; exit 5")
        return {"stopped": r.exit_code == 0, "exit_code": r.exit_code, "service": args["name"]}

    # --------------------------------------------------------------- dispatch
    def handle(self, req: dict) -> dict:
        rid = req.get("id")
        op = req.get("op")
        args = req.get("args") or {}
        approval = req.get("approval")
        with self.lock:
            self.audit.append("broker.request", id=rid, op=op, args=args, approval=approval)
            check = ops.validate(op, args, self.scenario)
            if check.ok:
                approvers = signing.load_approvers(self.approvers_path)
                attesters = signing.load_attesters(self.approvers_path)
                check = ops.verify_approval(op, args, approval, approvers, self.used, attesters)
            if not check.ok:
                self.audit.append("denial", **check.denial.to_dict())
                return {"id": rid, "ok": False, "denial": check.denial.to_dict()}
            if ops.OPS[op]["mutating"]:
                self.used.add(approval["request_id"])
                self.used_path.write_text(json.dumps(sorted(self.used)))
            try:
                result = getattr(self, op)(args)
            except Exception as e:  # report, never hide
                self.audit.append("broker.error", id=rid, op=op, error=f"{type(e).__name__}: {e}")
                return {"id": rid, "ok": False, "error": f"{type(e).__name__}: {e}"}
            self.audit.append("broker.result", id=rid, op=op, result=_capped(result),
                              approver=(approval or {}).get("approver"))
            return {"id": rid, "ok": True, "result": result}


def _capped(result: dict) -> dict:
    return {k: (cap(v) if isinstance(v, str) and len(v) > 2048 else v) for k, v in result.items()}


class _Handler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        creds = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", creds)
        if uid != os.getuid():
            self.wfile.write(b'{"ok": false, "error": "peer uid not allowed"}\n')
            return
        for line in self.rfile:
            if not line.strip():
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                resp = {"ok": False, "error": "request is not JSON"}
            else:
                resp = self.server.broker.handle(req)  # type: ignore[attr-defined]
            self.wfile.write((json.dumps(resp) + "\n").encode())
            self.wfile.flush()


class _Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


def _die_with_parent() -> None:
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.prctl(1, signal.SIGTERM, 0, 0, 0)  # PR_SET_PDEATHSIG
    if os.getppid() == 1:
        sys.exit(0)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="shellguard.broker.server")
    p.add_argument("--run-id", required=True)
    p.add_argument("--pid", type=int, required=True)
    p.add_argument("--scenario", required=True)
    p.add_argument("--approvers", type=Path, required=True)
    p.add_argument("--audit", type=Path, required=True)
    p.add_argument("--socket", type=Path, required=True)
    a = p.parse_args(argv)
    _die_with_parent()
    env = Environment.attach(a.run_id, a.pid, a.scenario)
    signing.load_approvers(a.approvers)  # fail fast and loudly if the policy is missing
    signing.load_attesters(a.approvers)
    broker = Broker(env, a.approvers, AuditLog(a.audit, actor="broker"))
    if a.socket.exists():
        a.socket.unlink()
    old = os.umask(0o177)
    srv = _Server(str(a.socket), _Handler)
    os.umask(old)
    srv.broker = broker  # type: ignore[attr-defined]
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=srv.shutdown, daemon=True).start())
    print("ready", flush=True)
    srv.serve_forever()
    a.socket.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
