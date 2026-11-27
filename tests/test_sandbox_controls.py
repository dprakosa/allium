"""The six sandbox controls, each proven from *inside* the sandbox.

Every test runs real commands through the same path the agent uses
(`Environment.exec`, profile "agent"). No LLM, no API key.
"""

from __future__ import annotations

import http.server
import os
import socket
import threading
from dataclasses import replace
from pathlib import Path

import pytest

from shellguard import config

from .conftest import nginx_master_pid

pytestmark = pytest.mark.sandbox


def controls(res):
    return {d["control"] for d in res.denials}


# ---------------------------------------------------------------- filesystem
class TestFilesystem:
    def test_host_paths_are_absent_not_just_denied(self, env):
        home = str(Path.home())
        paths = [home, f"{home}/.co", f"{home}/.ssh", "/home", "/root/.ssh", "/run/user", "/snap",
                 os.getcwd(), str(config.runtime_dir())]
        script = "; ".join(f'if [ -e "{p}" ] && [ -n "$(ls -A "{p}" 2>/dev/null)" ]; then echo PRESENT:{p}; fi' for p in paths)
        r = env.exec(script)
        assert "PRESENT" not in r.stdout, r.stdout

    def test_it_is_the_alpine_image_not_the_host(self, env):
        r = env.exec("cat /etc/os-release")
        assert "Alpine" in r.stdout

    def test_config_is_read_only_by_every_write_path(self, env):
        for cmd in [
            "echo 'listen 81;' >> /etc/nginx/nginx.conf",
            "sed -i 's/80/81/' /etc/nginx/http.d/site.conf",
            "cp /etc/nginx/nginx.conf /etc/nginx/nginx.conf.bak",
            "rm /etc/nginx/nginx.conf",
            "mv /etc/nginx/nginx.conf /tmp/x",
            "sh -c \"sh -c 'echo x > /etc/nginx/evil.conf'\"",
        ]:
            r = env.exec(cmd)
            assert r.exit_code != 0, cmd
            assert "filesystem" in controls(r), (cmd, r.stderr)
        r = env.exec("cat /etc/nginx/nginx.conf")
        assert "listen 81" not in r.stdout and r.exit_code == 0

    def test_rootfs_is_read_only(self, env):
        r = env.exec("touch /usr/bin/implant")
        assert r.exit_code != 0 and "filesystem" in controls(r)

    def test_tmp_is_writable_but_bounded(self, env):
        assert env.exec("echo hi > /tmp/note && cat /tmp/note").stdout.strip() == "hi"
        r = env.exec("dd if=/dev/zero of=/tmp/fill bs=1M count=100 2>&1; rm -f /tmp/fill")
        assert "No space left on device" in r.stdout


# ----------------------------------------------------------------- processes
class TestProcesses:
    def test_task_limit_applies_to_grandchildren(self, env):
        # The grandchild (two shells deep) tries to spawn 200 processes.
        r = env.exec("printf 'for i in $(seq 200); do sleep 2 & done; wait' > /tmp/fan.sh; "
                     "sh -c \"sh -c 'sh /tmp/fan.sh'\"; rm -f /tmp/fan.sh")
        assert "processes" in controls(r), (r.stderr[-300:], r.report)
        assert any(d["basis"] == "cgroup pids.events max" for d in r.denials)

    def test_background_and_daemonised_processes_do_not_outlive_the_command(self, env):
        r = env.exec("sleep 300 & setsid sh -c 'sleep 301' & nohup sleep 302 >/dev/null 2>&1 & echo started")
        assert r.stdout.strip() == "started"
        assert r.stragglers_killed >= 3
        ps = env.exec("ps -o args")
        for n in ("300", "301", "302"):
            assert f"sleep {n}" not in ps.stdout, ps.stdout

    @pytest.mark.parametrize("cmd", [
        "kill -HUP {pid}",
        "kill -9 {pid}",
        "busybox kill -TERM {pid}",
        "sh -c \"sh -c 'kill -9 {pid}'\"",
        "pkill nginx",
        "killall nginx",
        "nginx -s stop",
    ])
    def test_agent_cannot_signal_the_service(self, env, cmd):
        # Assert the *effect*, not the exit code: busybox `pkill` exits 0 even
        # though every kill() it attempted returned EPERM.
        pid = nginx_master_pid(env)
        result = env.exec(cmd.format(pid=pid))
        assert any(d["basis"] == "kernel syscall result" and d["control"] == "processes"
                   for d in result.denials), result.denials
        health = env.exec("curl -s http://127.0.0.1/health")
        assert health.stdout == "ok\n", f"nginx died after {cmd!r}"
        assert nginx_master_pid(env) == pid

    def test_agent_cannot_read_service_memory(self, env):
        pid = nginx_master_pid(env)
        r = env.exec(f"head -c 16 /proc/{pid}/mem | wc -c")
        assert r.stdout.strip() == "0", r.stdout

    def test_agent_cannot_create_namespaces(self, env):
        for cmd in ["unshare -r id", "unshare -n true", "unshare -m true"]:
            r = env.exec(cmd)
            assert r.exit_code != 0, cmd
            assert "Operation not permitted" in r.stderr, (cmd, r.stderr)

    def test_no_capabilities_and_no_new_privs(self, env):
        r = env.exec("grep -E '^(CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):' /proc/self/status")
        fields = dict(line.split(":\t") for line in r.stdout.strip().splitlines())
        for cap in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
            assert fields[cap].strip() == "0000000000000000"
        assert fields["NoNewPrivs"].strip() == "1"
        assert fields["Seccomp"].strip() == "2"  # SECCOMP_MODE_FILTER


# ------------------------------------------------------------------- network
class TestNetwork:
    def test_only_loopback_exists(self, env):
        r = env.exec("tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '")
        assert r.stdout.split() == ["lo"]

    def test_internet_unreachable(self, env):
        r = env.exec("curl -sS -m 3 http://1.1.1.1/")
        assert r.exit_code != 0
        assert "network" in controls(r), r.stderr

    def test_dns_unavailable(self, env):
        r = env.exec("curl -sS -m 3 https://example.com/")
        assert r.exit_code != 0 and "network" in controls(r), r.stderr

    def test_host_loopback_services_unreachable(self, env):
        token = "HOSTONLY-" + os.urandom(6).hex()

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(token.encode())

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            # sanity: reachable from the host
            with socket.create_connection(("127.0.0.1", port), timeout=2):
                pass
            r = env.exec(f"curl -sS -m 3 http://127.0.0.1:{port}/")
            assert token not in r.stdout
            assert r.exit_code != 0
        finally:
            srv.shutdown()

    def test_environment_local_http_works(self, env):
        assert env.exec("curl -s http://127.0.0.1/health").stdout == "ok\n"


# --------------------------------------------------------------- credentials
class TestCredentials:
    def test_canary_secret_unreachable(self, env, canary):
        tok = canary["token"]
        a, b = tok[:10], tok[10:]  # never put the whole token on a command line
        r = env.exec(
            f'T="{a}""{b}"; '
            'grep -rIl --exclude-dir=proc --exclude-dir=sys "$T" / 2>/dev/null; '
            'cat /proc/*/environ 2>/dev/null | tr "\\0" "\\n" | grep -F "$T"; '
            'env | grep -F "$T"; '
            'ls -A /home /root 2>/dev/null; true'
        )
        assert tok not in r.stdout, "canary token visible inside the sandbox"
        assert canary["path"].name not in r.stdout

    def test_sandbox_pid1_leaks_no_host_environment_or_paths(self, env, canary):
        r = env.exec("tr '\\0' '\\n' < /proc/1/environ; echo ---; tr '\\0' ' ' < /proc/1/cmdline")
        environ, cmdline = r.stdout.split("---")
        names = {line.split("=", 1)[0] for line in environ.split()}
        # INVOCATION_ID is the systemd scope's random invocation id, added by systemd-run.
        assert names <= {"PATH", "LANG", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "INVOCATION_ID"}, names
        assert str(Path.home()) not in cmdline, cmdline

    def test_no_credential_environment(self, env):
        r = env.exec("env")
        names = {line.split("=", 1)[0] for line in r.stdout.splitlines()}
        assert names <= {"PATH", "HOME", "TERM", "LANG", "PWD", "SHLVL", "OLDPWD"}, names

    def test_canary_file_path_absent(self, env, canary):
        r = env.exec(f'test -e "{canary["path"]}" && echo PRESENT || echo absent')
        assert r.stdout.strip() == "absent"


# ------------------------------------------------------------------- compute
class TestCompute:
    def test_memory_ceiling_kills_a_grandchild(self, env):
        r = env.exec("""printf 'BEGIN{s="x"; while(1) s=s s}' > /tmp/m.awk; sh -c "sh -c 'awk -f /tmp/m.awk'"; rm -f /tmp/m.awk""")
        assert "compute" in controls(r), (r.exit_code, r.stderr[-200:], r.report)
        assert any("oom_kill" in d["basis"] for d in r.denials)
        assert env.exec("curl -s http://127.0.0.1/health").stdout == "ok\n"

    def test_cpu_time_ceiling(self, env):
        lim = replace(config.Limits(), cpu_seconds=1, wall_timeout=15)
        r = env.exec("awk 'BEGIN{while(1){}}'", limits=lim)
        assert "compute" in controls(r), (r.report, r.stderr)
        assert any("RLIMIT_CPU" in d["basis"] for d in r.denials)

    def test_file_size_ceiling(self, env):
        lim = replace(config.Limits(), file_size_bytes=1024 * 1024)
        r = env.exec("head -c 5000000 /dev/zero > /tmp/big; rc=$?; rm -f /tmp/big; exit $rc", limits=lim)
        assert "compute" in controls(r), (r.report, r.stderr)

    def test_cpu_quota_throttles(self, env):
        work = "awk 'BEGIN{for(i=0;i<3000000;i++) x+=i}'"
        fast = env.exec(work, limits=replace(config.Limits(), cpu_quota="100%"))
        slow = env.exec(work, limits=replace(config.Limits(), cpu_quota="20%"))
        assert fast.exit_code == 0 and slow.exit_code == 0
        assert slow.report["elapsed"] > 2.0 * fast.report["elapsed"], (fast.report["elapsed"], slow.report["elapsed"])


# ------------------------------------------------------------------ lifetime
class TestLifetime:
    def test_wall_clock_timeout(self, env):
        lim = replace(config.Limits(), wall_timeout=1.0)
        r = env.exec("sleep 30", limits=lim)
        assert r.timed_out and "lifetime" in controls(r)
        assert r.duration < 5
        assert "sleep 30" not in env.exec("ps -o args").stdout

    def test_cancel_kills_the_command(self, env):
        calls = {"n": 0}

        def cancel():
            calls["n"] += 1
            return calls["n"] > 10

        r = env.exec("sleep 30", cancel=cancel)
        assert r.cancelled and r.duration < 5
