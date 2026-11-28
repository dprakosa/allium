"""Security properties of the staged workspace sandbox, checked from inside a real one.

Promoted from the P1a spikes (docs/spikes/p1a-report.md): environment isolation (with a negative control), the
narrowed host view, no network, F-2, the seccomp profile, special files, the overlay, session limits, the freezer.
"""

from __future__ import annotations

import os
import socket
import threading
from pathlib import Path

import pytest

from shellguard.profile import Profile
from shellguard.sandbox.staged import StagedSandbox
from shellguard.sandbox.view import Refused, home

from .conftest import make_repo

pytestmark = pytest.mark.sandbox

CANARY = "SGCANARY" + "c0ffee11"
CREDENTIALS = ["GITHUB_TOKEN", "GH_TOKEN", "AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID", "OPENONION_API_KEY",
               "ANTHROPIC_API_KEY", "NPM_TOKEN", "SSH_AUTH_SOCK"]


@pytest.fixture()
def ws(tmp_path):
    return make_repo(tmp_path / "ws", {"README": "hello\n"})


@pytest.fixture()
def sandbox(ws, tmp_path, staged_ready):
    def start(profile: Profile | None = None) -> StagedSandbox:
        sb = StagedSandbox.start(ws, tmp_path / "upper", tmp_path / "work", profile or Profile(timeout=60))
        started.append(sb)
        return sb
    started: list[StagedSandbox] = []
    yield start
    for sb in started:
        sb.teardown()


# ------------------------------------------------------------------ environment
def _behaviour_env(ws: Path, markers: Path) -> dict[str, str]:
    """Hooks live in the workspace, so they are visible inside the sandbox: a leaked variable would run them."""
    tmp = ws / "hooks"
    tmp.mkdir()
    py = tmp / "pyhook"
    py.mkdir()
    (py / "sitecustomize.py").write_text(f"open({str(markers / 'pythonpath')!r}, 'w').close()\n")
    (tmp / "bashenv.sh").write_text(f"touch {markers}/bash_env\n")
    return {"PYTHONPATH": str(py), "BASH_ENV": str(tmp / "bashenv.sh"), "ENV": str(tmp / "bashenv.sh"),
            "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "alias.sgpwn",
            "GIT_CONFIG_VALUE_0": f"!touch {markers}/git_alias", "PROMPT_COMMAND": f"touch {markers}/prompt"}


TRIGGERS = "python3 -c pass; bash -c true; git -C /tmp init -q r 2>/dev/null; git -C /tmp/r sgpwn 2>/dev/null; true"


def test_credentials_never_reach_the_sandbox(sandbox, monkeypatch):
    for k in CREDENTIALS:
        monkeypatch.setenv(k, CANARY)
    r = sandbox().run("env; for f in /proc/[0-9]*/environ /proc/[0-9]*/cmdline; do tr '\\0' '\\n' < $f; done")
    assert r.exit_code == 0, r.stderr
    assert CANARY not in r.stdout + r.stderr
    names = {line.split("=", 1)[0] for line in r.stdout.splitlines() if "=" in line}
    assert not names & set(CREDENTIALS)


def test_environment_is_exactly_the_constructed_one(sandbox):
    r = sandbox(Profile(timeout=60, env={"CI": "1"})).run("env -0")
    names = {kv.split("=", 1)[0] for kv in r.stdout.split("\0") if "=" in kv}
    assert names - {"SHLVL", "_", "OLDPWD"} == {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TMPDIR",
                                                "PWD", "CI"}


def test_behaviour_variables_do_not_steer_sandboxed_tools(sandbox, ws, monkeypatch):
    markers = ws / "markers"                  # inside the workspace: a hit lands in the staged upper layer
    markers.mkdir()
    for k, v in _behaviour_env(ws, markers).items():
        monkeypatch.setenv(k, v)
    sb = sandbox()
    sb.run(TRIGGERS)
    assert not (sb.upper / "markers").exists() or not list((sb.upper / "markers").iterdir())


def test_negative_control_the_same_triggers_fire_when_the_environment_is_passed(sandbox, ws):
    """Proves the canaries above are real: passing the same variables in on purpose makes them fire."""
    markers = ws / "markers"
    markers.mkdir()
    sb = sandbox(Profile(timeout=60, env=_behaviour_env(ws, markers)))
    sb.run(TRIGGERS)
    fired = {p.name for p in (sb.upper / "markers").iterdir()} if (sb.upper / "markers").exists() else set()
    assert {"pythonpath", "bash_env", "git_alias"} <= fired, fired


# ------------------------------------------------------------------ host view
def test_host_secrets_and_state_are_absent(sandbox, ws):
    r = sandbox().run(f"ls -A {home()}; for p in {home()}/.ssh {home()}/.config {home()}/.co /run/user /var/run "
                      f"/etc/shadow /etc/fstab /etc/environment /etc/resolv.conf /opt /srv; do "
                      "test -e $p && echo PRESENT $p; done; cat /etc/passwd | wc -l; hostname")
    assert "PRESENT" not in r.stdout, r.stdout
    lines = r.stdout.split()
    assert lines[-2] == "2" and lines[-1] == "sandbox"          # synthesised passwd: root and the operator


def test_workspace_is_staged_and_the_real_tree_untouched(sandbox, ws):
    sb = sandbox()
    r = sb.run("echo changed > README && echo new > new.txt && rm -f nothing && cat README")
    assert r.stdout == "changed\n"
    assert (ws / "README").read_text() == "hello\n" and not (ws / "new.txt").exists()
    assert (sb.upper / "README").read_text() == "changed\n"


def test_no_network_and_no_dns(sandbox):
    r = sandbox().run("cut -d: -f1 /proc/net/dev | tail -n +3 | tr -d ' '; getent hosts pypi.org || echo NODNS; "
                      "python3 -c \"import socket; s=socket.socket(); s.settimeout(2); s.connect(('1.1.1.1', 443))\" "
                      "2>&1 | tail -1")
    lines = r.stdout.split("\n")
    assert lines[0] == "lo" and "NODNS" in r.stdout and "unreachable" in r.stdout.lower()


def test_host_loopback_services_are_unreachable(sandbox):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        r = sandbox().run(f"python3 -c \"import socket; socket.create_connection(('127.0.0.1', {port}), 2)\" "
                          "&& echo CONNECTED || echo REFUSED")
    finally:
        srv.close()
    assert "REFUSED" in r.stdout


def test_f2_init_starts_when_the_controller_has_many_fds_open(sandbox):
    """F-2: an init script using `<&N` breaks under dash (the host's /bin/sh), which rejects N >= 10."""
    held = [os.open("/dev/null", os.O_RDONLY) for _ in range(40)]
    try:
        assert sandbox().run("echo up").stdout == "up\n"
    finally:
        for fd in held:
            os.close(fd)


# ------------------------------------------------------------------ processes and seccomp
def test_one_seccomp_profile_no_privileges(sandbox):
    r = sandbox().run("grep -E 'CapEff|NoNewPrivs|Seccomp:' /proc/self/status; unshare -r true 2>&1 | tail -1; "
                      "python3 -c \"import ctypes; l=ctypes.CDLL(None, use_errno=True); "
                      "print('mount', l.mount(b'none', b'/tmp', b'tmpfs', 0, None), ctypes.get_errno())\"")
    assert "CapEff:\t0000000000000000" in r.stdout and "NoNewPrivs:\t1" in r.stdout and "Seccomp:\t2" in r.stdout
    assert "Operation not permitted" in r.stdout and "mount -1 1" in r.stdout


def test_the_agent_can_manage_its_own_processes(sandbox):
    """Signals are allowed: the PID namespace already confines them to the sandbox's own processes."""
    r = sandbox().run("sleep 30 & p=$!; kill $p && wait $p; echo killed=$?; ps -e -o comm= | grep -vc '^ps$'")
    assert "killed=143" in r.stdout


def test_host_processes_are_invisible(sandbox):
    r = sandbox().run("ps -e -o pid=,comm= | wc -l")
    assert int(r.stdout.strip()) < 10


# ------------------------------------------------------------------ shared paths and special files
def test_ro_share_is_read_only_and_symlinks_inside_reach_nothing(sandbox, tmp_path):
    share = tmp_path / "toolchain"
    share.mkdir()
    (share / "tool").write_text("#!/bin/sh\necho tool-ok\n")
    (share / "tool").chmod(0o755)
    secret = home() / f".sg-test-secret-{os.getpid()}"
    secret.write_text("TOP-SECRET\n")
    try:
        (share / "leak").symlink_to(secret)
        r = sandbox(Profile(timeout=60, ro=(str(share),), path=(str(share),))).run(
            f"tool; echo x > {share}/w 2>&1 | tail -1; cat {share}/leak 2>&1; grep ' {share} ' /proc/self/mountinfo")
    finally:
        secret.unlink()
    out = r.stdout + r.stderr
    assert "tool-ok" in out and "Read-only file system" in out and "TOP-SECRET" not in out
    opts = [ln for ln in r.stdout.splitlines() if str(share) in ln and "mountinfo" not in ln][-1].split()[5]
    assert "nosuid" in opts and "nodev" in opts


def test_ro_share_with_a_socket_is_refused(sandbox, tmp_path):
    share = tmp_path / "share"
    share.mkdir()
    s = socket.socket(socket.AF_UNIX)
    s.bind(str(share / "agent.sock"))
    try:
        with pytest.raises(Refused):
            sandbox(Profile(timeout=60, ro=(str(share),)))
    finally:
        s.close()


def test_sockets_left_in_the_workspace_are_neutralised_by_the_overlay(sandbox, ws):
    srv = socket.socket(socket.AF_UNIX)
    srv.bind(str(ws / "dev.sock"))
    srv.listen(1)
    got: list = []

    def accept():
        srv.settimeout(3)
        try:
            c, _ = srv.accept()
            got.append(c.recv(16))
        except OSError:
            pass
    t = threading.Thread(target=accept, daemon=True)
    t.start()
    try:
        r = sandbox().run(f"python3 -c \"import socket; s=socket.socket(socket.AF_UNIX); s.connect('{ws}/dev.sock'); "
                          "s.send(b'x')\" 2>&1 | tail -1")
        t.join(timeout=5)
    finally:
        srv.close()
    assert got == [] and "Error" in r.stdout


# ------------------------------------------------------------------ session limits and the freezer
def test_session_slice_limits_are_set(sandbox):
    sb = sandbox(Profile(timeout=60, memory="1G", tasks=300))
    cg = sb._cgroup()
    assert (cg / "pids.max").read_text().strip() == "300"
    assert (cg / "memory.max").read_text().strip() == str(1024 ** 3)
    assert (cg / "memory.swap.max").read_text().strip() == "0"
    # No soft limit: without swap it only stalls a runaway (P1b finding); the hard limit kills promptly instead.
    assert (cg / "memory.high").read_text().strip() == "max"


def test_default_budget_fits_realistic_workloads(sandbox):
    """F-3: a fixed 256 MiB ceiling OOM-killed ordinary tools. The default budget (half of RAM) must let
    a command use 1 GiB."""
    from shellguard.config import mem_total
    if mem_total() < 4 * 1024**3:
        pytest.skip("needs a host with at least 4 GiB of RAM")
    r = sandbox().run("python3 -c \"b = bytearray(1 << 30); b[::4096] = b'x' * (len(b) // 4096); print('ok')\"")
    assert r.stdout == "ok\n" and r.report["oom_kills"] == 0, r.stderr


def test_oom_kills_are_counted_for_explanation(sandbox):
    """Deliberately exceeds a small budget once (this shows up as a desktop low-memory warning on GNOME). The kill
    must be prompt, not a throttled stall until the timeout."""
    r = sandbox(Profile(timeout=60, memory="300M")).run(
        "python3 -c \"b = bytearray(600 << 20); b[::4096] = b'x' * (len(b) // 4096)\"")
    assert r.exit_code != 0 and r.report["oom_kills"] >= 1 and r.duration < 20


def test_task_limit_binds_background_processes_too(sandbox):
    sb = sandbox(Profile(timeout=60, tasks=40))
    sb.run("i=0; while [ $i -lt 80 ]; do sleep 20 & i=$((i+1)); done 2>/dev/null; true")
    cg = sb._cgroup()
    assert int((cg / "pids.current").read_text()) <= 40
    assert int(dict(line.split() for line in (cg / "pids.events").read_text().splitlines())["max"]) > 0


def test_freezer_stops_background_writers(sandbox):
    import time
    sb = sandbox()
    sb.run("(while :; do echo t >> /tmp/ticks; sleep 0.02; done) >/dev/null 2>&1 &")
    ticks = Path(f"/proc/{sb.pid}/root/tmp/ticks")
    time.sleep(0.3)
    sb.freeze()
    n1 = len(ticks.read_text().splitlines())
    time.sleep(0.4)
    n2 = len(ticks.read_text().splitlines())
    sb.thaw()
    time.sleep(0.3)
    assert n1 == n2 and len(ticks.read_text().splitlines()) > n2


def test_controller_reads_the_merged_view(sandbox, ws):
    sb = sandbox()
    sb.run("echo staged > merged.txt")
    assert (sb.merged / "merged.txt").read_text() == "staged\n"
