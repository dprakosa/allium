"""S1: shared paths (--ro), special files, the workspace overlay and --hide, Landlock.

Run: .venv/bin/pytest -q spikes/test_s1_paths.py
"""

from __future__ import annotations

import ctypes
import os
import socket
import tempfile
import threading
from pathlib import Path

import pytest

from spikes.hostview import HOME, Refused, View, bwrap_argv, canonical_ro, host_env, run


# ------------------------------------------------------------------ canonicalisation
@pytest.mark.parametrize("path", ["/", str(HOME), "/home", "~"])
def test_dangerous_roots_are_refused(path):
    with pytest.raises(Refused):
        canonical_ro(path)


def test_symlink_to_home_is_refused_by_its_target(tmp_path):
    link = tmp_path / "tools"
    link.symlink_to(HOME)
    with pytest.raises(Refused, match="resolves to"):
        canonical_ro(link)


def test_inside_a_secret_dir_is_refused():
    ssh = HOME / ".ssh"
    if not ssh.exists():
        pytest.skip("no ~/.ssh")
    with pytest.raises(Refused):
        canonical_ro(ssh)


def test_ordinary_toolchain_dir_is_allowed_and_resolved(tmp_path):
    real = tmp_path / "real"
    (real / "bin").mkdir(parents=True)
    link = tmp_path / "link"
    link.symlink_to(real)
    req, res = canonical_ro(link)
    assert req == link and res == real


# ------------------------------------------------------------------ special files
def _unix_server(path: Path) -> tuple[socket.socket, list]:
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(path))
    srv.listen(1)
    got: list = []

    def serve():
        try:
            c, _ = srv.accept()
            got.append(c.recv(64))
            c.close()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    return srv, got


def test_scan_refuses_sockets_and_fifos(tmp_path):
    d = tmp_path / "shared"
    d.mkdir()
    srv, _ = _unix_server(d / "agent.sock")
    try:
        with pytest.raises(Refused, match="special files"):
            canonical_ro(d)
    finally:
        srv.close()
    d2 = tmp_path / "shared2"
    d2.mkdir()
    os.mkfifo(d2 / "pipe")
    with pytest.raises(Refused, match="special files"):
        canonical_ro(d2)


CONNECT = ("python3 -c \"import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); "
           "s.send(b'from-sandbox'); print('connected')\" {path}")


def _raw_ro_bind(ws: Path, shared: Path, command: str) -> str:
    """Bind `shared` read-only *without* the scan, to show what the scan prevents."""
    import subprocess
    with tempfile.TemporaryDirectory() as t:
        argv = bwrap_argv(View(ws), Path(t))
        i = argv.index("--chdir")
        argv[i:i] = ["--ro-bind", str(shared), str(shared)]
        r = subprocess.run(argv + ["/bin/sh", "-c", command], capture_output=True, text=True, timeout=30,
                           env=host_env())
    return r.stdout + r.stderr


def test_risk_readonly_bind_does_not_stop_unix_socket_connect(tmp_path):
    """Why --ro refuses sockets: a read-only mount does not stop connect() on a pathname socket,
    and the network namespace does not scope pathname sockets."""
    ws = tmp_path / "ws"
    ws.mkdir()
    shared = tmp_path / "shared"
    shared.mkdir()
    srv, got = _unix_server(shared / "svc.sock")
    try:
        out = _raw_ro_bind(ws, shared, CONNECT.format(path=shared / "svc.sock"))
        threading.Event().wait(0.3)
    finally:
        srv.close()
    assert "connected" in out, out
    assert got == [b"from-sandbox"]


def test_risk_readonly_bind_does_not_stop_fifo_writes(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    shared = tmp_path / "shared"
    shared.mkdir()
    fifo = shared / "pipe"
    os.mkfifo(fifo)
    got: list = []
    t = threading.Thread(target=lambda: got.append(open(fifo, "rb").read()), daemon=True)
    t.start()
    _raw_ro_bind(ws, shared, f"echo from-sandbox > {fifo}")
    t.join(timeout=5)
    assert got == [b"from-sandbox\n"]


def test_symlinks_inside_a_shared_tree_cannot_reach_outside_the_view(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    shared = tmp_path / "shared"
    shared.mkdir()
    secret = HOME / ".sg-spike-secret"
    secret.write_text("TOP-SECRET\n")
    try:
        (shared / "link").symlink_to(secret)
        r = run(View(ws, ro=[shared]), f"cat {shared}/link; echo rc=$?")
    finally:
        secret.unlink()
    assert "TOP-SECRET" not in r.stdout and "rc=1" in r.stdout


def test_shared_binds_are_nodev_and_nosuid(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    shared = tmp_path / "shared"
    shared.mkdir()
    r = run(View(ws, ro=[shared]), f"grep ' {shared} ' /proc/self/mountinfo")
    opts = r.stdout.split()[5] if r.stdout else ""
    assert "nosuid" in opts and "nodev" in opts, r.stdout


# ------------------------------------------------------------------ workspace: bind vs overlay
def _ws_with_socket(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    srv, got = _unix_server(ws / "dev.sock")
    return ws, srv, got


def test_workspace_plain_bind_exposes_live_sockets(tmp_path):
    ws, srv, got = _ws_with_socket(tmp_path)
    try:
        r = run(View(ws), CONNECT.format(path=ws / "dev.sock"))
        threading.Event().wait(0.3)
    finally:
        srv.close()
    assert "connected" in r.stdout and got == [b"from-sandbox"]


def test_workspace_overlay_and_live_sockets(tmp_path):
    """Recorded outcome: does connect() through the overlay reach the host listener on the lower inode?"""
    ws, srv, got = _ws_with_socket(tmp_path)
    upper, work = tmp_path / "upper", tmp_path / "work"
    upper.mkdir()
    work.mkdir()
    try:
        r = run(View(ws, overlay=(upper, work)), CONNECT.format(path=ws / "dev.sock") + "; echo rc=$?")
        threading.Event().wait(0.3)
    finally:
        srv.close()
    print("OVERLAY SOCKET:", r.stdout.strip()[-200:], r.stderr.strip()[-200:], got)
    # Record either way; the report states the observed behaviour.
    pytest.overlay_socket_reached_host = bool(got)


# ------------------------------------------------------------------ --hide
def test_hide_masks_files_and_dirs_inside_the_overlay(tmp_path):
    ws = tmp_path / "ws"
    (ws / "secrets").mkdir(parents=True)
    (ws / ".env").write_text("API_KEY=hunter2\n")
    (ws / "secrets" / "k.pem").write_text("-----BEGIN PRIVATE KEY-----\n")
    upper, work = tmp_path / "upper", tmp_path / "work"
    upper.mkdir()
    work.mkdir()
    r = run(View(ws, overlay=(upper, work), hide=[".env", "secrets"]),
            "cat .env; ls -A secrets; echo w > .env; echo rc_write=$?; echo x > secrets/new; echo rc_dir=$?; "
            "echo ok > app.txt; cat app.txt")
    assert "hunter2" not in r.stdout and "PRIVATE" not in r.stdout and "k.pem" not in r.stdout
    assert "ok" in r.stdout
    assert (ws / ".env").read_text() == "API_KEY=hunter2\n"
    assert not (upper / ".env").exists() and not (upper / "secrets" / "new").exists()
    print("HIDE:", r.stdout, r.stderr)


# ------------------------------------------------------------------ Landlock
LANDLOCK_CREATE_RULESET = 444


class _Attr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64),
                ("scoped", ctypes.c_uint64)]


def _ruleset(fs=0, net=0, scoped=0) -> tuple[int, int]:
    libc = ctypes.CDLL(None, use_errno=True)
    a = _Attr(fs, net, scoped)
    fd = libc.syscall(LANDLOCK_CREATE_RULESET, ctypes.byref(a), ctypes.sizeof(a), 0)
    err = ctypes.get_errno()
    if fd >= 0:
        os.close(fd)
    return fd, err


def test_landlock_has_no_pathname_unix_connect_right():
    """Record: which fs access bits and scopes does this kernel accept? Bits above IOCTL_DEV (15) and
    scopes above SIGNAL (1) would be new rights (e.g. restricting pathname UNIX socket connects)."""
    libc = ctypes.CDLL(None, use_errno=True)
    abi = libc.syscall(LANDLOCK_CREATE_RULESET, None, 0, 1)
    fs_bits = [b for b in range(0, 24) if _ruleset(fs=1 << b)[0] >= 0]
    scope_bits = [b for b in range(0, 8) if _ruleset(scoped=1 << b)[0] >= 0]
    print(f"LANDLOCK abi={abi} fs_bits={fs_bits} scope_bits={scope_bits}")
    assert abi >= 6
    assert max(fs_bits) == 15, "a new fs access right exists on this kernel: check for pathname UNIX connect"
    assert scope_bits == [0, 1]


def test_workspace_overlay_and_fifos(tmp_path):
    """Recorded outcome: does a write to a lower-layer FIFO through the overlay reach a host reader?"""
    ws = tmp_path / "ws"
    ws.mkdir()
    fifo = ws / "pipe"
    os.mkfifo(fifo)
    upper, work = tmp_path / "upper", tmp_path / "work"
    upper.mkdir()
    work.mkdir()
    got: list = []

    def reader():
        fd = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
        import select
        r, _, _ = select.select([fd], [], [], 3)
        got.append(os.read(fd, 64) if r else b"")
        os.close(fd)

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    threading.Event().wait(0.2)
    r = run(View(ws, overlay=(upper, work)), f"timeout 2 sh -c 'echo from-sandbox > {fifo}'; echo rc=$?")
    t.join(timeout=5)
    print("OVERLAY FIFO:", r.stdout.strip(), got)
