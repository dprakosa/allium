"""The host view's refusals and environment construction (no sandbox needed)."""

from __future__ import annotations

import os
import socket
from pathlib import Path

import pytest

from shellguard.profile import load
from shellguard.sandbox.view import Refused, canonical_ro, home, sandbox_env


@pytest.mark.parametrize("path", ["/", "~", "/home"])
def test_ro_refuses_roots_and_home(path):
    with pytest.raises(Refused):
        canonical_ro(path)


def test_ro_refuses_a_symlink_to_home(tmp_path):
    (tmp_path / "tools").symlink_to(home())
    with pytest.raises(Refused, match="resolves to"):
        canonical_ro(tmp_path / "tools")


def test_ro_refuses_secret_dirs():
    for d in (home() / ".ssh", home() / ".config" / "gh"):
        if d.exists():
            with pytest.raises(Refused):
                canonical_ro(d)


def test_ro_resolves_symlinks(tmp_path):
    (tmp_path / "real" / "bin").mkdir(parents=True)
    (tmp_path / "link").symlink_to(tmp_path / "real")
    assert canonical_ro(tmp_path / "link") == (tmp_path / "link", tmp_path / "real")


def test_ro_refuses_sockets_and_fifos(tmp_path):
    """A read-only mount does not stop connect() on a socket or writes to a FIFO (demonstrated in P1a)."""
    d = tmp_path / "share"
    d.mkdir()
    s = socket.socket(socket.AF_UNIX)
    s.bind(str(d / "agent.sock"))
    try:
        with pytest.raises(Refused, match="sockets, FIFOs or devices"):
            canonical_ro(d)
    finally:
        s.close()
    d2 = tmp_path / "share2"
    d2.mkdir()
    os.mkfifo(d2 / "pipe")
    with pytest.raises(Refused, match="sockets, FIFOs or devices"):
        canonical_ro(d2)


def test_sandbox_env_is_exactly_constructed(monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_TOKEN", "secret")
    monkeypatch.setenv("LD_PRELOAD", "/evil.so")
    env = sandbox_env(workspace=tmp_path, path_prepend=["/opt/tool/bin"], extra={"CI": "1"})
    assert set(env) == {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TMPDIR", "PWD", "CI"}
    assert env["PATH"].startswith("/opt/tool/bin:") and env["PWD"] == str(tmp_path)


def test_profile_layers_config_then_flags(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text('[sandbox]\nro = ["~/.cargo"]\npath = ["~/.cargo/bin"]\n[sandbox.env]\nCI = "1"\n'
                   '[limits]\ntimeout = 120\nmemory = "2G"\n')
    p = load(ro=["/opt/x"], env=["CI=0", "A=b"], config_path=cfg)
    assert p.ro == ("~/.cargo", "/opt/x") and p.env == {"CI": "0", "A": "b"}
    assert p.timeout == 120 and p.memory == "2G" and p.path == ("~/.cargo/bin",)
    assert load(timeout=5, config_path=cfg).timeout == 5


@pytest.mark.parametrize("spec,expected", [("6G", 6 * 1024**3), ("512M", 512 * 1024**2), ("1073741824", 1024**3),
                                           ("2gb", 2 * 1024**3)])
def test_memory_specs(spec, expected):
    from shellguard.config import memory_bytes
    assert memory_bytes(spec) == expected


def test_memory_default_scales_with_the_machine():
    from shellguard.config import mem_total, memory_bytes
    assert abs(memory_bytes("50%") - mem_total() // 2) < 8192
    assert load(config_path=Path("/nonexistent")).memory == "50%"


@pytest.mark.parametrize("bad", ["0%", "150%", "10M", "lots", ""])
def test_bad_memory_specs_are_refused(bad):
    from shellguard.config import memory_bytes
    from shellguard.errors import ShellGuardError
    with pytest.raises(ShellGuardError):
        memory_bytes(bad)


def test_memory_flag_overrides_config(tmp_path):
    cfg = tmp_path / "config.toml"
    cfg.write_text('[limits]\nmemory = "2G"\n')
    assert load(config_path=cfg).memory_bytes() == 2 * 1024**3
    assert load(memory="3G", config_path=cfg).memory_bytes() == 3 * 1024**3
