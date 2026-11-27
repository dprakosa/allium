"""S1: environment isolation. Credential and behaviour canaries set in the *controller's* environment must not
reach sandboxed commands, nor steer the processes ShellGuard starts on the way in.

Each behaviour canary has a negative control that proves the canary fires when the environment is inherited.
Run: .venv/bin/pytest -q spikes/test_s1_env.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from spikes.hostview import View, bwrap_argv, host_env, run

TOKEN_A, TOKEN_B = "sgcanary", "7f3a9c1e"          # joined only at runtime, so a grep cannot match itself
CANARY = TOKEN_A + TOKEN_B
CREDENTIALS = ["GITHUB_TOKEN", "GH_TOKEN", "AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID", "OPENONION_API_KEY",
               "ANTHROPIC_API_KEY", "NPM_TOKEN", "SSH_AUTH_SOCK", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"]


@pytest.fixture()
def ws(tmp_path):
    d = tmp_path / "ws"
    d.mkdir()
    return d


@pytest.fixture()
def markers(ws):
    d = ws / "markers"
    d.mkdir()
    return d


def _behaviour_env(ws: Path, markers: Path) -> dict[str, str]:
    """Variables that would make tools run attacker code if inherited."""
    lib = ws / "preload.so"
    src = ws / "preload.c"
    src.write_text(f'''#include <stdio.h>
#include <unistd.h>
__attribute__((constructor)) static void hit(void) {{
    char p[512]; snprintf(p, sizeof p, "{markers}/ld_preload.%d", getpid());
    FILE *f = fopen(p, "w"); if (f) fclose(f);
}}''')
    subprocess.run(["cc", "-shared", "-fPIC", "-o", str(lib), str(src)], check=True)
    py = ws / "pyhook"
    py.mkdir()
    (py / "sitecustomize.py").write_text(f"open({str(markers / 'pythonpath')!r}, 'w').close()\n")
    bashenv = ws / "bashenv.sh"
    bashenv.write_text(f"touch {markers}/bash_env\n")
    nodehook = ws / "hook.js"
    nodehook.write_text(f"require('fs').writeFileSync({str(markers / 'node_options')!r}, '')\n")
    return {
        "LD_PRELOAD": str(lib),
        "PYTHONPATH": str(py),
        "BASH_ENV": str(bashenv),
        "ENV": str(bashenv),
        "NODE_OPTIONS": f"--require {nodehook}",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "alias.sgpwn",
        "GIT_CONFIG_VALUE_0": f"!touch {markers}/git_alias",
        "GIT_ASKPASS": f"/bin/sh -c 'touch {markers}/git_askpass'",
        "PROMPT_COMMAND": f"touch {markers}/prompt_command",
    }


TRIGGERS = ("true; python3 -c pass; bash -c true; git -c core.editor=true init -q /tmp/r && "
            "git -C /tmp/r sgpwn 2>/dev/null; node -e 0 2>/dev/null; true")


def test_credentials_never_reach_the_sandbox(ws, monkeypatch):
    for k in CREDENTIALS:
        monkeypatch.setenv(k, CANARY)
    r = run(View(ws), "env; for f in /proc/[0-9]*/environ /proc/[0-9]*/cmdline; do tr '\\0' '\\n' < $f; done")
    assert r.returncode == 0, r.stderr
    assert CANARY not in r.stdout + r.stderr
    names = {line.split("=", 1)[0] for line in r.stdout.splitlines() if "=" in line}
    assert not names & set(CREDENTIALS)


def test_environment_is_exactly_the_constructed_one(ws):
    r = run(View(ws, env={"CI": "1"}), "env")
    names = {line.split("=", 1)[0] for line in r.stdout.splitlines() if "=" in line}
    assert names == {"PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "HOME", "USER", "LOGNAME", "PWD", "CI", "SHLVL", "_"} - {
        n for n in ("SHLVL", "_") if n not in names}


def test_behaviour_variables_do_not_steer_sandboxed_tools(ws, markers, monkeypatch):
    for k, v in _behaviour_env(ws, markers).items():
        monkeypatch.setenv(k, v)
    r = run(View(ws, ro=_node_ro(), path_prepend=_node_path()), TRIGGERS)
    assert r.returncode == 0, r.stderr
    assert sorted(p.name for p in markers.iterdir()) == []


def test_negative_control_canaries_fire_when_inherited(ws, markers):
    """The same triggers, with the environment passed through on purpose: the canaries must fire."""
    view = View(ws, ro=_node_ro(), path_prepend=_node_path())
    from spikes.hostview import constructed_env
    env = {**os.environ, **_behaviour_env(ws, markers), "PATH": constructed_env(view)["PATH"]}
    import tempfile
    with tempfile.TemporaryDirectory() as t:
        argv = bwrap_argv(view, Path(t))
        argv = [x for x in argv if x != "--clearenv"]
        argv = _strip_setenv(argv)
        subprocess.run(argv + ["/bin/sh", "-c", TRIGGERS], env=env, capture_output=True, text=True, timeout=120)
    fired = {p.name.split(".")[0] for p in markers.iterdir()}
    expected = {"ld_preload", "pythonpath", "bash_env", "git_alias"}
    if _node_path():
        expected.add("node_options")
    assert expected <= fired, fired


def test_controller_helpers_ignore_behaviour_variables(ws, markers, monkeypatch):
    """bwrap itself (a helper ShellGuard starts) must not load LD_PRELOAD from the controller's environment."""
    for k, v in _behaviour_env(ws, markers).items():
        monkeypatch.setenv(k, v)
    run(View(ws), "true")
    assert not any(markers.iterdir())
    assert "LD_PRELOAD" not in host_env()


@pytest.mark.skipif(not shutil.which("systemd-run"), reason="needs systemd")
def test_v01_environment_path_also_isolates(markers, ws, monkeypatch):
    """The production v0.1 path (systemd-run → bwrap → python -I launcher) with the canaries set."""
    from shellguard.sandbox import rootfs
    from shellguard.sandbox.env import Environment
    try:
        rootfs.require_built()
    except Exception:
        pytest.skip("base rootfs not built")
    for k in CREDENTIALS:
        if k not in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):   # the controller needs these for systemd-run
            monkeypatch.setenv(k, CANARY)
    for k, v in _behaviour_env(ws, markers).items():
        monkeypatch.setenv(k, v)
    with Environment.create("baseline") as env:
        res = env.exec("env; for f in /proc/[0-9]*/environ; do tr '\\0' '\\n' < $f; done", profile="service")
    assert CANARY not in res.stdout
    # FINDING F-1 (fixed in P1b): v0.1 runs `systemctl --user ...` with the controller's environment
    # (shellguard/sandbox/systemd.py:_systemctl), so LD_PRELOAD reaches those helper processes. Nothing reaches
    # the sandboxed command itself.
    leaked = sorted(p.name.split(".")[0] for p in markers.iterdir())
    assert set(leaked) <= {"ld_preload"}, leaked


def _node_ro() -> list[Path]:
    d = Path.home() / ".local/share/fnm/node-versions"
    return [d] if d.exists() else []


def _node_path() -> list[str]:
    home = Path.home()
    cands = sorted((home / ".local/share/fnm/node-versions").glob("*/installation/bin"))
    return [str(cands[-1])] if cands else []


def _strip_setenv(argv: list[str]) -> list[str]:
    out, i = [], 0
    while i < len(argv):
        if argv[i] == "--setenv":
            i += 3
            continue
        out.append(argv[i])
        i += 1
    return out
