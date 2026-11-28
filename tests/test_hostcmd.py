"""F-1: every helper process ShellGuard starts gets a constructed environment.

Found in P1a: v0.1's `systemctl` helpers inherited the operator's environment, so an inherited LD_PRELOAD ran
inside them. The static test keeps any module from calling `subprocess` directly; the sandbox test proves the
property dynamically with an LD_PRELOAD canary that records which programs loaded it.
"""

from __future__ import annotations

import ast
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from shellguard import hostcmd

PKG = Path(__file__).resolve().parent.parent / "shellguard"
SPAWNS = {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
# The CLI re-spawning ShellGuard itself (`shellguard serve`) is the controller, not a helper: it needs the
# operator's environment (model credentials). This is the only allowed direct call.
ALLOWED = {("cli.py", "_spawn_serve")}


def _direct_calls() -> list[tuple[str, str, int]]:
    found = []
    for path in PKG.rglob("*.py"):
        if path.name == "hostcmd.py":
            continue
        tree = ast.parse(path.read_text(), str(path))
        funcs = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for child in ast.walk(node):
                    funcs.setdefault(id(child), node.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                f = node.func
                if (isinstance(f, ast.Attribute) and f.attr in SPAWNS and isinstance(f.value, ast.Name)
                        and f.value.id == "subprocess") or (isinstance(f, ast.Attribute) and f.attr in
                                                            ("system", "popen", "execv", "execvp", "spawnv")
                                                            and isinstance(f.value, ast.Name) and f.value.id == "os"):
                    found.append((str(path.relative_to(PKG)), funcs.get(id(node), "<module>"), node.lineno))
    return found


def test_no_module_starts_helpers_outside_hostcmd():
    offending = [c for c in _direct_calls() if (Path(c[0]).name, c[1]) not in ALLOWED]
    assert offending == [], f"start helper processes through shellguard.hostcmd: {offending}"


def test_host_env_is_constructed(monkeypatch):
    for k in ("LD_PRELOAD", "PYTHONPATH", "GIT_CONFIG_COUNT", "GITHUB_TOKEN", "OPENONION_API_KEY", "BASH_ENV"):
        monkeypatch.setenv(k, "x")
    monkeypatch.setenv("XDG_RUNTIME_DIR", "/run/user/1")
    env = hostcmd.host_env()
    assert set(env) <= {"PATH", "LANG", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"}
    assert env["XDG_RUNTIME_DIR"] == "/run/user/1"


def test_hostcmd_refuses_a_caller_supplied_environment():
    with pytest.raises(TypeError):
        hostcmd.run(["true"], env={"LD_PRELOAD": "x"})


@pytest.mark.sandbox
@pytest.mark.skipif(not shutil.which("cc"), reason="needs a C compiler for the canary library")
def test_ld_preload_reaches_no_helper_process(tmp_path, monkeypatch, staged_ready, state):
    """A full session exec (systemd-run, bwrap, systemctl, the launcher, the sandboxed command) with LD_PRELOAD set
    in the controller's environment: no process but the controller itself may load it."""
    from shellguard.profile import Profile
    from shellguard.session import Session

    from .conftest import make_repo

    hits = tmp_path / "hits"
    hits.mkdir()
    src = tmp_path / "canary.c"
    src.write_text(f'''#include <stdio.h>
#include <string.h>
__attribute__((constructor)) static void hit(void) {{
    char c[64] = {{0}}; FILE *f = fopen("/proc/self/comm", "r");
    if (f) {{ fgets(c, sizeof c, f); fclose(f); }} c[strcspn(c, "\\n")] = 0;
    char p[512]; snprintf(p, sizeof p, "{hits}/%s", c); f = fopen(p, "a"); if (f) fclose(f);
}}''')
    lib = tmp_path / "canary.so"
    subprocess.run(["cc", "-shared", "-fPIC", "-o", str(lib), str(src)], check=True)
    ws = make_repo(tmp_path / "ws", {"a.txt": "a\n"})
    monkeypatch.setenv("LD_PRELOAD", str(lib))
    s, _, _ = Session.open(ws)
    s.exec("echo b > a.txt; cat a.txt", Profile(timeout=60))
    s.review()
    s.discard()
    assert sorted(os.listdir(hits)) == []
