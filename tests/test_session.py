"""The core workflow, end to end through the CLI: `allium exec` works on a normal Git repository,
leaves every change staged, `diff` shows an accurate diff, and `apply` (or `discard`) acts on exactly the reviewed
change set."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from allium.manifest import manifest

from .conftest import git, make_repo

pytestmark = pytest.mark.sandbox

SCOPE_ALL = {"in_scope": lambda p: True, "prune": lambda p: False}


@pytest.fixture()
def sg(tmp_path, state, staged_ready):
    env = {**os.environ, "XDG_STATE_HOME": str(state.parent), "XDG_CONFIG_HOME": str(tmp_path / "config")}

    def run(ws: Path, *args: str, check: bool = False) -> subprocess.CompletedProcess:
        r = subprocess.run([sys.executable, "-m", "allium.cli", *args[:1], "-C", str(ws), *args[1:]],
                           capture_output=True, text=True, env=env, timeout=180)
        if check:
            assert r.returncode == 0, r.stdout + r.stderr
        return r
    return run


@pytest.fixture()
def repo(tmp_path):
    return make_repo(tmp_path / "repo", {"calc.py": "def add(a, b):\n    return a - b\n", "README.md": "# demo\n",
                                         "old.txt": "obsolete\n", "keep.log": "tracked log\n"},
                     gitignore="build/\n*.log\n")


def _digest(diff_out: str) -> str:
    return next(line.split()[-1] for line in diff_out.splitlines() if line.strip().startswith("change set "))


def _snapshot(ws: Path) -> dict:
    return manifest(ws, **SCOPE_ALL)


def test_exec_stages_diff_is_exact_and_apply_applies_exactly_that(sg, repo):
    git(repo, "add", "-f", "keep.log")
    before = _snapshot(repo)
    r = sg(repo, "exec", "--", "sh", "-c", "sed -i 's/a - b/a + b/' calc.py && rm old.txt && echo hi > new.txt && "
           "mkdir -p build && echo junk > build/out && echo x > debug.log && echo more >> keep.log && exit 3")
    assert r.returncode == 3, r.stderr                         # the command's exit code is passed through
    assert "4 changes, not applied" in r.stderr
    assert _snapshot(repo) == before, "nothing reaches the real workspace before apply"

    d = sg(repo, "diff", check=True).stdout
    assert "-    return a - b\n+    return a + b\n" in d
    assert "deleted old.txt" in d and "new new.txt" in d and "+more" in d
    assert "build/out" not in d and "debug.log" not in d       # ignored paths are never part of a change set
    digest = _digest(d)

    a = sg(repo, "apply", digest[:16], check=True)
    assert f"applied  1 change from change set {digest[:16]}" in a.stdout or f"from change set {digest[:16]}" in a.stdout
    assert (repo / "calc.py").read_text() == "def add(a, b):\n    return a + b\n"
    assert not (repo / "old.txt").exists() and (repo / "new.txt").read_text() == "hi\n"
    assert not (repo / "build").exists() and not (repo / "debug.log").exists()
    assert sg(repo, "diff").returncode == 3                    # the session is closed

    log = sg(repo, "log", "--verify")
    assert log.returncode == 0, log.stdout
    session = sg(repo, "log", check=True).stdout.split()[0]
    recs = [json.loads(x) for x in sg(repo, "log", session, "--json", check=True).stdout.splitlines()]
    kinds = [rec["kind"] for rec in recs]
    assert kinds == ["session.open", "exec", "changes.reviewed", "changes.applied"]
    applied = recs[-1]["data"]
    assert applied["digest"] == digest and applied["applied_by"].startswith("local:")


def test_changes_accumulate_across_commands(sg, repo):
    sg(repo, "exec", "--", "sh", "-c", "echo one > a.txt", check=True)
    r = sg(repo, "exec", "--", "sh", "-c", "cat a.txt && echo two > b.txt", check=True)
    assert r.stdout == "one\n" and "2 changes, not applied" in r.stderr


def test_apply_refuses_a_change_set_other_than_the_reviewed_one(sg, repo):
    sg(repo, "exec", "--", "sh", "-c", "echo v1 > a.txt", check=True)
    digest = _digest(sg(repo, "diff", check=True).stdout)
    sg(repo, "exec", "--", "sh", "-c", "echo v2 > a.txt", check=True)      # staged state changed after review
    r = sg(repo, "apply", digest)
    assert r.returncode == 3 and "changed after review" in r.stderr
    assert not (repo / "a.txt").exists()
    assert sg(repo, "apply", "abc").returncode == 3                       # a too-short digest is not accepted


def test_apply_refuses_when_the_real_workspace_changed(sg, repo):
    sg(repo, "exec", "--", "sh", "-c", "echo agent >> README.md", check=True)
    (repo / "README.md").write_text("# the user edited this meanwhile\n")
    r = sg(repo, "diff")
    assert r.returncode == 3 and "changed since" in r.stderr
    assert (repo / "README.md").read_text() == "# the user edited this meanwhile\n"


def test_discard_drops_everything_and_the_next_session_starts_clean(sg, repo):
    before = _snapshot(repo)
    sg(repo, "exec", "--", "sh", "-c", "rm -rf * && echo gone > x", check=True)
    sg(repo, "discard", check=True)
    assert _snapshot(repo) == before
    r = sg(repo, "exec", "--", "sh", "-c", "ls", check=True)
    assert "calc.py" in r.stdout and "staged  no changes" in r.stderr


def test_journal_tampering_and_swapped_content_are_detected(sg, repo, state):
    sg(repo, "exec", "--", "sh", "-c", "echo x > a.txt", check=True)
    digest = _digest(sg(repo, "diff", check=True).stdout)
    sdir = next((state / "sessions").iterdir())
    blob = next((sdir / "bundles" / digest / "blobs").iterdir())
    blob.write_bytes(b"swapped\n")
    r = sg(repo, "log", "--verify")
    assert r.returncode == 4 and "does not match its hash" in r.stdout
    journal = sdir / "journal.jsonl"
    lines = journal.read_text().splitlines()
    lines[1] = lines[1].replace('"exit_code":0', '"exit_code":1')
    journal.write_text("\n".join(lines) + "\n")
    r = sg(repo, "log", "--verify")
    assert r.returncode == 4 and "record edited" in r.stdout


def test_unreadable_staged_directory_fails_closed(sg, repo):
    sg(repo, "exec", "--", "sh", "-c", "mkdir -p d && echo x > d/f && chmod 000 d", check=True)
    r = sg(repo, "diff")
    assert r.returncode == 3 and "cannot read" in r.stderr
    sg(repo, "exec", "--", "chmod", "755", "d", check=True)
    assert "new d/f" in sg(repo, "diff", check=True).stdout


def test_timeout_stops_the_command(sg, repo):
    r = sg(repo, "exec", "--timeout", "2", "--", "sh", "-c", "sleep 30")
    assert r.returncode == 124 and "stopped  after 2s" in r.stderr


@pytest.mark.parametrize("layout", ["submodule", "subdir", "nogit"])
def test_unsupported_layouts_are_refused_by_the_cli(sg, tmp_path, layout):
    ws = tmp_path / "ws"
    if layout == "nogit":
        ws.mkdir()
    else:
        make_repo(ws, {"a": "a"})
        if layout == "submodule":
            (ws / ".gitmodules").write_text('[submodule "x"]\n\tpath = x\n\turl = ../x\n')
        else:
            (ws / "sub").mkdir()
            ws = ws / "sub"
    r = sg(ws, "exec", "--", "true")
    assert r.returncode == 3
    assert any(m in r.stderr for m in ("not supported", "not a Git workspace", "top level")), r.stderr


def test_a_concurrent_command_on_the_same_session_is_refused(sg, repo):
    import threading
    first = {}
    t = threading.Thread(target=lambda: first.update(r=sg(repo, "exec", "--", "sleep", "3")))
    t.start()
    import time
    time.sleep(1.2)
    r = sg(repo, "exec", "--", "true")
    t.join()
    assert first["r"].returncode == 0
    assert r.returncode == 3 and "busy" in r.stderr
