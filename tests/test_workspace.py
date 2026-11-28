"""Git workspaces: refused layouts, and scope decided without running git."""

from __future__ import annotations

import pytest

from shellguard.workspace import GitWorkspace, Unsupported

from .conftest import git, make_repo


def test_scope_follows_git_rules(tmp_path):
    ws = make_repo(tmp_path / "ws", {"src/a.py": "a", "keep.log": "tracked anyway", "docs/x.md": "x"},
                   gitignore="*.log\nbuild/\n!important.log\n")
    git(ws, "add", "-f", "keep.log")
    w = GitWorkspace.open(ws)
    assert w.in_scope("src/a.py") and w.in_scope("new.txt") and w.in_scope("keep.log")
    assert not w.in_scope("debug.log") and not w.in_scope("build/out.o") and w.in_scope("important.log")
    assert w.prune("build") and not w.prune("src")


def test_nested_gitignore_and_info_exclude(tmp_path):
    ws = make_repo(tmp_path / "ws", {"pkg/.gitignore": "*.tmp\n", "pkg/a.py": "a"})
    (ws / ".git" / "info").mkdir(exist_ok=True)
    (ws / ".git" / "info" / "exclude").write_text("secret.txt\n")
    w = GitWorkspace.open(ws)
    assert not w.in_scope("pkg/x.tmp") and w.in_scope("x.tmp") and not w.in_scope("secret.txt")


def test_ignored_directory_with_a_tracked_file_is_not_pruned(tmp_path):
    ws = make_repo(tmp_path / "ws", {"vendor/lib.py": "v"}, gitignore="vendor/\n")
    git(ws, "add", "-f", "vendor/lib.py")
    w = GitWorkspace.open(ws)
    assert not w.prune("vendor") and w.in_scope("vendor/lib.py") and not w.in_scope("vendor/other.py")


def test_scope_never_runs_git(tmp_path, monkeypatch):
    """Repository config that would execute code if git ran (fsmonitor, filters) is only ever read as data."""
    ws = make_repo(tmp_path / "ws", {"a.txt": "a"})
    marker = tmp_path / "ran"
    git(ws, "config", "core.fsmonitor", f"touch {marker}")
    (ws / ".gitattributes").write_text("*.txt filter=evil\n")
    git(ws, "config", "filter.evil.clean", f"touch {marker}")
    GitWorkspace.open(ws).in_scope("a.txt")
    assert not marker.exists()


@pytest.mark.parametrize("layout", ["gitfile", "submodule", "nested", "sparse", "splitindex", "worktreeconfig",
                                    "sha256", "subdir", "nogit"])
def test_unsupported_layouts_are_refused(layout, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    if layout == "gitfile":
        (ws / ".git").write_text("gitdir: /elsewhere\n")
    elif layout == "nogit":
        pass
    elif layout == "sha256":
        git(ws, "init", "-q", "--object-format=sha256")
    else:
        make_repo(ws, {"a": "a"})
        if layout == "submodule":
            (ws / ".gitmodules").write_text('[submodule "x"]\n\tpath = x\n\turl = ../x\n')
        elif layout == "nested":
            make_repo(ws / "inner", {"b": "b"})
        elif layout == "sparse":
            git(ws, "config", "core.sparseCheckout", "true")
        elif layout == "splitindex":
            git(ws, "config", "core.splitIndex", "true")
        elif layout == "worktreeconfig":
            git(ws, "config", "extensions.worktreeConfig", "true")
        elif layout == "subdir":
            (ws / "sub").mkdir()
            ws = ws / "sub"
    with pytest.raises(Unsupported):
        GitWorkspace.open(ws)


def test_refuses_home_as_a_workspace(monkeypatch):
    from shellguard.sandbox.view import home
    if not (home() / ".git").exists():
        with pytest.raises(Unsupported):
            GitWorkspace.open(home())


def test_likely_secrets_are_reported(tmp_path):
    ws = make_repo(tmp_path / "ws", {".env": "K=v", "certs/server.pem": "x", "src/a.py": "a",
                                     "node_modules/pkg/.env": "ignored"}, gitignore="node_modules/\n")
    assert GitWorkspace.open(ws).likely_secrets() == [".env", "certs/server.pem"]
