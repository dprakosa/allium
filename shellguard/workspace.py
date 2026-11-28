"""The workspace: a normal Git working tree, and which of its paths belong to a change set.

v1 supports ordinary Git workspaces only. Unsupported layouts are refused with an explanation rather than handled:
linked worktrees or a ``.git`` file (gitdir indirection), submodules, nested repositories, sparse checkouts, split
index, ``extensions.worktreeConfig``, non-SHA-1 object formats, and a subdirectory of a repository.

Scope is decided **without running git**: repository config, hooks, filters and attributes are never executed by the
trusted side. The index is read as data (``dulwich``) and ignore rules are evaluated with ``pathspec``. A path is in
scope if it was tracked when the session started, or if it is untracked and not ignored by the workspace's
``.gitignore`` files or ``.git/info/exclude``. The user's global excludes file is not consulted.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .errors import ShellGuardError
from .sandbox.view import home, secret_dirs

SECRET_NAMES = (".env", ".env.local", ".envrc", "credentials.json", "id_rsa", "id_ed25519", ".npmrc", ".pypirc")
SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".tfstate")


class Unsupported(ShellGuardError):
    pass


def find_workspace(start: Path) -> Path:
    """The Git workspace at ``start``. Refuses a subdirectory of a repository (and says where the top level is)."""
    ws = start.resolve()
    if not (ws / ".git").exists() and not (ws / ".git").is_symlink():
        cur = ws.parent
        while cur != cur.parent:
            if (cur / ".git").exists():
                raise Unsupported(f"{ws} is inside the repository at {cur}; run ShellGuard from the top level "
                                  f"(shellguard -C {cur} ...)")
            cur = cur.parent
        raise Unsupported(f"{ws} is not a Git workspace (v1 supports Git workspaces only)")
    h = home().resolve()
    if ws == Path("/") or ws == h:
        raise Unsupported(f"refusing to use {ws} as a workspace")
    for d in secret_dirs():
        d = d.resolve() if d.exists() else d
        if d.is_relative_to(ws):
            raise Unsupported(f"refusing a workspace that contains {d}")
    return ws


@dataclass
class GitWorkspace:
    root: Path
    tracked: set[str] = field(default_factory=set)
    _tracked_dirs: set[str] = field(default_factory=set)
    _specs: dict = field(default_factory=dict)
    _exclude: object = None

    @classmethod
    def open(cls, start: Path) -> GitWorkspace:
        import pathspec
        from dulwich.config import ConfigFile
        from dulwich.index import EXTENDED_FLAG_SKIP_WORKTREE, Index

        root = find_workspace(start)
        gitdir = root / ".git"
        if gitdir.is_symlink() or not gitdir.is_dir():
            raise Unsupported(".git is a file or symlink (linked worktree or gitdir indirection): not supported")
        cfg = ConfigFile.from_path(str(gitdir / "config")) if (gitdir / "config").exists() else ConfigFile()

        def get(section: bytes, key: bytes) -> str | None:
            try:
                return cfg.get((section,), key).decode().strip().lower()
            except KeyError:
                return None
        if get(b"core", b"sparsecheckout") == "true":
            raise Unsupported("sparse checkouts are not supported")
        if get(b"core", b"splitindex") == "true" or any(gitdir.glob("sharedindex.*")):
            raise Unsupported("split index is not supported")
        if get(b"extensions", b"worktreeconfig") == "true":
            raise Unsupported("extensions.worktreeConfig is not supported")
        if (get(b"extensions", b"objectformat") or "sha1") != "sha1":
            raise Unsupported("non-SHA-1 repositories are not supported")
        if (root / ".gitmodules").exists():
            raise Unsupported("repositories with submodules are not supported")
        ws = cls(root)
        if (gitdir / "index").exists():
            try:
                index = Index(str(gitdir / "index"))
            except Exception as e:
                raise Unsupported(f"cannot read the Git index: {e}") from None
            for raw, entry in index.items():
                p = raw.decode("utf-8", errors="surrogateescape")
                if getattr(entry, "mode", 0) == 0o160000:
                    raise Unsupported(f"submodule {p} is not supported")
                if getattr(entry, "extended_flags", 0) & EXTENDED_FLAG_SKIP_WORKTREE:
                    raise Unsupported("skip-worktree entries (sparse checkout) are not supported")
                ws.tracked.add(p)
                d = os.path.dirname(p)
                while d and d not in ws._tracked_dirs:
                    ws._tracked_dirs.add(d)
                    d = os.path.dirname(d)
        for dirpath, dirs, files in os.walk(root):
            rel = os.path.relpath(dirpath, root)
            rel = "" if rel == "." else rel
            if not rel:
                dirs[:] = [d for d in dirs if d != ".git"]
            elif ".git" in dirs or ".git" in files:
                raise Unsupported(f"nested repository at {rel} is not supported")
            if ".gitignore" in files:
                lines = (Path(dirpath) / ".gitignore").read_text(errors="replace").splitlines()
                ws._specs[rel] = pathspec.GitIgnoreSpec.from_lines(lines)
            dirs[:] = [d for d in dirs if not ws._prunable(f"{rel}/{d}" if rel else d)]   # ignored, untracked
        exclude = gitdir / "info" / "exclude"
        if exclude.exists():
            ws._exclude = pathspec.GitIgnoreSpec.from_lines(exclude.read_text(errors="replace").splitlines())
        return ws

    # ------------------------------------------------------------------ scope
    def _match(self, rel: str) -> bool:
        result = None
        if self._exclude is not None:
            r = self._exclude.check_file(rel)
            if r.include is not None:
                result = r.include
        parts = rel.rstrip("/").split("/")
        for depth in range(len(parts)):
            d = "/".join(parts[:depth])
            spec = self._specs.get(d)
            if spec is None:
                continue
            r = spec.check_file(rel[len(d) + 1:] if d else rel)
            if r.include is not None:
                result = r.include
        return bool(result)

    def ignored(self, rel: str) -> bool:
        parts = rel.split("/")
        for i in range(1, len(parts)):
            if self._match("/".join(parts[:i]) + "/"):
                return True
        return self._match(rel)

    def in_scope(self, rel: str) -> bool:
        return rel in self.tracked or not self.ignored(rel)

    def _prunable(self, rel_dir: str) -> bool:
        """An ignored directory holding no tracked file: a walk need not descend into it."""
        return rel_dir not in self._tracked_dirs and self._match(rel_dir + "/")

    def prune(self, rel_dir: str) -> bool:
        return self._prunable(rel_dir)

    # ------------------------------------------------------------------ warnings
    def likely_secrets(self) -> list[str]:
        found = []
        for dirpath, dirs, files in os.walk(self.root):
            rel = os.path.relpath(dirpath, self.root)
            rel = "" if rel == "." else rel
            dirs[:] = [d for d in dirs if d != ".git" and not self.prune(f"{rel}/{d}" if rel else d)]
            for f in files:
                if f in SECRET_NAMES or f.endswith(SECRET_SUFFIXES) or f.startswith(".env."):
                    found.append(f"{rel}/{f}" if rel else f)
        return sorted(found)
