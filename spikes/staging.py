"""Spike S2: staged workspace helpers (throwaway prototype, not product code).

* ``LiveSandbox``: bwrap with the workspace as an overlay; stays alive so the controller can read the
  merged view through ``/proc/<pid>/root`` (the frozen-session capture path).
* ``upper_report``: what overlayfs actually wrote into the upper directory (whiteouts, xattrs, types).
* ``manifest``: path -> state for a tree, from raw bytes, never following symlinks.
"""

from __future__ import annotations

import hashlib
import json
import os
import select
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path

from spikes.hostview import View, bwrap_argv, host_env

OVL_XATTRS = ("user.overlay.opaque", "user.overlay.redirect", "user.overlay.metacopy", "user.overlay.origin",
              "user.overlay.impure", "user.overlay.whiteout", "user.overlay.nlink")


class CaptureError(Exception):
    """An entry in the staged tree could not be read. Capture fails closed: an unreadable subtree must never
    turn into deletions in a bundle."""

    def __init__(self, path: str, err: OSError):
        super().__init__(f"cannot read {path}: {err.strerror}")
        self.path = path


def _raise(err: OSError):
    raise CaptureError(err.filename or "?", err)


class LiveSandbox:
    """A running overlay sandbox. ``script`` runs, then the sandbox idles until ``close()``."""

    def __init__(self, ws: Path, upper: Path, work: Path, script: str = "", ro: list[Path] | None = None):
        self.ws = ws
        self._tmp = tempfile.TemporaryDirectory(prefix="sg-s2-")
        info_r, info_w = os.pipe()
        argv = bwrap_argv(View(ws, ro=ro or [], overlay=(upper, work)), Path(self._tmp.name))
        argv[1:1] = ["--info-fd", str(info_w)]
        full = f"{script}\necho __READY__\nexec sleep 600"
        self.proc = subprocess.Popen(argv + ["/bin/sh", "-c", full], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     pass_fds=(info_w,), env=host_env())
        os.close(info_w)
        data = b""
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            r, _, _ = select.select([info_r], [], [], 0.2)
            if r:
                chunk = os.read(info_r, 4096)
                if not chunk:
                    break
                data += chunk
                try:
                    self.pid = json.loads(data)["child-pid"]
                    break
                except ValueError:
                    continue
        os.close(info_r)
        self.output = b""
        while b"__READY__" not in self.output:
            r, _, _ = select.select([self.proc.stdout], [], [], 30)
            if not r:
                raise RuntimeError("sandbox script did not finish: " + self.proc.stderr.read1().decode())
            chunk = os.read(self.proc.stdout.fileno(), 65536)
            if not chunk:
                raise RuntimeError("sandbox exited: " + self.proc.stderr.read().decode())
            self.output += chunk

    @property
    def merged(self) -> Path:
        """The workspace as the sandbox sees it, read from the controller."""
        return Path(f"/proc/{self.pid}/root") / str(self.ws).lstrip("/")

    def close(self) -> None:
        self.proc.kill()
        self.proc.wait()
        self._tmp.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def upper_report(upper: Path) -> list[dict]:
    out = []
    for root, dirs, files in os.walk(upper):
        for name in sorted(dirs + files):
            p = os.path.join(root, name)
            st = os.lstat(p)
            kind = ("whiteout" if stat.S_ISCHR(st.st_mode) and st.st_rdev == 0 else
                    "dir" if stat.S_ISDIR(st.st_mode) else "symlink" if stat.S_ISLNK(st.st_mode) else
                    "file" if stat.S_ISREG(st.st_mode) else oct(st.st_mode))
            xa = {}
            for x in OVL_XATTRS:
                try:
                    xa[x.split(".")[-1]] = os.getxattr(p, x, follow_symlinks=False).decode(errors="replace")
                except OSError:
                    pass
            out.append({"path": os.path.relpath(p, upper), "kind": kind, "size": st.st_size, **xa})
    return out


def entry_state(path: str) -> dict | None:
    """State of one path, raw bytes, never following symlinks. None if absent."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise CaptureError(path, e) from None
    if stat.S_ISLNK(st.st_mode):
        return {"type": "symlink", "target": os.readlink(path)}
    if stat.S_ISREG(st.st_mode):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as e:
            raise CaptureError(path, e) from None
        h = hashlib.sha256()
        with os.fdopen(fd, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return {"type": "file", "mode": "100755" if st.st_mode & 0o111 else "100644", "sha256": h.hexdigest(),
                "size": st.st_size}
    if stat.S_ISDIR(st.st_mode):
        return {"type": "dir"}
    return {"type": "special", "mode": oct(st.st_mode)}


def manifest(root: Path, *, skip_git: bool = True) -> dict[str, dict]:
    """Every file/symlink/special under root (dirs are implied), keyed by relative path."""
    out: dict[str, dict] = {}
    for dirpath, dirs, files in os.walk(root, followlinks=False, onerror=_raise):
        rel_dir = os.path.relpath(dirpath, root)
        if skip_git and rel_dir == ".":
            dirs[:] = [d for d in dirs if d != ".git"]
        keep_dirs = []
        for d in dirs:
            full = os.path.join(dirpath, d)
            if os.path.islink(full):        # os.walk lists symlinks-to-dirs as dirs
                files.append(d)
            else:
                keep_dirs.append(d)
        dirs[:] = keep_dirs
        for name in files:
            full = os.path.join(dirpath, name)
            rel = os.path.normpath(os.path.join(rel_dir, name))
            st = entry_state(full)
            if st is not None and st["type"] != "dir":
                out[rel] = st
    return out


# ------------------------------------------------------------------ path A: interpret the upper directory
class Unsupported(Exception):
    pass


def final_from_upper(lower: Path, upper: Path, base: dict[str, dict]) -> tuple[dict[str, dict], dict[str, Path]]:
    """Reconstruct the final tree from base (lower manifest) + upper, without the merged view.
    Returns (final manifest, path -> file holding its bytes). Refuses overlay features it does not understand."""
    final = dict(base)
    where: dict[str, Path] = {p: lower / p for p in base}

    def drop_under(prefix: str, *, include_self: bool) -> None:
        for p in [p for p in final if p.startswith(prefix + "/") or (include_self and p == prefix)]:
            del final[p]
            where.pop(p, None)

    for dirpath, dirs, files in os.walk(upper, followlinks=False, onerror=_raise):
        rel_dir = os.path.relpath(dirpath, upper)
        if rel_dir == ".":
            dirs[:] = [d for d in dirs if d != ".git"]
        for name in sorted(dirs + files):
            full = os.path.join(dirpath, name)
            rel = os.path.normpath(os.path.join(rel_dir, name))
            try:
                st = os.lstat(full)
            except OSError as e:
                raise CaptureError(full, e) from None
            for x in ("user.overlay.redirect", "user.overlay.metacopy"):
                try:
                    os.getxattr(full, x, follow_symlinks=False)
                    raise Unsupported(f"{rel}: overlay feature {x} is not handled")
                except OSError:
                    pass
            if stat.S_ISCHR(st.st_mode) and st.st_rdev == 0:
                drop_under(rel, include_self=True)
            elif stat.S_ISDIR(st.st_mode):
                final.pop(rel, None)                     # a file/symlink in lower replaced by a directory
                where.pop(rel, None)
                try:
                    opaque = os.getxattr(full, "user.overlay.opaque", follow_symlinks=False) == b"y"
                except OSError:
                    opaque = False
                if opaque:
                    drop_under(rel, include_self=False)
            else:
                drop_under(rel, include_self=False)      # a directory in lower replaced by a file/symlink
                s = entry_state(full)
                final[rel] = s
                where[rel] = Path(full)
    # os.walk visits a directory's own entries before descending, so opaque/whiteout handling above happens
    # before that directory's upper children are added.
    return final, where


# ------------------------------------------------------------------ path B: git scope, read as data
class Refused(Exception):
    pass


class GitScope:
    """Which paths belong to the change set in a git workspace, decided without running git.

    In scope: tracked at session start (index), or untracked and not ignored by the *base* tree's .gitignore
    files and .git/info/exclude. Global excludes are not consulted."""

    def __init__(self, ws: Path):
        import pathspec
        from dulwich.config import ConfigFile
        from dulwich.index import EXTENDED_FLAG_SKIP_WORKTREE, Index

        self.ws = ws
        gitdir = ws / ".git"
        if gitdir.is_symlink() or gitdir.is_file():
            raise Refused(".git is a file or symlink (linked worktree or gitdir indirection)")
        if not gitdir.is_dir():
            cur = ws.parent
            while cur != cur.parent:
                if (cur / ".git").exists():
                    raise Refused(f"the workspace is inside the repository at {cur}; run from its top level")
                cur = cur.parent
            raise Refused("not a git workspace")
        cfg = ConfigFile.from_path(str(gitdir / "config")) if (gitdir / "config").exists() else ConfigFile()

        def cfg_get(section, key):
            try:
                return cfg.get(section, key).decode().lower()
            except KeyError:
                return None
        if cfg_get((b"core",), b"sparseCheckout") == "true":
            raise Refused("sparse checkout")
        if cfg_get((b"core",), b"splitIndex") == "true" or list(gitdir.glob("sharedindex.*")):
            raise Refused("split index")
        if cfg_get((b"extensions",), b"worktreeConfig") == "true":
            raise Refused("extensions.worktreeConfig")
        if (cfg_get((b"extensions",), b"objectFormat") or "sha1") != "sha1":
            raise Refused("non-SHA-1 object format")
        if (ws / ".gitmodules").exists():
            raise Refused("submodules (.gitmodules)")
        self.tracked: set[str] = set()
        if (gitdir / "index").exists():
            try:
                idx = Index(str(gitdir / "index"))
            except Exception as e:
                raise Refused(f"index not readable: {e}") from None
            for path, entry in idx.items():
                p = path.decode("utf-8", errors="surrogateescape")
                if getattr(entry, "mode", 0) == 0o160000:
                    raise Refused(f"submodule gitlink {p}")
                if getattr(entry, "extended_flags", 0) & EXTENDED_FLAG_SKIP_WORKTREE:
                    raise Refused("skip-worktree entries (sparse checkout)")
                self.tracked.add(p)
        self.specs: dict[str, object] = {}
        for dirpath, dirs, files in os.walk(ws):
            rel_dir = os.path.relpath(dirpath, ws)
            if rel_dir == ".":
                dirs[:] = [d for d in dirs if d != ".git"]
            if ".git" in dirs or ".git" in files:
                raise Refused(f"nested repository at {rel_dir}")
            if ".gitignore" in files:
                lines = (Path(dirpath) / ".gitignore").read_text(errors="replace").splitlines()
                self.specs["" if rel_dir == "." else rel_dir] = pathspec.GitIgnoreSpec.from_lines(lines)
        exclude = gitdir / "info" / "exclude"
        self.root_exclude = (pathspec.GitIgnoreSpec.from_lines(exclude.read_text(errors="replace").splitlines())
                             if exclude.exists() else None)

    def ignored(self, rel: str) -> bool:
        parts = rel.split("/")
        # an ignored parent directory excludes everything below it
        for i in range(1, len(parts)):
            if self._match("/".join(parts[:i]) + "/"):
                return True
        return self._match(rel)

    def _match(self, rel: str) -> bool:
        result = None
        if self.root_exclude is not None:
            r = self.root_exclude.check_file(rel)
            if r.include is not None:
                result = r.include
        parts = rel.rstrip("/").split("/")
        for depth in range(len(parts)):
            d = "/".join(parts[:depth])
            spec = self.specs.get(d)
            if spec is None:
                continue
            sub = rel[len(d) + 1:] if d else rel
            r = spec.check_file(sub)
            if r.include is not None:
                result = r.include
        return bool(result)

    def __call__(self, rel: str) -> bool:
        return rel in self.tracked or not self.ignored(rel)


def force_rmtree(root: Path) -> None:
    """The agent may leave untraversable directories behind (chmod -x); restore owner access, then delete.
    (Also overlayfs creates workdir/work with mode 000. P1b session cleanup needs the same: rmtree(ignore_errors=True) silently leaves such trees.)"""
    for dirpath, dirs, _ in os.walk(root, onerror=lambda e: os.chmod(e.filename, 0o700)):
        for d in dirs:
            p = os.path.join(dirpath, d)
            if not os.path.islink(p):
                os.chmod(p, 0o700)
    for dirpath, dirs, _ in os.walk(root):
        for d in dirs:
            p = os.path.join(dirpath, d)
            if not os.path.islink(p):
                os.chmod(p, 0o700)
    shutil.rmtree(root, ignore_errors=True)
