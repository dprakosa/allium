"""Raw-byte manifests of a workspace tree: path -> state, never following symlinks.

A state is ``{"type": "file", "mode": "100644"|"100755", "sha256", "size"}``, ``{"type": "symlink", "target"}``
or ``{"type": "special"}`` (sockets, FIFOs, devices: reported, never part of a change set). Directories are implied.

Reading **fails closed**: an entry that cannot be read raises ``CaptureError``. Silently skipping an unreadable
subtree would make it look deleted.
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Callable
from pathlib import Path

from .errors import ShellGuardError


class CaptureError(ShellGuardError):
    def __init__(self, path: str, err: OSError):
        super().__init__(f"cannot read {path}: {err.strerror}; fix its permissions inside the sandbox "
                         "(e.g. chmod u+rX) and try again")
        self.path = path


def sha256_fd(fd: int) -> str:
    h = hashlib.sha256()
    with os.fdopen(fd, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def entry_state(path: str) -> dict | None:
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
        return {"type": "file", "mode": "100755" if st.st_mode & 0o100 else "100644", "sha256": sha256_fd(fd),
                "size": st.st_size}
    if stat.S_ISDIR(st.st_mode):
        return {"type": "dir"}
    return {"type": "special"}


def _raise(err: OSError) -> None:
    raise CaptureError(err.filename or "?", err)


def manifest(root: Path, *, in_scope: Callable[[str], bool], prune: Callable[[str], bool]) -> dict[str, dict]:
    """Every in-scope file, symlink and special file under ``root`` (``.git`` excluded)."""
    out: dict[str, dict] = {}
    for dirpath, dirs, files in os.walk(root, followlinks=False, onerror=_raise):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir = "" if rel_dir == "." else rel_dir
        keep = []
        for d in dirs:
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if not rel_dir and d == ".git":
                continue
            if os.path.islink(os.path.join(dirpath, d)):
                files.append(d)                       # a symlink to a directory is an entry, not a subtree
            elif not prune(rel):
                keep.append(d)
        dirs[:] = keep
        for name in files:
            rel = f"{rel_dir}/{name}" if rel_dir else name
            if not in_scope(rel):
                continue
            st = entry_state(os.path.join(dirpath, name))
            if st is not None and st["type"] != "dir":
                out[rel] = st
    return out


def changes(base: dict[str, dict], final: dict[str, dict]) -> list[tuple[str, str]]:
    """[(code, path)] with code A (added), M (modified) or D (deleted); special files are ignored."""
    out = []
    for p in sorted(set(base) | set(final)):
        b, f = base.get(p), final.get(p)
        b = None if b and b["type"] == "special" else b
        f = None if f and f["type"] == "special" else f
        if b != f:
            out.append(("A" if b is None else "D" if f is None else "M", p))
    return out
