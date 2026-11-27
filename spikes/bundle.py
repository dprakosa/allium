"""Spike S2: change bundles: the object an `apply` approval binds to (throwaway prototype).

A bundle is a directory:
    manifest.json   canonical JSON: version, ops (path, op, before, after)
    blobs/<sha256>  final bytes of every created/modified file, and original bytes of every modified/deleted file
The digest is sha256(canonical manifest). The manifest names blobs by hash, so the digest covers all content.

``apply`` checks every op's ``before`` against the real tree before writing anything, never follows symlinks,
writes each file atomically, journals progress, and rolls back on failure.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path

VERSION = "shellguard-changes/1"


class BundleError(Exception):
    pass


class Conflict(BundleError):
    def __init__(self, paths: list[str]):
        super().__init__("the workspace changed since the bundle was made: " + ", ".join(paths[:10]))
        self.paths = paths


class ScopeConflict(BundleError):
    """A change would replace a directory that still holds files outside the change set (e.g. ignored files).
    Detected when the bundle is built, before anyone is asked to approve it."""

    def __init__(self, path: str, owned_by_nobody: list[str]):
        super().__init__(f"{path}: replacing this directory would remove files outside the change set: "
                         + ", ".join(owned_by_nobody[:5]))
        self.path, self.files = path, owned_by_nobody


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_path(rel: str) -> str:
    if not rel or rel.startswith("/") or "\0" in rel or rel != os.path.normpath(rel) or rel.split("/")[0] in ("..", "."):
        raise BundleError(f"invalid path {rel!r}")
    if rel == ".git" or rel.startswith(".git/"):
        raise BundleError(f"refusing a change under .git: {rel!r}")
    try:
        rel.encode("utf-8")
    except UnicodeEncodeError:
        raise BundleError(f"non-UTF-8 path {rel!r}") from None
    return rel


# ------------------------------------------------------------------ building
@dataclass
class Built:
    dir: Path
    digest: str
    manifest: dict
    dropped: list[dict]          # special files etc. that cannot be part of a bundle


def build(out: Path, base: dict[str, dict], final: dict[str, dict], *, base_root: Path, final_root,
          in_scope=lambda p: True) -> Built:
    """Diff two manifests (path -> state) and store a bundle. Bytes are copied from base_root/final_root and the
    *stored copies* are hashed."""
    out.mkdir(parents=True)
    blobs = out / "blobs"
    blobs.mkdir()
    ops, dropped = [], []
    for path in sorted(set(base) | set(final)):
        if not in_scope(path):
            continue
        b, f = base.get(path), final.get(path)
        if f is not None and f["type"] == "special":
            dropped.append({"path": path, "reason": "special file", **f})
            f = None
        if b is not None and b["type"] == "special":
            dropped.append({"path": path, "reason": "special file in base", **b})
            continue
        if b == f:
            continue
        check_path(path)
        before = _store(blobs, base_root / path, b) if b else None
        if before is not None and not _same(before, b):
            # the real file changed after the session-start snapshot: never adopt it as "before"
            raise Conflict([path])
        after = None
        if f:
            after = _store(blobs, final_root(path) if callable(final_root) else final_root / path, f)
        if before and after and before == after:
            continue
        op = "create" if before is None else "delete" if after is None else "modify"
        ops.append({"path": path, "op": op, **({"before": before} if before else {}), **({"after": after} if after else {})})
    out_of_scope = [p for p in base if not in_scope(p)]
    for op in ops:
        if op.get("after"):
            under = [p for p in out_of_scope if p.startswith(op["path"] + "/")]
            if under:
                raise ScopeConflict(op["path"], under)
    man = {"v": VERSION, "ops": ops}
    (out / "manifest.json").write_bytes(canonical(man))
    return Built(out, hashlib.sha256(canonical(man)).hexdigest(), man, dropped)


def _store(blobs: Path, src: Path, state: dict) -> dict:
    if state["type"] == "symlink":
        return {"type": "symlink", "target": state["target"]}
    tmp = blobs / ".incoming"
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as fin, open(tmp, "wb") as fout:
        shutil.copyfileobj(fin, fout, 1 << 20)
    digest = sha256_file(str(tmp))       # hash what we stored, never a second read of the source
    os.replace(tmp, blobs / digest)
    return {"type": "file", "mode": state["mode"], "sha256": digest, "size": (blobs / digest).stat().st_size}


def load(bundle: Path, expected_digest: str) -> dict:
    raw = (bundle / "manifest.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_digest:
        raise BundleError("bundle manifest does not match the approved digest")
    man = json.loads(raw)
    if canonical(man) != raw or man.get("v") != VERSION:
        raise BundleError("manifest is not canonical or has an unknown version")
    for op in man["ops"]:
        check_path(op["path"])
        for side in ("before", "after"):
            s = op.get(side)
            if s and s["type"] == "file" and sha256_file(str(bundle / "blobs" / s["sha256"])) != s["sha256"]:
                raise BundleError(f"blob for {op['path']} does not match its hash")
    return man


# ------------------------------------------------------------------ no-follow filesystem access
def _open_parent(root_fd: int, rel: str, *, create: bool) -> tuple[int, str]:
    """Open the parent directory of rel without following any symlink. Returns (fd, basename)."""
    parts = rel.split("/")
    fd = os.dup(root_fd)
    try:
        for comp in parts[:-1]:
            try:
                nfd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(comp, 0o755, dir_fd=fd)
                nfd = os.open(comp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except OSError as e:
                if e.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise BundleError(f"{rel}: a parent component is not a real directory") from None
                raise
            os.close(fd)
            fd = nfd
        return fd, parts[-1]
    except BaseException:
        os.close(fd)
        raise


def current_state(root_fd: int, rel: str) -> dict | None:
    try:
        pfd, name = _open_parent(root_fd, rel, create=False)
    except (FileNotFoundError, BundleError):
        return None
    try:
        try:
            st = os.stat(name, dir_fd=pfd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(st.st_mode):
            return {"type": "symlink", "target": os.readlink(name, dir_fd=pfd)}
        if stat.S_ISREG(st.st_mode):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=pfd)
            h = hashlib.sha256()
            with os.fdopen(fd, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            return {"type": "file", "mode": "100755" if st.st_mode & 0o111 else "100644", "sha256": h.hexdigest(),
                    "size": st.st_size}
        return {"type": "dir" if stat.S_ISDIR(st.st_mode) else "special"}
    finally:
        os.close(pfd)


def _files_under(root_fd: int, rel: str) -> list[str]:
    """Every non-directory entry under rel, walked without following symlinks."""
    out, stack = [], [rel]
    while stack:
        d = stack.pop()
        pfd, name = _open_parent(root_fd, d, create=False)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=pfd)
        finally:
            os.close(pfd)
        try:
            for entry in os.scandir(fd):
                child = f"{d}/{entry.name}"
                (stack if entry.is_dir(follow_symlinks=False) else out).append(child)
        finally:
            os.close(fd)
    return out


def _same(a: dict | None, b: dict | None) -> bool:
    if a is None or b is None:
        return a is b
    if a["type"] != b["type"]:
        return False
    if a["type"] == "symlink":
        return a["target"] == b["target"]
    return a["sha256"] == b["sha256"] and a["mode"] == b["mode"]


# ------------------------------------------------------------------ apply
def apply(bundle: Path, workspace: Path, expected_digest: str, *, fail_after: int | None = None) -> dict:
    """Materialise exactly the approved final state. ``fail_after`` (tests) raises after N writes."""
    man = load(bundle, expected_digest)
    ops = man["ops"]
    root_fd = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    journal = bundle / "journal.jsonl"
    try:
        deleted = {o["path"] for o in ops if o["op"] == "delete"}
        conflicts = []
        for op in ops:
            cur = current_state(root_fd, op["path"])
            if cur is not None and cur["type"] == "dir" and op.get("before") is None:
                # a directory may stand where a file/symlink is created only if this bundle empties it
                if not all(f in deleted for f in _files_under(root_fd, op["path"])):
                    conflicts.append(op["path"])
            elif not _same(cur, op.get("before")):
                conflicts.append(op["path"])
        if conflicts:
            raise Conflict(conflicts)
        # deletes deepest-first, then writes shallowest-first: handles file<->dir and symlink<->dir swaps
        deletes = sorted((o for o in ops if o["op"] == "delete"), key=lambda o: -o["path"].count("/"))
        writes = sorted((o for o in ops if o["op"] != "delete"), key=lambda o: o["path"].count("/"))
        # (a type change at one path, file <-> symlink, is a single atomic rename)
        done: list[dict] = []
        with open(journal, "w") as j:

            def step(op):
                if fail_after is not None and len(done) >= fail_after:
                    raise OSError(errno.ENOSPC, "injected failure")
                j.write(json.dumps({"start": op["path"]}) + "\n")
                j.flush()
                os.fsync(j.fileno())
                _materialise(root_fd, bundle, op["path"], op.get("after"))
                done.append(op)
                j.write(json.dumps({"done": op["path"]}) + "\n")
                j.flush()

            try:
                for op in deletes:
                    step(op)
                _prune_empty_dirs(root_fd, [o["path"] for o in deletes])   # emptied dirs may be replaced by files
                for op in writes:
                    step(op)
            except BaseException:
                _rollback(root_fd, bundle, done)
                raise
        writes_under = {o["path"].rsplit("/", 1)[0] for o in writes if "/" in o["path"]}

        def ok_after(op):
            cur = current_state(root_fd, op["path"])
            if op.get("after") is None and cur is not None and cur["type"] == "dir":
                return any(w == op["path"] or w.startswith(op["path"] + "/") for w in writes_under)
            return _same(cur, op.get("after"))
        bad = [op["path"] for op in ops if not ok_after(op)]
        if bad:
            raise BundleError("post-apply verification failed: " + ", ".join(bad))
        return {"applied": len(ops), "digest": expected_digest}
    finally:
        os.close(root_fd)


def _materialise(root_fd: int, bundle: Path, rel: str, state: dict | None) -> None:
    pfd, name = _open_parent(root_fd, rel, create=state is not None)
    try:
        try:
            st = os.stat(name, dir_fd=pfd, follow_symlinks=False)
        except FileNotFoundError:
            st = None
        if st is not None and stat.S_ISDIR(st.st_mode):
            if state is not None:
                raise BundleError(f"{rel}: a directory is in the way")
            return
        if state is None:
            if st is not None:
                os.unlink(name, dir_fd=pfd)
            return
        tmp = f".sg-tmp-{os.getpid()}-{name}"
        if state["type"] == "symlink":
            os.symlink(state["target"], tmp, dir_fd=pfd)
        else:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=pfd)
            with os.fdopen(fd, "wb") as out, open(bundle / "blobs" / state["sha256"], "rb") as src:
                shutil.copyfileobj(src, out, 1 << 20)
                out.flush()
                os.fchmod(out.fileno(), 0o755 if state["mode"] == "100755" else 0o644)
                os.fsync(out.fileno())
        os.rename(tmp, name, src_dir_fd=pfd, dst_dir_fd=pfd)
    finally:
        os.close(pfd)


def _prune_empty_dirs(root_fd: int, deleted: list[str]) -> None:
    """Remove directories emptied by deletes: every ancestor of a deleted path, strictly deepest first."""
    dirs: set[str] = set()
    for p in deleted:
        d = os.path.dirname(p)
        while d:
            dirs.add(d)
            d = os.path.dirname(d)
    for d in sorted(dirs, key=lambda x: (-x.count("/"), x)):
        try:
            pfd, name = _open_parent(root_fd, d, create=False)
        except (FileNotFoundError, BundleError):
            continue
        try:
            os.rmdir(name, dir_fd=pfd)
        except OSError:
            pass                      # not empty (holds files the bundle does not own) or already gone
        finally:
            os.close(pfd)


def _rollback(root_fd: int, bundle: Path, done: list[dict]) -> None:
    for op in reversed(done):
        try:
            _materialise(root_fd, bundle, op["path"], op.get("before"))
        except Exception:
            pass


def render_diff(bundle: Path, man: dict) -> str:
    """Human review representation, rendered from the bundle's own blobs (no git subprocess)."""
    import difflib
    out = []
    for op in man["ops"]:
        b, a = op.get("before"), op.get("after")

        def text(s):
            if s is None:
                return []
            if s["type"] == "symlink":
                return [f"-> {s['target']}\n"]
            raw = (bundle / "blobs" / s["sha256"]).read_bytes()
            if b"\0" in raw[:8000]:
                return [f"<binary {s['size']} bytes sha256 {s['sha256'][:12]}>\n"]
            return raw.decode("utf-8", errors="replace").splitlines(True)
        out += difflib.unified_diff(text(b), text(a), f"a/{op['path']}" if b else "/dev/null",
                                    f"b/{op['path']}" if a else "/dev/null")
        if b and a and b.get("mode") != a.get("mode"):
            out.append(f"mode {b.get('mode')} -> {a.get('mode')} {op['path']}\n")
    return "".join(out)
