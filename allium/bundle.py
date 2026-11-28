"""Change bundles: the exact object an ``apply`` approval binds to.

A bundle is a directory::

    manifest.json   canonical JSON: {"v", "ops": [{"path", "op", "before"?, "after"?}]}
    blobs/<sha256>  final bytes of every created/modified file, original bytes of every modified/deleted file

The digest is ``sha256(manifest.json)``. The manifest names every blob by its hash, so the digest covers all content.
The human-readable diff is rendered *from the bundle* (``render_diff``); no git subprocess is involved.

``apply`` materialises exactly the approved final state:

1. verify the manifest against the approved digest and every blob against its hash;
2. check every op's ``before`` against the real tree **before writing anything** (any mismatch: ``Conflict``);
3. never follow a symlink: each parent is opened with ``O_NOFOLLOW`` relative to the workspace's directory fd;
4. deletes deepest-first, prune emptied directories, then writes shallowest-first; each write is a temporary file,
   fsync, rename; a journal records progress and any error rolls back to the original state;
5. re-hash every written path and confirm it equals ``after``.

Apply is atomic per file and recoverable per bundle, not atomic across files.
"""

from __future__ import annotations

import difflib
import errno
import hashlib
import json
import os
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path

from .errors import AlliumError
from .manifest import sha256_fd
from .text import visible

VERSION = "allium-changes/1"


class BundleError(AlliumError):
    pass


class Conflict(BundleError):
    def __init__(self, paths: list[str]):
        super().__init__("the workspace changed since the change set was made: " + ", ".join(paths[:10]))
        self.paths = paths


class ScopeConflict(BundleError):
    def __init__(self, path: str, files: list[str]):
        super().__init__(f"{path}: replacing this directory would remove files outside the change set "
                         f"(e.g. ignored files): {', '.join(files[:5])}")
        self.path, self.files = path, files


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def git_metadata(rel: str) -> bool:
    """A path git treats as repository metadata: ``.git`` at any depth (a nested repository's config, hooks or a
    gitfile run commands when git is used there). Git never tracks such paths, so no legitimate change needs one."""
    return ".git" in rel.split("/")


def drop_reason(rel: str) -> str:
    return "Git metadata is never applied" if git_metadata(rel) else "it is a socket, FIFO or device"


def check_path(rel: str) -> str:
    if not rel or rel.startswith("/") or "\0" in rel or rel != os.path.normpath(rel) or rel.split("/")[0] in ("..", "."):
        raise BundleError(f"invalid path {rel!r}")
    if git_metadata(rel):
        raise BundleError(f"refusing a change to Git metadata: {rel!r}")
    try:
        rel.encode("utf-8")
    except UnicodeEncodeError:
        raise BundleError(f"file names must be UTF-8: {rel.encode('utf-8', 'surrogateescape')!r}") from None
    return rel


def _same(a: dict | None, b: dict | None) -> bool:
    if a is None or b is None:
        return a is b
    if a["type"] != b["type"]:
        return False
    if a["type"] == "symlink":
        return a["target"] == b["target"]
    if a["type"] != "file":
        return True
    return a["sha256"] == b["sha256"] and a["mode"] == b["mode"]


# ------------------------------------------------------------------ building
@dataclass
class Bundle:
    dir: Path
    digest: str
    manifest: dict
    dropped: list[str]          # paths the change set cannot carry (special files, Git metadata); see drop_reason


def build(out: Path, base: dict[str, dict], final: dict[str, dict], *, workspace: Path, final_root: Path) -> Bundle:
    """Store the bundle for base -> final. Original bytes are read from the real workspace and must still match the
    session-start manifest (otherwise ``Conflict``); final bytes are copied from ``final_root`` (the frozen staged
    view). Hashes are always computed over the stored copies."""
    out.mkdir(parents=True)
    blobs = out / "blobs"
    blobs.mkdir()
    ops, dropped = [], []
    root_fd = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for path in sorted(set(base) | set(final)):
            b, f = base.get(path), final.get(path)
            if git_metadata(path):
                if f is not None:
                    dropped.append(path)
                continue
            if f is not None and f["type"] == "special":
                dropped.append(path)
                f = None
            if b is not None and b["type"] == "special":
                continue
            if _same(b, f):
                continue
            check_path(path)
            before = after = None
            if b is not None:
                before = _store_from_workspace(blobs, root_fd, path, b)
                if not _same(before, b):
                    raise Conflict([path])        # never adopt a concurrent edit as "before"
            if f is not None:
                after = _store(blobs, final_root / path, f)
                if b is None:
                    cur = current_state(root_fd, path)
                    if cur is not None and cur["type"] == "dir":
                        deleted = {p for p in base if p not in final and p.startswith(path + "/")}
                        foreign = [x for x in _files_under(root_fd, path) if x not in deleted]
                        if foreign:
                            raise ScopeConflict(path, foreign)
            op = "create" if before is None else "delete" if after is None else "modify"
            ops.append({"path": path, "op": op, **({"before": before} if before else {}),
                        **({"after": after} if after else {})})
    finally:
        os.close(root_fd)
    man = {"v": VERSION, "ops": ops}
    raw = canonical(man)
    (out / "manifest.json").write_bytes(raw)
    return Bundle(out, hashlib.sha256(raw).hexdigest(), man, dropped)


def _store_blob(blobs: Path, fd: int) -> tuple[str, int]:
    tmp = blobs / ".incoming"
    with os.fdopen(fd, "rb") as fin, open(tmp, "wb") as fout:
        shutil.copyfileobj(fin, fout, 1 << 20)
    digest = sha256_fd(os.open(tmp, os.O_RDONLY))
    size = tmp.stat().st_size
    os.replace(tmp, blobs / digest)
    return digest, size


def _store(blobs: Path, src: Path, state: dict) -> dict:
    if state["type"] == "symlink":
        return {"type": "symlink", "target": state["target"]}
    digest, size = _store_blob(blobs, os.open(src, os.O_RDONLY | os.O_NOFOLLOW))
    return {"type": "file", "mode": state["mode"], "sha256": digest, "size": size}


def _store_from_workspace(blobs: Path, root_fd: int, rel: str, state: dict) -> dict | None:
    cur = current_state(root_fd, rel)
    if cur is None or cur["type"] != state["type"] or cur["type"] == "symlink":
        return cur
    pfd, name = _open_parent(root_fd, rel, create=False)
    try:
        digest, size = _store_blob(blobs, os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=pfd))
    finally:
        os.close(pfd)
    return {"type": "file", "mode": cur["mode"], "sha256": digest, "size": size}


def load(bundle: Path, expected_digest: str) -> dict:
    raw = (bundle / "manifest.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_digest:
        raise BundleError("the change set does not match the approved digest")
    man = json.loads(raw)
    if canonical(man) != raw or man.get("v") != VERSION:
        raise BundleError("the change set manifest is not canonical or has an unknown version")
    for op in man["ops"]:
        check_path(op["path"])
        for side in ("before", "after"):
            s = op.get(side)
            if s and s["type"] == "file":
                blob = bundle / "blobs" / s["sha256"]
                if not blob.is_file() or sha256_fd(os.open(blob, os.O_RDONLY)) != s["sha256"]:
                    raise BundleError(f"the stored content for {op['path']} does not match its hash")
    return man


# ------------------------------------------------------------------ no-follow access to the real tree
def _open_parent(root_fd: int, rel: str, *, create: bool) -> tuple[int, str]:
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
            digest = sha256_fd(os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=pfd))
            return {"type": "file", "mode": "100755" if st.st_mode & 0o100 else "100644", "sha256": digest,
                    "size": st.st_size}
        return {"type": "dir" if stat.S_ISDIR(st.st_mode) else "special"}
    finally:
        os.close(pfd)


def _files_under(root_fd: int, rel: str) -> list[str]:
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
                (stack if entry.is_dir(follow_symlinks=False) else out).append(f"{d}/{entry.name}")
        finally:
            os.close(fd)
    return out


# ------------------------------------------------------------------ apply
def apply(bundle: Path, workspace: Path, expected_digest: str, *, fail_after: int | None = None) -> dict:
    """Materialise exactly the approved final state. ``fail_after`` (tests only) injects an error after N writes."""
    man = load(bundle, expected_digest)
    ops = man["ops"]
    root_fd = os.open(workspace, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        deleted = {o["path"] for o in ops if o["op"] == "delete"}
        conflicts = []
        for op in ops:
            cur = current_state(root_fd, op["path"])
            if cur is not None and cur["type"] == "dir" and op.get("before") is None:
                if not all(f in deleted for f in _files_under(root_fd, op["path"])):
                    conflicts.append(op["path"])
            elif not _same(cur, op.get("before")):
                conflicts.append(op["path"])
        if conflicts:
            raise Conflict(conflicts)
        deletes = sorted((o for o in ops if o["op"] == "delete"), key=lambda o: (-o["path"].count("/"), o["path"]))
        writes = sorted((o for o in ops if o["op"] != "delete"), key=lambda o: (o["path"].count("/"), o["path"]))
        done: list[dict] = []
        with open(bundle / "journal.jsonl", "w") as journal:

            def step(op: dict) -> None:
                if fail_after is not None and len(done) >= fail_after:
                    raise OSError(errno.EIO, "injected failure")
                journal.write(json.dumps({"start": op["path"]}) + "\n")
                journal.flush()
                os.fsync(journal.fileno())
                _materialise(root_fd, bundle, op["path"], op.get("after"))
                done.append(op)
                journal.write(json.dumps({"done": op["path"]}) + "\n")
                journal.flush()

            try:
                for op in deletes:
                    step(op)
                _prune_empty_dirs(root_fd, [o["path"] for o in deletes])
                for op in writes:
                    step(op)
            except BaseException:
                _rollback(root_fd, bundle, done)
                raise
        parents_of_writes = {o["path"].rsplit("/", 1)[0] for o in writes if "/" in o["path"]}
        bad = []
        for op in ops:
            cur = current_state(root_fd, op["path"])
            if op.get("after") is None and cur is not None and cur["type"] == "dir":
                if any(w == op["path"] or w.startswith(op["path"] + "/") for w in parents_of_writes):
                    continue                       # a file that became a directory of new files
            if not _same(cur, op.get("after")):
                bad.append(op["path"])
        if bad:
            raise BundleError("post-apply verification failed: " + ", ".join(bad))
        return {"digest": expected_digest, "ops": len(ops)}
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
        tmp = f".allium-tmp-{os.getpid()}-{name}"[:255]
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
            pass                                   # not empty: holds files the change set does not own
        finally:
            os.close(pfd)


def _rollback(root_fd: int, bundle: Path, done: list[dict]) -> None:
    for op in reversed(done):
        try:
            _materialise(root_fd, bundle, op["path"], op.get("before"))
        except Exception:
            pass


# ------------------------------------------------------------------ review
# Files host tools act on by themselves once applied: direnv, git attributes and submodules, CI, editor and dev-container
# tasks, git hooks managers, npm configuration.
HOST_EXECUTED = (".envrc", ".gitattributes", ".gitmodules", ".pre-commit-config.yaml", ".npmrc", ".yarnrc",
                 ".yarnrc.yml")
HOST_EXECUTED_DIRS = (".github/workflows/", ".gitlab-ci.yml", ".vscode/", ".idea/", ".devcontainer/", ".husky/")


def risks(man: dict) -> list[str]:
    """Changes that can act on the operator's machine after they are applied; shown prominently in review."""
    out = []
    written = {op["path"] for op in man["ops"] if op.get("after")}
    bare = {p.rsplit("/", 1)[0] if "/" in p else "" for p in written if p.rsplit("/", 1)[-1] == "HEAD"}
    for d in sorted(bare):
        prefix = f"{d}/" if d else ""
        if f"{prefix}config" in written or any(p.startswith(f"{prefix}objects/") for p in written):
            out.append(f"{visible(d or '.')}/: looks like a Git repository; git commands run there use its config")
    for op in man["ops"]:
        path, b, a = op["path"], op.get("before"), op.get("after")
        shown = visible(path)
        if a is None:
            continue
        if a["type"] == "symlink":
            target = a["target"]
            resolved = os.path.normpath(os.path.join(os.path.dirname(path), target))
            if target.startswith("/") or resolved == ".." or resolved.startswith("../"):
                out.append(f"{shown}: symlink pointing outside the repository ({visible(target)})")
        elif a.get("mode") == "100755" and (b is None or b.get("mode") != "100755"):
            out.append(f"{shown}: becomes executable")
        name = path.rsplit("/", 1)[-1]
        if name in HOST_EXECUTED or any(path == d.rstrip("/") or path.startswith(d) for d in HOST_EXECUTED_DIRS):
            out.append(f"{shown}: read or run by tools on your machine")
    return out


def render_diff(bundle: Path, man: dict) -> str:
    out = []
    for op in man["ops"]:
        b, a = op.get("before"), op.get("after")

        def lines(s: dict | None) -> list[str]:
            if s is None:
                return []
            if s["type"] == "symlink":
                return [f"symlink -> {visible(s['target'])}\n"]
            raw = (bundle / "blobs" / s["sha256"]).read_bytes()
            if b"\0" in raw[:8000]:
                return [f"<binary, {s['size']} bytes, sha256 {s['sha256'][:12]}>\n"]
            parts = raw.decode("utf-8", errors="replace").split("\n")    # only \n ends a line; \r etc. are shown
            out = [visible(p) + "\n" for p in parts[:-1]]
            return out + [visible(parts[-1]) + "\n\\ No newline at end of file\n"] if parts[-1] else out

        path = visible(op["path"])
        body = list(difflib.unified_diff(lines(b), lines(a), f"a/{path}" if b else "/dev/null",
                                         f"b/{path}" if a else "/dev/null"))
        header = f"{ {'create': 'new', 'delete': 'deleted', 'modify': 'modified'}[op['op']] } {path}"
        if b and a and b.get("mode") != a.get("mode"):
            header += f" (mode {b.get('mode')} -> {a.get('mode')})"
        elif a and a.get("mode") == "100755" and not b:
            header += " (mode 100755)"
        out.append(header + "\n")
        out.extend(body)
    flagged = risks(man)
    if flagged:
        out.append("\nReview carefully: these changes can act on your machine once applied:\n")
        out.extend(f"  ! {r}\n" for r in flagged)
    return "".join(out)
