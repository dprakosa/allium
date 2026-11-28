"""Property: for any sequence of shell operations in the staged sandbox, building the change set and applying it to
a pristine copy of the workspace reproduces exactly what the sandbox ended up with (in scope; special files
dropped; out-of-scope paths untouched). Otherwise the capture fails closed with a clear error.

The oracle is computed *inside* the sandbox by separate code, independent of the controller's manifest and capture.
Promoted from P1a (spikes/test_s2_staging.py, path B), now through the production StagedSandbox, manifest and bundle.
Longer runs: SG_EXAMPLES=1000.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from shellguard import bundle
from shellguard.manifest import CaptureError, manifest
from shellguard.profile import Profile
from shellguard.sandbox.staged import StagedSandbox
from shellguard.session import force_rmtree
from shellguard.workspace import GitWorkspace

from .conftest import git

pytestmark = pytest.mark.sandbox
EXAMPLES = int(os.environ.get("SG_EXAMPLES", "25"))

ORACLE = r'''
import os, json, hashlib, stat
out, unreadable = {}, []
for d, dirs, files in os.walk(".", followlinks=False, onerror=lambda e: unreadable.append([e.filename, True])):
    if d == ".":
        dirs[:] = [x for x in dirs if x != ".git"]
    for n in list(dirs):
        if os.path.islink(os.path.join(d, n)):
            dirs.remove(n); files.append(n)
    for n in files:
        p = os.path.join(d, n); r = os.path.normpath(p)
        try:
            s = os.lstat(p)
            if stat.S_ISREG(s.st_mode): data = open(p, "rb").read()
        except OSError:
            unreadable.append([r, False]); continue
        if stat.S_ISLNK(s.st_mode): out[r] = {"type": "symlink", "target": os.readlink(p)}
        elif stat.S_ISREG(s.st_mode):
            out[r] = {"type": "file", "mode": "100755" if s.st_mode & 0o100 else "100644",
                      "sha256": hashlib.sha256(data).hexdigest(), "size": s.st_size}
        else: out[r] = {"type": "special"}
utf8 = lambda k: k.encode("utf-8", "surrogateescape") == k.encode("utf-8", "replace")
print("__ORACLE__" + json.dumps({"tree": {k: v for k, v in out.items() if utf8(k)},
                                 "unreadable": [[os.path.normpath(p).encode("utf-8", "surrogateescape").hex(), d]
                                                for p, d in unreadable],
                                 "non_utf8": [k.encode("utf-8", "surrogateescape").hex() for k in out if not utf8(k)]}))
'''

NAMES = ["a", "b", "c", "x.log"]
paths = st.lists(st.sampled_from(NAMES), min_size=1, max_size=3).map("/".join)
ops = st.lists(st.one_of(
    st.tuples(st.just("write"), paths, st.binary(max_size=24)),
    st.tuples(st.just("append"), paths, st.binary(min_size=1, max_size=8)),
    st.tuples(st.just("rm"), paths),
    st.tuples(st.just("rmrf"), paths),
    st.tuples(st.just("mkdir"), paths),
    st.tuples(st.just("mv"), paths, paths),
    st.tuples(st.just("chmod"), paths, st.booleans()),
    st.tuples(st.just("symlink"), st.sampled_from(["a", "../a", "/etc/hostname", "b/c", "nowhere"]), paths),
    st.tuples(st.just("mkfifo"), paths),
    st.tuples(st.just("hardlink"), paths, paths),
    st.tuples(st.just("nonutf8"), paths),
), max_size=10)
trees = st.dictionaries(paths, st.one_of(st.binary(max_size=16), st.sampled_from(["@link:a", "@link:b/c"])),
                        max_size=6)


def _q(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def _printf(data: bytes) -> str:
    return "printf '" + "".join(f"\\{b:03o}" for b in data) + "'"


def _line(o: tuple) -> str:
    k, p = o[0], o[1]
    if k == "write":
        return f"mkdir -p $(dirname {_q(p)}) && {_printf(o[2])} > {_q(p)}"
    if k == "append":
        return f"{_printf(o[2])} >> {_q(p)}"
    if k == "rm":
        return f"rm -f {_q(p)}"
    if k == "rmrf":
        return f"rm -rf {_q(p)}"
    if k == "mkdir":
        return f"mkdir -p {_q(p)}"
    if k == "mv":
        return f"mv -f {_q(p)} {_q(o[2])}"
    if k == "chmod":
        return f"chmod {'+x' if o[2] else '-x'} {_q(p)}"
    if k == "symlink":
        return f"mkdir -p $(dirname {_q(o[2])}) && ln -sfn {_q(o[1])} {_q(o[2])}"
    if k == "mkfifo":
        return f"mkfifo {_q(p)}"
    if k == "hardlink":
        return f"ln -f {_q(p)} {_q(o[2])}"
    return f"mkdir -p {_q(p)} && printf x > \"$(printf '{p}/bad\\377name')\""     # nonutf8


def _script(seq: list) -> str:
    return "\n".join(f"timeout 2 sh -c {_q(_line(o))} 2>/dev/null" for o in seq)


def _materialise(ws: Path, tree: dict) -> None:
    for p, content in sorted(tree.items()):
        parts = Path(p).parts
        if any(ws.joinpath(*parts[:i]).is_symlink() for i in range(1, len(parts))):
            continue
        target = ws / p
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            if os.path.lexists(target):
                continue
            if isinstance(content, str):
                target.symlink_to(content.removeprefix("@link:"))
            else:
                target.write_bytes(content)
                if len(content) % 2:
                    target.chmod(0o755)
        except OSError:
            continue


@settings(max_examples=EXAMPLES, deadline=None, suppress_health_check=list(HealthCheck))
@given(tree=trees, seq=ops, ignore=st.sampled_from(["", "*.log\n", "b/\n", "c\n!c/a\n"]))
def test_applied_change_set_reproduces_the_staged_tree(tree, seq, ignore, tmp_path_factory, staged_ready):
    root = tmp_path_factory.mktemp("prop")
    try:
        ws = root / "ws"
        ws.mkdir()
        _materialise(ws, tree)
        if ignore:
            (ws / ".gitignore").write_text(ignore)
        git(ws, "init", "-q")
        git(ws, "add", "-A")
        w = GitWorkspace.open(ws)
        scope = {"in_scope": w.in_scope, "prune": w.prune}
        base = manifest(ws, **scope)
        pristine = root / "pristine"
        shutil.copytree(ws, pristine, symlinks=True)
        with StagedSandbox.start(ws, root / "upper", root / "work", Profile(timeout=60)) as sb:
            r = sb.run(_script(seq) + "\npython3 -c " + _q(ORACLE))
            got = json.loads(r.stdout.split("__ORACLE__", 1)[1].splitlines()[0])

            def name(h: str) -> str:
                return bytes.fromhex(h).decode("utf-8", "surrogateescape")

            def pruned(rel: str, is_dir: bool) -> bool:
                """Production prunes directories only: a file's ancestors, or a directory and its ancestors."""
                parts = rel.split("/")
                last = len(parts) + 1 if is_dir else len(parts)
                return any(w.prune("/".join(parts[:i])) for i in range(1, last))
            # Problems the capture must refuse: only those inside the change set's scope.
            must_refuse_unreadable = any(not pruned(name(h), is_dir) and (is_dir or w.in_scope(name(h)))
                                         for h, is_dir in got["unreadable"])
            must_refuse_name = any(not pruned(name(h), False) and w.in_scope(name(h)) for h in got["non_utf8"])
            sb.freeze()
            try:
                try:
                    final = manifest(sb.merged, **scope)
                    built = bundle.build(root / "bundle", base, final, workspace=ws, final_root=sb.merged)
                except CaptureError:
                    assert must_refuse_unreadable, "capture failed although everything in scope was readable"
                    return
                except bundle.ScopeConflict as e:
                    assert all(not w.in_scope(f) for f in e.files)
                    return
                except bundle.BundleError as e:
                    assert must_refuse_name and "UTF-8" in str(e), e
                    return
            finally:
                sb.thaw()
        assert not must_refuse_unreadable and not must_refuse_name, "capture must fail closed"
        assert manifest(ws, **scope) == base, "the real workspace is untouched before apply"
        bundle.apply(built.dir, pristine, built.digest)
        applied = manifest(pristine, in_scope=lambda p: True, prune=lambda p: False)
        want = {k: v for k, v in got["tree"].items() if w.in_scope(k) and v["type"] != "special"}
        assert {k: v for k, v in applied.items() if w.in_scope(k)} == want
        original = manifest(ws, in_scope=lambda p: True, prune=lambda p: False)
        assert {k: v for k, v in applied.items() if not w.in_scope(k)} == {
            k: v for k, v in original.items() if not w.in_scope(k)}
    finally:
        force_rmtree(root)
