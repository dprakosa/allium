"""S2: staged workspace. Path A (interpret the overlay upper dir) and path B (git workspace: compare manifests of
the frozen merged view, scope by git rules read as data) against an independent oracle: a manifest computed
*inside* the sandbox after the agent's operations.

Property: for any sequence of shell operations, building a bundle and applying it to a pristine copy of the
workspace yields exactly the sandbox's final view (restricted to scope; special files are dropped).

Run: .venv/bin/pytest -q spikes/test_s2_staging.py      (SG_EXAMPLES=200 for a longer run)
Temp trees live on the home filesystem (where real workspaces and $XDG_STATE_HOME live), not tmpfs.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from spikes import bundle
from spikes.staging import CaptureError, GitScope, LiveSandbox, Refused, final_from_upper, force_rmtree, manifest

BASE = Path.home() / ".cache" / "sg-spike"
EXAMPLES = int(os.environ.get("SG_EXAMPLES", "40"))

ORACLE = r'''
import os, sys, json, hashlib, stat
out, unreadable = {}, []
for d, dirs, files in os.walk(".", followlinks=False, onerror=lambda e: unreadable.append(e.filename)):
    if d == ".":
        dirs[:] = [x for x in dirs if x != ".git"]
    for n in list(dirs):
        if os.path.islink(os.path.join(d, n)):
            dirs.remove(n); files.append(n)
    for n in files:
        p = os.path.join(d, n); r = os.path.normpath(p)
        try:
            s = os.lstat(p)
            if stat.S_ISREG(s.st_mode): open(p, "rb").close()
        except OSError:
            unreadable.append(r); continue
        if stat.S_ISLNK(s.st_mode): out[r] = {"type": "symlink", "target": os.readlink(p)}
        elif stat.S_ISREG(s.st_mode):
            out[r] = {"type": "file", "mode": "100755" if s.st_mode & 0o111 else "100644",
                      "sha256": hashlib.sha256(open(p, "rb").read()).hexdigest(), "size": s.st_size}
        else: out[r] = {"type": "special"}
bad = [k for k in out if not k.isascii() and k.encode("utf-8", "surrogateescape") != k.encode("utf-8", "ignore")]
safe = {k: v for k, v in out.items() if k not in bad}
print("__ORACLE__" + json.dumps({"tree": safe, "unreadable": unreadable, "non_utf8": len(bad)}))
'''


def _q(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def _printf(data: bytes) -> str:
    return "printf '" + "".join(f"\\{b:03o}" for b in data) + "'"


def _env() -> dict:
    return {"PATH": "/usr/bin:/bin", "HOME": str(BASE), "GIT_CONFIG_NOSYSTEM": "1", "LANG": "C.UTF-8"}


class Trial:
    def __init__(self):
        BASE.mkdir(parents=True, exist_ok=True)
        self.root = Path(tempfile.mkdtemp(dir=BASE))
        self.ws, self.upper, self.work = self.root / "ws", self.root / "upper", self.root / "work"
        for d in (self.ws, self.upper, self.work):
            d.mkdir()

    def git_init(self, gitignore: str = "") -> None:
        if gitignore:
            (self.ws / ".gitignore").write_text(gitignore)
        for args in (["init", "-q"], ["add", "-A"]):
            subprocess.run(["git", *args], cwd=self.ws, env=_env(), check=True, capture_output=True)

    def run(self, script: str) -> dict:
        """Run the agent's operations, then the oracle, in a live overlay sandbox; capture via path A and B."""
        self.base = manifest(self.ws)
        self.pristine = self.root / "pristine"
        shutil.copytree(self.ws, self.pristine, symlinks=True)
        full = script + "\ncd " + _q(str(self.ws)) + " && python3 -c " + _q(ORACLE)
        with LiveSandbox(self.ws, self.upper, self.work, full) as sb:
            out = sb.output.decode(errors="replace")
            got = json.loads(out.split("__ORACLE__", 1)[1].split("\n", 1)[0])
            self.oracle, self.unreadable = got["tree"], got["unreadable"]
            self.oracle_raw = {**got["tree"], **({"\udcff": {}} if got["non_utf8"] else {})}
            self.b_bytes = self.root / "b-final"                 # keep B's bytes past the sandbox's life
            try:
                self.merged_b = manifest(sb.merged)              # path B's capture source (live, frozen view)
                shutil.copytree(sb.merged, self.b_bytes, symlinks=True,
                                ignore=lambda d, names: [n for n in names if _special(Path(d) / n)])
                self.b_error = None
            except (CaptureError, shutil.Error) as e:
                self.b_error = e
        return self.oracle

    def close(self):
        force_rmtree(self.root)




def _special(p: Path) -> bool:
    try:
        m = os.lstat(p).st_mode
    except OSError:
        return False
    import stat as s
    return not (s.S_ISREG(m) or s.S_ISDIR(m) or s.S_ISLNK(m))


def _no_special(m: dict) -> dict:
    return {k: v for k, v in m.items() if v.get("type") != "special"}


def _has_non_utf8(m: dict) -> bool:
    try:
        for k in m:
            k.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def check_path_a(t: Trial) -> None:
    if not t.unreadable and _has_non_utf8(t.oracle_raw):
        final, where = final_from_upper(t.pristine, t.upper, t.base)
        with pytest.raises(bundle.BundleError, match="non-UTF-8"):
            bundle.build(t.root / "bundle-a", t.base, final, base_root=t.pristine, final_root=lambda p: where[p])
        return
    if t.unreadable:
        # Path A reads unchanged files from the lower layer (the user's own permissions), so an agent's chmod on a
        # directory need not block it. It must either fail closed or produce a bundle that touches nothing the
        # oracle could not see.
        try:
            final, where = final_from_upper(t.pristine, t.upper, t.base)
        except CaptureError:
            return
        try:
            built = bundle.build(t.root / "bundle-a", t.base, final, base_root=t.pristine,
                                 final_root=lambda p: where[p])
        except bundle.BundleError as e:
            assert "non-UTF-8" in str(e)                     # also a fail-closed refusal
            return
        hidden = [u.removeprefix("./") for u in t.unreadable]
        assert not [o["path"] for o in built.manifest["ops"]
                    if any(o["path"] == h or o["path"].startswith(h + "/") for h in hidden)]
        return
    final, where = final_from_upper(t.pristine, t.upper, t.base)
    built = bundle.build(t.root / "bundle-a", t.base, final, base_root=t.pristine, final_root=lambda p: where[p])
    target = t.root / "apply-a"
    shutil.copytree(t.pristine, target, symlinks=True)
    bundle.apply(built.dir, target, built.digest)
    got = manifest(target)
    assert got == _no_special(t.oracle), _diff(got, _no_special(t.oracle))


def check_path_b(t: Trial, scope) -> None:
    if not t.unreadable and t.b_error is None and _has_non_utf8(t.merged_b):
        with pytest.raises(bundle.BundleError, match="non-UTF-8"):
            bundle.build(t.root / "bundle-b", t.base, t.merged_b, base_root=t.pristine, final_root=t.b_bytes,
                         in_scope=lambda p: True)
        return
    if t.unreadable:
        assert t.b_error is not None, "capture must fail closed on unreadable entries"
        return
    assert t.b_error is None, t.b_error
    try:
        built = bundle.build(t.root / "bundle-b", t.base, t.merged_b, base_root=t.pristine, final_root=t.b_bytes,
                             in_scope=scope)
    except bundle.ScopeConflict as e:
        assert e.files and all(not scope(f) and f.startswith(e.path + "/") for f in e.files)
        return
    target = t.root / "apply-b"
    shutil.copytree(t.pristine, target, symlinks=True)
    bundle.apply(built.dir, target, built.digest)
    got = {k: v for k, v in manifest(target).items() if scope(k)}
    want = {k: v for k, v in _no_special(t.oracle).items() if scope(k)}
    assert got == want, _diff(got, want)
    # out-of-scope paths are untouched
    assert {k: v for k, v in manifest(target).items() if not scope(k)} == {
        k: v for k, v in t.base.items() if not scope(k)}


def _diff(got: dict, want: dict) -> str:
    keys = sorted(set(got) | set(want))
    return "\n".join(f"{k}: got={got.get(k)} want={want.get(k)}" for k in keys if got.get(k) != want.get(k))


# ------------------------------------------------------------------ deterministic case matrix
MATRIX = r"""
rm del.txt; echo M >> mod.txt; chmod +x chm.sh; chmod -x ex.sh; mv mvsrc.txt moved.txt
rm -rf deldir; rm -rf reborn && mkdir reborn && echo new > reborn/n.txt
mv mvdir mvdir2
mkdir -p newdir/x && echo hi > newdir/x/f; ln -sfn mod.txt lnk; printf '\000\001bin' > bin.dat
rm f2d && mkdir f2d && echo inside > f2d/x
rm -rf d2f && echo nowfile > d2f
rm -rf d2l && ln -s keep.txt d2l
rm l2f && echo real > l2f
mkfifo fifo; echo ignored > build.log; mkdir -p out && echo o > out/a
echo tracked-change >> tracked.log
printf 'caf\303\251' > unicode-é.txt
"""


def _matrix_base(ws: Path) -> None:
    for name, text in {"keep.txt": "k\n", "del.txt": "d\n", "mod.txt": "m\n", "chm.sh": "#!/bin/sh\n",
                       "ex.sh": "#!/bin/sh\n", "mvsrc.txt": "mv\n", "f2d": "file\n", "l2f.target": "t\n",
                       "tracked.log": "tracked\n"}.items():
        (ws / name).write_text(text)
    (ws / "ex.sh").chmod(0o755)
    for d in ("deldir", "reborn", "mvdir", "d2f", "d2l"):
        (ws / d / "sub").mkdir(parents=True)
        (ws / d / "a.txt").write_text(d)
        (ws / d / "sub" / "b.txt").write_text(d)
    (ws / "lnk").symlink_to("keep.txt")
    (ws / "l2f").symlink_to("l2f.target")


def test_case_matrix_path_a():
    t = Trial()
    try:
        _matrix_base(t.ws)
        t.run(MATRIX)
        check_path_a(t)
    finally:
        t.close()


def test_case_matrix_path_b():
    t = Trial()
    try:
        _matrix_base(t.ws)
        t.git_init("*.log\nout/\n")
        subprocess.run(["git", "add", "-f", "tracked.log"], cwd=t.ws, env=_env(), check=True)
        scope = GitScope(t.ws)
        t.run(MATRIX)
        assert not scope("build.log") and not scope("out/a") and scope("tracked.log")
        check_path_b(t, scope)
    finally:
        t.close()


# ------------------------------------------------------------------ property tests
NAMES = ["a", "b", "c", "x.log"]
paths = st.lists(st.sampled_from(NAMES), min_size=1, max_size=3).map("/".join)
op = st.one_of(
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
)
base_tree = st.dictionaries(paths, st.one_of(st.binary(max_size=16), st.sampled_from(["@link:a", "@link:b/c"])),
                            max_size=6)


def _materialise_base(ws: Path, tree: dict) -> None:
    for p, content in sorted(tree.items()):
        target = ws / p
        parts = Path(p).parts
        if any((ws.joinpath(*parts[:i])).is_symlink() for i in range(1, len(parts))):
            continue        # never build the base through a symlink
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
        except (NotADirectoryError, FileExistsError, IsADirectoryError, OSError):
            continue


def _script(ops: list) -> str:
    lines = []
    for o in ops:
        kind, p = o[0], o[1]
        if kind == "write":
            lines.append(f"mkdir -p $(dirname {_q(p)}) && {_printf(o[2])} > {_q(p)}")
        elif kind == "append":
            lines.append(f"{_printf(o[2])} >> {_q(p)}")
        elif kind == "rm":
            lines.append(f"rm -f {_q(p)}")
        elif kind == "rmrf":
            lines.append(f"rm -rf {_q(p)}")
        elif kind == "mkdir":
            lines.append(f"mkdir -p {_q(p)}")
        elif kind == "mv":
            lines.append(f"mv -f {_q(p)} {_q(o[2])}")
        elif kind == "chmod":
            lines.append(f"chmod {'+x' if o[2] else '-x'} {_q(p)}")
        elif kind == "symlink":
            lines.append(f"ln -sfn {_q(p)} {_q(o[2])}".replace(_q(p), _q(o[1]), 1) if False else
                         f"mkdir -p $(dirname {_q(o[2])}) && ln -sfn {_q(o[1])} {_q(o[2])}")
        elif kind == "mkfifo":
            lines.append(f"mkfifo {_q(p)}")
        elif kind == "hardlink":
            lines.append(f"ln -f {_q(p)} {_q(o[2])}")
        elif kind == "nonutf8":
            lines.append(f"mkdir -p {_q(p)} && printf x > \"$(printf '{p}/bad\\377name')\"")
    return "\n".join(f"timeout 2 sh -c {_q(line)} 2>/dev/null" for line in lines)


SETTINGS = settings(max_examples=EXAMPLES, deadline=None, suppress_health_check=list(HealthCheck))


@SETTINGS
@given(tree=base_tree, ops=st.lists(op, max_size=10))
def test_property_path_a(tree, ops):
    t = Trial()
    try:
        _materialise_base(t.ws, tree)
        t.run(_script(ops))
        check_path_a(t)
    finally:
        t.close()


@SETTINGS
@given(tree=base_tree, ops=st.lists(op, max_size=10), ignore=st.sampled_from(["", "*.log\n", "b/\n", "c\n!c/a\n"]))
def test_property_path_b(tree, ops, ignore):
    t = Trial()
    try:
        _materialise_base(t.ws, tree)
        t.git_init(ignore)
        scope = GitScope(t.ws)
        t.run(_script(ops))
        check_path_b(t, scope)
    finally:
        t.close()


# ------------------------------------------------------------------ apply safety
def _simple_bundle(t: Trial, script: str):
    _matrix_base(t.ws)
    t.run(script)
    final, where = final_from_upper(t.pristine, t.upper, t.base)
    return bundle.build(t.root / "bundle", t.base, final, base_root=t.pristine, final_root=lambda p: where[p])


def test_conflict_aborts_before_any_write():
    t = Trial()
    try:
        built = _simple_bundle(t, "echo X >> mod.txt; echo Y >> keep.txt; rm del.txt")
        (t.ws / "keep.txt").write_text("user edited this meanwhile\n")
        before = manifest(t.ws)
        with pytest.raises(bundle.Conflict) as e:
            bundle.apply(built.dir, t.ws, built.digest)
        assert e.value.paths == ["keep.txt"]
        assert manifest(t.ws) == before
    finally:
        t.close()


def test_build_refuses_to_adopt_a_concurrent_edit_as_before():
    t = Trial()
    try:
        _matrix_base(t.ws)
        t.run("echo X >> mod.txt")
        (t.pristine / "mod.txt").write_text("changed under the session\n")   # the real tree changed
        final, where = final_from_upper(t.pristine, t.upper, t.base)
        with pytest.raises(bundle.Conflict):
            bundle.build(t.root / "b", t.base, final, base_root=t.pristine, final_root=lambda p: where[p])
    finally:
        t.close()


def test_injected_failure_rolls_back_completely():
    t = Trial()
    try:
        built = _simple_bundle(t, MATRIX.replace("mkfifo fifo;", ""))
        before = manifest(t.ws)
        with pytest.raises(OSError):
            bundle.apply(built.dir, t.ws, built.digest, fail_after=5)
        assert manifest(t.ws) == before
    finally:
        t.close()


def test_tampering_is_detected():
    t = Trial()
    try:
        built = _simple_bundle(t, "echo X >> mod.txt")
        with pytest.raises(bundle.BundleError, match="approved digest"):
            bundle.apply(built.dir, t.ws, "0" * 64)
        blob = next(p for p in (built.dir / "blobs").iterdir())
        blob.write_bytes(b"swapped")
        with pytest.raises(bundle.BundleError, match="does not match its hash"):
            bundle.apply(built.dir, t.ws, built.digest)
    finally:
        t.close()


def _forged(t: Trial, ops: list) -> tuple[Path, str]:
    import hashlib
    d = t.root / "forged"
    (d / "blobs").mkdir(parents=True)
    payload = b"owned\n"
    h = hashlib.sha256(payload).hexdigest()
    (d / "blobs" / h).write_bytes(payload)
    for o in ops:
        if o.get("after", {}).get("type") == "file":
            o["after"].update({"sha256": h, "size": len(payload)})
    man = {"v": bundle.VERSION, "ops": ops}
    (d / "manifest.json").write_bytes(bundle.canonical(man))
    return d, hashlib.sha256(bundle.canonical(man)).hexdigest()


def test_bundle_cannot_write_through_a_symlink_it_creates():
    t = Trial()
    outside = t.root / "outside"
    outside.mkdir()
    try:
        d, digest = _forged(t, [
            {"path": "evil", "op": "create", "after": {"type": "symlink", "target": str(outside)}},
            {"path": "evil/payload", "op": "create", "after": {"type": "file", "mode": "100644"}},
        ])
        with pytest.raises(bundle.BundleError, match="not a real directory"):
            bundle.apply(d, t.ws, digest)
        assert not any(outside.iterdir())
        assert not (t.ws / "evil").is_symlink(), "rolled back"
    finally:
        t.close()


def test_bundle_cannot_write_through_an_existing_symlink():
    t = Trial()
    outside = t.root / "outside"
    outside.mkdir()
    try:
        (t.ws / "link").symlink_to(outside)
        d, digest = _forged(t, [{"path": "link/payload", "op": "create",
                                 "after": {"type": "file", "mode": "100644"}}])
        with pytest.raises(bundle.BundleError):
            bundle.apply(d, t.ws, digest)
        assert not any(outside.iterdir())
    finally:
        t.close()


@pytest.mark.parametrize("bad", [".git/hooks/pre-commit", "../escape", "/abs", "a/../../b", "./a"])
def test_bad_paths_are_refused(bad):
    with pytest.raises(bundle.BundleError):
        bundle.check_path(bad)


def test_review_diff_is_rendered_from_the_bundle():
    t = Trial()
    try:
        built = _simple_bundle(t, "echo M2 >> mod.txt; chmod +x chm.sh; printf '\\000x' > bin.dat")
        text = bundle.render_diff(built.dir, built.manifest)
        assert "+M2" in text and "mode 100644 -> 100755 chm.sh" in text and "<binary" in text
    finally:
        t.close()


# ------------------------------------------------------------------ git layouts refused (path B)
@pytest.mark.parametrize("layout", ["gitfile", "submodule", "nested", "sparse", "subdir", "nogit"])
def test_git_layouts_refused(layout, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    env = _env()

    def git(*a, cwd=ws):
        subprocess.run(["git", *a], cwd=cwd, env=env, check=True, capture_output=True)
    if layout == "gitfile":
        (ws / ".git").write_text("gitdir: /elsewhere\n")
    elif layout == "nogit":
        pass
    else:
        git("init", "-q")
        if layout == "submodule":
            (ws / ".gitmodules").write_text('[submodule "x"]\n\tpath = x\n\turl = ../x\n')
        elif layout == "nested":
            (ws / "inner").mkdir()
            git("init", "-q", cwd=ws / "inner")
        elif layout == "sparse":
            git("config", "core.sparseCheckout", "true")
        elif layout == "subdir":
            (ws / "sub").mkdir()
            ws = ws / "sub"
    with pytest.raises(Refused):
        GitScope(ws)


# ------------------------------------------------------------------ freezer + setns launcher (v0.1 machinery)
def test_overlay_through_setns_launcher_and_cgroup_freezer(tmp_path):
    """The session sandbox (systemd scope + bwrap) with an overlay workspace, joined by the v0.1 launcher;
    then freeze the session slice and check that a background writer stops."""
    import time

    from spikes.session_env import OverlayEnvironment
    BASE.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(dir=BASE))
    ws = root / "ws"
    ws.mkdir()
    (ws / "f.txt").write_text("lower\n")
    try:
        with OverlayEnvironment.create_overlay(ws) as env:
            r = env.exec(f"cd {ws} && echo agent >> f.txt && cat f.txt && "
                         "(while :; do echo tick >> /tmp/ticks; sleep 0.05; done) >/dev/null 2>&1 &",
                         profile="service", reap=False)
            assert "agent" in r.stdout, r.stderr
            assert (ws / "f.txt").read_text() == "lower\n", "the real file is untouched"
            assert (env.upper / "f.txt").read_text() == "lower\nagent\n"
            ticks = Path(f"/proc/{env.pid}/root/tmp/ticks")
            time.sleep(0.4)
            freeze = env.slice_cgroup() / "cgroup.freeze"
            freeze.write_text("1")
            deadline = time.time() + 3
            while "frozen 1" not in (env.slice_cgroup() / "cgroup.events").read_text() and time.time() < deadline:
                time.sleep(0.02)
            n1 = len(ticks.read_text().splitlines())
            time.sleep(0.5)
            n2 = len(ticks.read_text().splitlines())
            merged = manifest(Path(f"/proc/{env.pid}/root") / str(ws).lstrip("/"))
            freeze.write_text("0")
            time.sleep(0.4)
            n3 = len(ticks.read_text().splitlines())
            assert n1 == n2, "no writes while frozen"
            assert n3 > n2, "resumes after thaw"
            assert merged["f.txt"]["size"] == len("lower\nagent\n")
    finally:
        force_rmtree(root)
