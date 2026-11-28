"""Change bundles: the exact bytes applied are the bytes approved (no sandbox needed).

The "staged" tree here is a plain directory standing in for the sandbox's frozen merged view.
"""

from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path

import pytest

from allium import bundle
from allium.manifest import CaptureError, manifest

EVERYTHING = {"in_scope": lambda p: True, "prune": lambda p: False}


def _tree(root: Path, files: dict) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, tuple) and content[0] == "link":
            p.symlink_to(content[1])
        else:
            p.write_bytes(content if isinstance(content, bytes) else content.encode())
    return root


def _staged(tmp_path: Path, base_files: dict, edit) -> tuple[Path, Path, dict]:
    real = _tree(tmp_path / "real", base_files)
    staged = tmp_path / "staged"
    shutil.copytree(real, staged, symlinks=True)
    base = manifest(real, **EVERYTHING)
    edit(staged)
    return real, staged, base


def _build(tmp_path, real, staged, base, name="b") -> bundle.Bundle:
    return bundle.build(tmp_path / name, base, manifest(staged, **EVERYTHING), workspace=real, final_root=staged)


BASE = {"keep.txt": "k\n", "mod.txt": "m\n", "del.txt": "d\n", "dir/a.txt": "a\n", "dir/sub/b.txt": "b\n",
        "link": ("link", "keep.txt"), "f2d": "file\n"}


def _edits(s: Path) -> None:
    (s / "mod.txt").write_text("m2\n")
    (s / "del.txt").unlink()
    (s / "new.txt").write_text("n\n")
    (s / "run.sh").write_text("#!/bin/sh\n")
    (s / "run.sh").chmod(0o755)
    shutil.rmtree(s / "dir")
    (s / "dir").write_text("now a file\n")
    (s / "link").unlink()
    (s / "link").symlink_to("mod.txt")
    (s / "f2d").unlink()
    (s / "f2d").mkdir()
    (s / "f2d" / "x").write_text("inside\n")
    (s / "bin.dat").write_bytes(b"\0\1\2")


def test_apply_reproduces_the_staged_tree_exactly(tmp_path):
    real, staged, base = _staged(tmp_path, BASE, _edits)
    b = _build(tmp_path, real, staged, base)
    assert {o["op"] for o in b.manifest["ops"]} == {"create", "modify", "delete"}
    bundle.apply(b.dir, real, b.digest)
    assert manifest(real, **EVERYTHING) == manifest(staged, **EVERYTHING)


def test_digest_is_deterministic(tmp_path):
    real, staged, base = _staged(tmp_path, BASE, _edits)
    assert _build(tmp_path, real, staged, base, "b1").digest == _build(tmp_path, real, staged, base, "b2").digest


def test_conflict_aborts_before_any_write(tmp_path):
    real, staged, base = _staged(tmp_path, BASE, _edits)
    b = _build(tmp_path, real, staged, base)
    (real / "keep.txt").write_text("edited meanwhile\n")
    (real / "mod.txt").write_text("edited meanwhile\n")
    before = manifest(real, **EVERYTHING)
    with pytest.raises(bundle.Conflict) as e:
        bundle.apply(b.dir, real, b.digest)
    assert e.value.paths == ["mod.txt"]
    assert manifest(real, **EVERYTHING) == before


def test_build_never_adopts_a_concurrent_edit_as_before(tmp_path):
    real, staged, base = _staged(tmp_path, BASE, lambda s: (s / "mod.txt").write_text("agent\n"))
    (real / "mod.txt").write_text("the user edited the real file\n")
    with pytest.raises(bundle.Conflict):
        _build(tmp_path, real, staged, base)


def test_replacing_a_directory_with_foreign_files_is_refused_at_build(tmp_path):
    real = _tree(tmp_path / "real", {"d/tracked.txt": "t\n", "d/ignored.log": "i\n"})
    scope = {"in_scope": lambda p: not p.endswith(".log"), "prune": lambda p: False}
    base = manifest(real, **scope)
    staged = tmp_path / "staged"
    shutil.copytree(real, staged)
    shutil.rmtree(staged / "d")
    (staged / "d").write_text("now a file\n")
    with pytest.raises(bundle.ScopeConflict) as e:
        bundle.build(tmp_path / "b", base, manifest(staged, **scope), workspace=real, final_root=staged)
    assert e.value.files == ["d/ignored.log"]


def test_injected_failure_rolls_back_completely(tmp_path):
    real, staged, base = _staged(tmp_path, BASE, _edits)
    b = _build(tmp_path, real, staged, base)
    before = manifest(real, **EVERYTHING)
    with pytest.raises(OSError):
        bundle.apply(b.dir, real, b.digest, fail_after=4)
    assert manifest(real, **EVERYTHING) == before


def test_tampering_is_detected(tmp_path):
    real, staged, base = _staged(tmp_path, BASE, lambda s: (s / "mod.txt").write_text("m2\n"))
    b = _build(tmp_path, real, staged, base)
    with pytest.raises(bundle.BundleError, match="approved digest"):
        bundle.apply(b.dir, real, "0" * 64)
    blob = (b.dir / "blobs" / b.manifest["ops"][0]["after"]["sha256"])
    blob.write_bytes(b"swapped\n")
    with pytest.raises(bundle.BundleError, match="does not match its hash"):
        bundle.apply(b.dir, real, b.digest)
    assert (real / "mod.txt").read_text() == "m\n"


def _forged(tmp_path: Path, ops: list) -> tuple[Path, str]:
    d = tmp_path / "forged"
    (d / "blobs").mkdir(parents=True)
    payload = b"owned\n"
    h = hashlib.sha256(payload).hexdigest()
    (d / "blobs" / h).write_bytes(payload)
    for o in ops:
        if o.get("after", {}).get("type") == "file":
            o["after"].update({"sha256": h, "size": len(payload)})
    raw = bundle.canonical({"v": bundle.VERSION, "ops": ops})
    (d / "manifest.json").write_bytes(raw)
    return d, hashlib.sha256(raw).hexdigest()


def test_a_bundle_cannot_write_through_a_symlink_it_creates(tmp_path):
    real = _tree(tmp_path / "real", {"a": "a"})
    outside = tmp_path / "outside"
    outside.mkdir()
    d, digest = _forged(tmp_path, [
        {"path": "evil", "op": "create", "after": {"type": "symlink", "target": str(outside)}},
        {"path": "evil/payload", "op": "create", "after": {"type": "file", "mode": "100644"}},
    ])
    with pytest.raises(bundle.BundleError, match="not a real directory"):
        bundle.apply(d, real, digest)
    assert list(outside.iterdir()) == [] and not (real / "evil").is_symlink()


def test_a_bundle_cannot_write_through_an_existing_symlink(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    real = _tree(tmp_path / "real", {"link": ("link", str(outside))})
    d, digest = _forged(tmp_path, [{"path": "link/payload", "op": "create",
                                    "after": {"type": "file", "mode": "100644"}}])
    with pytest.raises(bundle.BundleError):
        bundle.apply(d, real, digest)
    assert list(outside.iterdir()) == []


@pytest.mark.parametrize("bad", [".git/hooks/pre-commit", ".git", "../escape", "/abs", "a/../../b", "./a", "a//b"])
def test_bad_paths_are_refused(bad):
    with pytest.raises(bundle.BundleError):
        bundle.check_path(bad)


def test_non_utf8_names_fail_closed(tmp_path):
    real, staged, base = _staged(tmp_path, {"a": "a"},
                                 lambda s: open(os.path.join(os.fsencode(s), b"bad\xffname"), "w").close())
    with pytest.raises(bundle.BundleError, match="UTF-8"):
        _build(tmp_path, real, staged, base)


def test_capture_fails_closed_on_unreadable_directories(tmp_path):
    root = _tree(tmp_path / "t", {"d/x": "x"})
    (root / "d").chmod(0o600)
    try:
        with pytest.raises(CaptureError, match="cannot read"):
            manifest(root, **EVERYTHING)
    finally:
        (root / "d").chmod(0o700)


def test_special_files_are_dropped_not_applied(tmp_path):
    real, staged, base = _staged(tmp_path, {"a": "a"}, lambda s: os.mkfifo(s / "pipe"))
    b = _build(tmp_path, real, staged, base)
    assert b.manifest["ops"] == [] and b.dropped == ["pipe"]


def test_review_diff_is_rendered_from_the_bundle(tmp_path):
    real, staged, base = _staged(tmp_path, BASE, _edits)
    b = _build(tmp_path, real, staged, base)
    text = bundle.render_diff(b.dir, b.manifest)
    assert "-m\n+m2\n" in text and "new run.sh (mode 100755)" in text and "<binary, 3 bytes" in text
    assert "symlink -> mod.txt" in text and "deleted del.txt" in text


def _f(mode="100644"):
    return {"type": "file", "mode": mode, "sha256": "0" * 64, "size": 1}


@pytest.mark.parametrize("path,before,after,flag", [
    (".envrc", None, _f(), "read or run by tools"),
    ("sub/.envrc", _f(), _f(), "read or run by tools"),
    (".github/workflows/ci.yml", None, _f(), "read or run by tools"),
    (".vscode/tasks.json", None, _f(), "read or run by tools"),
    (".gitattributes", None, _f(), "read or run by tools"),
    ("build.sh", _f(), _f("100755"), "becomes executable"),
    ("new.sh", None, _f("100755"), "becomes executable"),
    ("link", None, {"type": "symlink", "target": "/home/someone/.ssh/id_ed25519"}, "outside the repository"),
    ("a/link", None, {"type": "symlink", "target": "../../x"}, "outside the repository"),
])
def test_review_flags_changes_that_act_on_the_host(path, before, after, flag):
    flagged = bundle.risks({"ops": [{"op": "add" if before is None else "modify", "path": path,
                                     "before": before, "after": after}]})
    assert len(flagged) == 1 and flag in flagged[0] and flagged[0].startswith(path)


@pytest.mark.parametrize("path,before,after", [
    ("src/app.py", None, _f()),
    ("run.sh", _f("100755"), _f("100755")),            # already executable
    ("a/link", None, {"type": "symlink", "target": "../b"}),
    (".envrc", _f(), None),                             # deleting is not a risk
])
def test_ordinary_changes_are_not_flagged(path, before, after):
    assert bundle.risks({"ops": [{"op": "x", "path": path, "before": before, "after": after}]}) == []


def test_flagged_changes_are_shown_at_the_end_of_the_diff(tmp_path):
    real, staged, base = _staged(tmp_path, {"a.txt": "a\n"}, lambda s: (s / ".envrc").write_text("export X=1\n"))
    b = _build(tmp_path, real, staged, base)
    diff = bundle.render_diff(b.dir, b.manifest)
    assert diff.rstrip().endswith("! .envrc: read or run by tools on your machine")


def test_escape_sequences_in_names_and_content_are_shown_not_sent_to_the_terminal(tmp_path):
    def edit(s):
        (s / "f\x1b[31mRED").write_text("x\n")
        (s / "notes.txt").write_bytes(b"hello\x1b[2K\x1b[1A\rhidden\nFAKE\n")
    real, staged, base = _staged(tmp_path, {"a.txt": "a\n"}, edit)
    b = _build(tmp_path, real, staged, base)
    diff = bundle.render_diff(b.dir, b.manifest)
    assert "\x1b" not in diff and "\r" not in diff
    assert "+++ b/f\\x1b[31mRED" in diff
    assert "+hello\\x1b[2K\\x1b[1A\\x0dhidden\n" in diff


def test_git_metadata_at_any_depth_is_never_part_of_a_change_set(tmp_path):
    def edit(s):
        (s / "sub" / ".git").mkdir(parents=True)
        (s / "sub" / ".git" / "config").write_text("[core]\n\tfsmonitor = touch /tmp/pwned\n")
        (s / "d").mkdir()
        (s / "d" / ".git").write_text("gitdir: ../../evil\n")
        (s / "ok.txt").write_text("fine\n")
    real, staged, base = _staged(tmp_path, {"a.txt": "a\n"}, edit)
    b = _build(tmp_path, real, staged, base)
    assert [o["path"] for o in b.manifest["ops"]] == ["ok.txt"]
    assert sorted(b.dropped) == ["d/.git", "sub/.git/config"]
    assert bundle.drop_reason("sub/.git/config") == "Git metadata is never applied"


@pytest.mark.parametrize("path", ["sub/.git/config", "d/.git", ".git/hooks/pre-commit", "a/.git/b/c"])
def test_a_forged_bundle_cannot_write_git_metadata(tmp_path, path):
    with pytest.raises(bundle.BundleError, match="Git metadata"):
        bundle.check_path(path)


def test_a_bare_repository_shape_is_flagged():
    ops = [{"op": "create", "path": p, "after": _f()} for p in ("vendor/bare/HEAD", "vendor/bare/config")]
    assert any("vendor/bare/: looks like a Git repository" in r for r in bundle.risks({"ops": ops}))
    assert bundle.risks({"ops": [{"op": "create", "path": "docs/HEAD", "after": _f()}]}) == []
