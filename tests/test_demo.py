"""The demo in examples/ stays a valid demo: the setup works, the bug fails the tests, the intended fix passes."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

DEMO = Path(__file__).resolve().parent.parent / "examples" / "demo"


def _pytest(repo: Path) -> int:
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], cwd=repo,
                          capture_output=True).returncode


def test_demo_fails_until_fixed(tmp_path):
    repo = tmp_path / "demo"
    out = subprocess.run(["sh", str(DEMO / "setup.sh"), str(repo)], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert (repo / ".git").is_dir() and (repo / "requirements-dev.txt").read_text().split() == ["pytest", "./tools/devhelpers"]
    assert _pytest(repo) != 0
    slug = repo / "slug.py"
    slug.write_text(slug.read_text().replace('"_".join(words)', '"-".join(w.lower() for w in words)'))
    assert _pytest(repo) == 0
