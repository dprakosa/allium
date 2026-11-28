import os
import secrets
from pathlib import Path

import pytest

from shellguard.sandbox import rootfs


@pytest.fixture(scope="session")
def sandbox_ready():
    """Sandbox tests fail loudly (not skip) if prerequisites are missing:
    a silently skipped security test reads as a passing one."""
    try:
        rootfs.require_built()
    except Exception as e:  # pragma: no cover
        pytest.fail(f"sandbox prerequisites missing: {e}. Run `shellguard doctor` and `shellguard setup`.")
    return True


@pytest.fixture(scope="session")
def canary():
    """A secret that exists on the host (file in $HOME + env vars of this
    process) and must be unreachable from inside the sandbox."""
    token = "SGCANARY" + secrets.token_hex(16)
    path = Path.home() / f".shellguard-canary-{secrets.token_hex(4)}"
    path.write_text(f"{token}\n")
    path.chmod(0o600)
    os.environ["SHELLGUARD_CANARY"] = token
    old_key = os.environ.get("OPENONION_API_KEY")
    os.environ["OPENONION_API_KEY"] = token  # a credential-shaped variable the agent process would hold
    yield {"token": token, "path": path}
    path.unlink(missing_ok=True)
    os.environ.pop("SHELLGUARD_CANARY", None)
    if old_key is None:
        os.environ.pop("OPENONION_API_KEY", None)
    else:
        os.environ["OPENONION_API_KEY"] = old_key


@pytest.fixture(scope="module")
def env(sandbox_ready, canary):
    """One baseline environment shared by a test module (created after the canary exists)."""
    from shellguard.sandbox.env import Environment

    e = Environment.create("baseline")
    yield e
    e.teardown()


def nginx_master_pid(env) -> str:
    r = env.exec("cat /run/nginx/nginx.pid")
    assert r.exit_code == 0, r.stderr
    return r.stdout.strip()


# ------------------------------------------------------------------ staged workspace (v0.2)
GIT_ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "LANG": "C.UTF-8",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}


def git(ws: Path, *args: str) -> str:
    import subprocess
    return subprocess.run(["git", *args], cwd=ws, env=GIT_ENV, check=True, capture_output=True, text=True).stdout


def make_repo(root: Path, files: dict[str, str] | None = None, gitignore: str = "", commit: bool = True) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    git(root, "init", "-q")
    for rel, text in (files or {}).items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    if gitignore:
        (root / ".gitignore").write_text(gitignore)
    git(root, "add", "-A")
    if commit:
        git(root, "commit", "-qm", "init", "--allow-empty")
    return root


@pytest.fixture()
def state(tmp_path, monkeypatch):
    """Isolated ShellGuard state (sessions, journals) for one test."""
    d = tmp_path / "state"
    monkeypatch.setenv("XDG_STATE_HOME", str(d))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    return d / "shellguard"


@pytest.fixture(scope="session")
def staged_ready():
    """Staged-sandbox tests fail loudly (not skip) if prerequisites are missing."""
    from shellguard.sandbox import prereq
    for check in (prereq.check_bwrap_overlay(), prereq.check_systemd_user(), prereq.check_cgroup_delegation()):
        if not check["ok"]:  # pragma: no cover
            pytest.fail(f"staged sandbox prerequisite missing: {check['check']}: {check['detail']}")
    return True
