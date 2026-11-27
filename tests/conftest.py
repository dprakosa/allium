import os
import secrets
from pathlib import Path

import pytest

from shellguard import config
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
