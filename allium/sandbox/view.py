"""The sandbox's view of the host: what exists inside, and the environment commands start with.

Principle: anything readable inside the sandbox can reach the model, so the view is an allowlist.

* host ``/usr`` (and the merged-/usr symlinks), read-only: package-managed, normally not secret;
* a curated ``/etc`` plus synthesised ``passwd``/``group``/``hosts``; no ``resolv.conf`` (no DNS inside);
* an empty tmpfs ``$HOME``: ``~/.ssh``, ``~/.aws``, ``~/.config/gh``, ``~/.co`` are absent, not denied;
* tmpfs ``/tmp``; the sandbox's own ``/proc`` and ``/dev``; nothing from ``/run``, ``/var``, ``/opt``, ``/home/*``;
* the workspace at its real path as a staged overlay (writes land in the session's upper directory);
* ``ro`` paths the operator chose (toolchains), canonicalised and refused if they hold sockets, FIFOs or devices,
  because a read-only mount does not stop ``connect()`` on a socket or writes to a FIFO.

The command environment is constructed from scratch (``sandbox_env``); nothing is inherited from the operator.
"""

from __future__ import annotations

import os
import pwd
import stat
from pathlib import Path

from ..errors import AlliumError

ETC_ALLOW = (
    "ssl/certs", "ssl/openssl.cnf", "ca-certificates", "ca-certificates.conf",
    "ld.so.cache", "ld.so.conf", "ld.so.conf.d", "alternatives",
    "nsswitch.conf", "localtime", "os-release", "mime.types",
    "python3", "python3.11", "python3.12", "python3.13", "python3.14",
    "gitconfig", "bash.bashrc", "profile", "inputrc", "manpath.config", "gai.conf", "protocols", "services",
)
BASE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
SCAN_LIMIT = 200_000


class Refused(AlliumError):
    pass


def home() -> Path:
    return Path(pwd.getpwuid(os.getuid()).pw_dir)


def secret_dirs() -> list[Path]:
    """Never shared with a sandbox, nor part of a workspace: credentials, and Allium's own configuration, state
    (journals, staged trees) and host identity key, wherever XDG_* puts them."""
    from .. import config

    h = home()
    return [*(h / d for d in (".ssh", ".aws", ".gnupg", ".co", ".config/gh", ".config/gcloud", ".docker", ".kube",
                              ".netrc", ".password-store", ".local/share/keyrings", ".config/allium",
                              ".local/state/allium", ".local/share/allium")),
            config.config_file().parent, config.state_dir(), config.data_dir()]


def canonical_ro(path: str | Path) -> tuple[Path, Path]:
    """(as requested, resolved) for a read-only share, or Refused."""
    requested = Path(path).expanduser()
    try:
        resolved = requested.resolve(strict=True)
    except OSError as e:
        raise Refused(f"--ro {requested}: {e.strerror}") from None
    h = home().resolve()
    if resolved == Path("/") or resolved == h:
        raise Refused(f"--ro {requested} resolves to {resolved}")
    for d in [h, *secret_dirs()]:
        d = d.resolve() if d.exists() else d
        if d.is_relative_to(resolved):
            raise Refused(f"--ro {requested} ({resolved}) contains {d}")
        if d != h and resolved.is_relative_to(d):
            raise Refused(f"--ro {requested} ({resolved}) is inside {d}")
    specials, seen = [], 0
    if resolved.is_dir():
        for root, dirs, files in os.walk(resolved):
            for name in dirs + files:
                seen += 1
                if seen > SCAN_LIMIT:
                    raise Refused(f"--ro {requested}: more than {SCAN_LIMIT} entries, too large to scan for sockets")
                full = os.path.join(root, name)
                try:
                    m = os.lstat(full).st_mode
                except OSError:
                    continue
                if stat.S_ISSOCK(m) or stat.S_ISFIFO(m) or stat.S_ISCHR(m) or stat.S_ISBLK(m):
                    specials.append(full)
    elif not stat.S_ISREG(os.stat(resolved).st_mode):
        specials.append(str(resolved))
    if specials:
        raise Refused(f"--ro {requested} contains sockets, FIFOs or devices, which a read-only mount does not "
                      f"confine: {', '.join(specials[:5])}")
    return requested, resolved


def synth_files(dest: Path) -> dict[str, Path]:
    pw = pwd.getpwuid(os.getuid())
    content = {
        "passwd": f"root:x:0:0:root:/root:/usr/sbin/nologin\n{pw.pw_name}:x:{pw.pw_uid}:{pw.pw_gid}::{home()}:/bin/sh\n",
        "group": f"root:x:0:\n{pw.pw_name}:x:{pw.pw_gid}:\n",
        "hosts": "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n",
    }
    dest.mkdir(parents=True, exist_ok=True)
    out = {}
    for name, text in content.items():
        (dest / name).write_text(text)
        out[name] = dest / name
    return out


def bwrap_options(*, workspace: Path, upper: Path, work: Path, ro: list[Path], synth_dir: Path) -> list[str]:
    a = ["--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
         "--unshare-cgroup", "--unshare-net", "--hostname", "sandbox", "--clearenv",
         "--ro-bind", "/usr", "/usr"]
    for link in ("bin", "sbin", "lib", "lib32", "lib64"):
        p = Path("/") / link
        if p.is_symlink():
            a += ["--symlink", os.readlink(p), f"/{link}"]
        elif p.is_dir():
            a += ["--ro-bind", str(p), f"/{link}"]
    a += ["--dir", "/etc"]
    for entry in ETC_ALLOW:
        src = Path("/etc") / entry
        if src.is_symlink():
            a += ["--symlink", os.readlink(src), str(src)]
        elif src.exists():
            a += ["--ro-bind", str(src), str(src)]
    for name, p in synth_files(synth_dir).items():
        a += ["--ro-bind", str(p), f"/etc/{name}"]
    a += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home", "--dir", str(home())]
    for path in ro:
        req, res = canonical_ro(path)
        a += ["--ro-bind", str(res), str(req)]
    a += ["--overlay-src", str(workspace), "--overlay", str(upper), str(work), str(workspace)]
    return a


def sandbox_env(*, workspace: Path, path_prepend: list[str], extra: dict[str, str]) -> dict[str, str]:
    """The exact environment every sandboxed command starts with."""
    pw = pwd.getpwuid(os.getuid())
    env = {
        "PATH": ":".join([*path_prepend, BASE_PATH]),
        "HOME": str(home()),
        "USER": pw.pw_name,
        "LOGNAME": pw.pw_name,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TERM": "dumb",
        "TMPDIR": "/tmp",
        "PWD": str(workspace),
    }
    env.update(extra)
    return env
