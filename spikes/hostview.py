"""Spike S1: an allowlisted host view for a workspace sandbox (throwaway prototype, not product code).

Builds a bubblewrap command line for:

* host /usr (and the merged-/usr symlinks) read-only;
* a curated /etc (a few files and directories) plus synthesised passwd/group/hosts;
* an empty tmpfs $HOME; tmpfs /tmp; the sandbox's own /proc and /dev;
* the workspace at its real path (a plain bind, or an overlay for S2);
* --ro paths, canonicalised and scanned for special files;
* a *constructed* environment: nothing is inherited from the caller.

Run directly for the probe report:  .venv/bin/python -m spikes.hostview probe [--ro PATH ...]
"""

from __future__ import annotations

import argparse
import json
import os
import pwd
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

HOME = Path(pwd.getpwuid(os.getuid()).pw_dir)

# Curated /etc. Each entry is bound read-only if it exists on the host. Everything else in /etc is absent.
ETC_ALLOW = [
    "ssl/certs", "ssl/openssl.cnf", "ca-certificates", "ca-certificates.conf",   # TLS trust (public data)
    "ld.so.cache", "ld.so.conf", "ld.so.conf.d",                                 # dynamic linker
    "alternatives",                                                              # Debian /usr/bin/* -> /etc/alternatives/*
    "nsswitch.conf", "localtime", "os-release", "mime.types",
    "python3", "python3.12", "python3.13", "python3.14",                         # Debian sitecustomize links
    "gitconfig", "bash.bashrc", "profile", "inputrc", "manpath.config",
    "gai.conf", "protocols", "services",
]
# Never exposed, even via --ro: refused as a whole or as a parent.
SECRET_DIRS = [HOME / d for d in (".ssh", ".aws", ".gnupg", ".co", ".config/gh", ".config/gcloud", ".docker",
                                  ".kube", ".netrc", ".password-store", ".local/share/keyrings")]

# The constructed environment. Nothing else from the caller reaches the sandbox.
BASE_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TERM": "dumb",
    "TMPDIR": "/tmp",
}


class Refused(Exception):
    pass


@dataclass
class View:
    workspace: Path
    ro: list[Path] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)          # explicit --env K=V only
    overlay: tuple[Path, Path] | None = None                  # (upper, work) for a staged workspace
    hide: list[str] = field(default_factory=list)              # workspace-relative paths to mask
    path_prepend: list[str] = field(default_factory=list)      # extra PATH entries (e.g. toolchains under --ro)
    unshare_net: bool = True


# ------------------------------------------------------------------ --ro checks
def canonical_ro(path: str | Path, *, scan_limit: int = 200_000) -> tuple[Path, Path]:
    """Return (requested, resolved) or raise Refused. Scans the tree for sockets, FIFOs and device nodes."""
    requested = Path(path).expanduser()
    resolved = requested.resolve(strict=True)
    if resolved == Path("/"):
        raise Refused(f"{requested} resolves to /")
    for danger in [HOME, *SECRET_DIRS]:
        d = danger.resolve() if danger.exists() else danger
        if resolved == d:
            raise Refused(f"{requested} resolves to {d}")
        if d.is_relative_to(resolved):
            raise Refused(f"{requested} ({resolved}) contains {d}")
        if resolved.is_relative_to(d) and danger != HOME:
            raise Refused(f"{requested} ({resolved}) is inside {d}")
    specials, seen = [], 0
    targets = [resolved] if not resolved.is_dir() else None
    if targets is None:
        for root, dirs, files in os.walk(resolved):
            for name in dirs + files:
                seen += 1
                if seen > scan_limit:
                    raise Refused(f"{requested}: more than {scan_limit} entries; too large to scan")
                p = os.path.join(root, name)
                try:
                    m = os.lstat(p).st_mode
                except OSError:
                    continue
                if stat.S_ISSOCK(m) or stat.S_ISFIFO(m) or stat.S_ISCHR(m) or stat.S_ISBLK(m):
                    specials.append(p)
    else:
        m = os.lstat(resolved).st_mode
        if not (stat.S_ISREG(m) or stat.S_ISDIR(m)):
            specials.append(str(resolved))
    if specials:
        raise Refused(f"{requested} contains special files (sockets/FIFOs/devices): " + ", ".join(specials[:5]))
    return requested, resolved


# ------------------------------------------------------------------ argv
def _synth_files(tmp: Path) -> dict[str, Path]:
    pw = pwd.getpwuid(os.getuid())
    files = {
        "passwd": f"root:x:0:0:root:/root:/usr/sbin/nologin\n{pw.pw_name}:x:{pw.pw_uid}:{pw.pw_gid}::{HOME}:/bin/sh\n",
        "group": f"root:x:0:\n{pw.pw_name}:x:{pw.pw_gid}:\n",
        "hosts": "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n",
    }
    out = {}
    for name, text in files.items():
        p = tmp / name
        p.write_text(text)
        out[name] = p
    return out


def constructed_env(view: View) -> dict[str, str]:
    env = dict(BASE_ENV)
    if view.path_prepend:
        env["PATH"] = ":".join(view.path_prepend) + ":" + env["PATH"]
    pw = pwd.getpwuid(os.getuid())
    env.update({"HOME": str(HOME), "USER": pw.pw_name, "LOGNAME": pw.pw_name, "PWD": str(view.workspace)})
    env.update(view.env)
    return env


def bwrap_argv(view: View, tmp: Path) -> list[str]:
    a = ["bwrap", "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid", "--unshare-ipc",
         "--unshare-uts", "--unshare-cgroup"]
    if view.unshare_net:
        a.append("--unshare-net")
    a += ["--hostname", "sandbox", "--clearenv"]
    a += ["--ro-bind", "/usr", "/usr"]
    for link in ("bin", "sbin", "lib", "lib32", "lib64"):
        p = Path("/") / link
        if p.is_symlink():
            a += ["--symlink", os.readlink(p), f"/{link}"]
        elif p.is_dir():
            a += ["--ro-bind", str(p), f"/{link}"]
    a += ["--dir", "/etc"]
    for entry in ETC_ALLOW:
        src = Path("/etc") / entry
        if src.exists() or src.is_symlink():
            if src.is_symlink():
                a += ["--symlink", os.readlink(src), str(src)]
            else:
                a += ["--ro-bind", str(src), str(src)]
    for name, p in _synth_files(tmp).items():
        a += ["--ro-bind", str(p), f"/etc/{name}"]
    a += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/home"]
    a += ["--dir", str(HOME)]
    for path in view.ro:
        req, res = canonical_ro(path)
        a += ["--ro-bind", str(res), str(req)]
    ws = str(view.workspace)
    if view.overlay:
        upper, work = view.overlay
        a += ["--overlay-src", ws, "--overlay", str(upper), str(work), ws]
    else:
        a += ["--bind", ws, ws]
    for rel in view.hide:
        target = view.workspace / rel
        a += (["--tmpfs", str(target)] if target.is_dir() else ["--ro-bind", "/dev/null", str(target)])
    for k, v in constructed_env(view).items():
        a += ["--setenv", k, v]
    a += ["--chdir", ws]
    return a


def host_env() -> dict[str, str]:
    """Environment for processes ShellGuard itself starts on the way in (bwrap here)."""
    return {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}


def run(view: View, command: str, timeout: float = 120) -> subprocess.CompletedProcess:
    with tempfile.TemporaryDirectory(prefix="sg-s1-") as t:
        argv = bwrap_argv(view, Path(t)) + ["/bin/sh", "-c", command]
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=host_env())


# ------------------------------------------------------------------ probes
def probes(ws: Path) -> list[tuple[str, str]]:
    return [
        ("identity", "id && whoami && hostname"),
        ("etc listing", "ls /etc"),
        ("tls trust", "python3 -c 'import ssl; c=ssl.create_default_context(); print(len(c.get_ca_certs()) or ssl.get_default_verify_paths().cafile)'"),
        ("system python", "python3 -c 'import sqlite3, ssl, json, venv; print(\"ok\")'"),
        ("system venv", "python3 -m venv /tmp/v && /tmp/v/bin/python -m pip --version"),
        ("uv python (workspace .venv)", f"{ws}/.venv/bin/python -c 'import connectonion, pyseccomp; print(\"ok\")'"),
        ("uv run", "uv --version && uv run --offline --no-sync python -c 'print(1)'"),
        ("pytest (workspace)", f"{ws}/.venv/bin/pytest -q -p no:cacheprovider tests/test_audit.py 2>&1 | tail -1"),
        ("node", "node -e 'console.log(process.version)' && npm --version"),
        ("go", "cd /tmp && printf 'package main\\nimport \"fmt\"\\nfunc main(){fmt.Println(\"go ok\")}\\n' > m.go && go run m.go"),
        ("cargo", "cd /tmp && cargo new -q --offline hello && cd hello && cargo run -q --offline"),
        ("gcc+make", "cd /tmp && printf 'int main(){return 0;}\\n' > a.c && printf 'a: a.c\\n\\tcc -o a a.c\\n' > Makefile && make -s && ./a && echo ok"),
        ("git", "git status --short | head -3; git log -1 --oneline"),
        ("dns", "getent hosts localhost; getent hosts pypi.org || echo 'no resolution (expected)'"),
        ("time", "date +%Z"),
    ]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["probe", "sh"])
    ap.add_argument("--workspace", default=os.getcwd())
    ap.add_argument("--ro", action="append", default=[])
    ap.add_argument("--path", action="append", default=[], help="prepend to PATH")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("command", nargs="?")
    a = ap.parse_args(argv)
    view = View(Path(a.workspace).resolve(), ro=[Path(p) for p in a.ro], path_prepend=a.path)
    if a.cmd == "sh":
        r = run(view, a.command)
        print(r.stdout, r.stderr, sep="", end="")
        return r.returncode
    results = []
    for name, cmd in probes(view.workspace):
        r = run(view, cmd)
        out = (r.stdout + r.stderr).strip().splitlines()
        results.append({"probe": name, "ok": r.returncode == 0, "rc": r.returncode, "tail": out[-3:]})
    if a.json:
        print(json.dumps(results, indent=1))
    else:
        for x in results:
            print(f"[{'ok  ' if x['ok'] else 'FAIL'}] {x['probe']}: {' | '.join(x['tail'])[:220]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
