"""Build the base root filesystem for the target environment (one-time setup).

1. Download the pinned Alpine minirootfs and verify its sha256.
2. Extract it with the system `tar` (preserves symlinks/permissions).
3. Run `apk add --no-scripts nginx curl` *inside bubblewrap* (uid 0 in a
   user namespace, host network shared). Maintainer scripts are skipped:
   on Ubuntu the `unpriv_bwrap` AppArmor profile denies every capability to
   bwrap's children, so they cannot run, and ShellGuard needs none of what
   they do (nginx user, /run/nginx, default vhost). This is the only step in ShellGuard that has network
   access, and it touches nothing outside the cache directory.
4. Record the installed package versions in a manifest (Alpine stable keeps
   only the latest build of each package, so exact pins are not possible;
   the manifest makes runs auditable instead).
5. Atomically rename into place.

At run time the base rootfs is bind-mounted read-only; it is never modified.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path

from .. import config
from ..errors import SandboxUnavailable
from .systemd import require

MANIFEST = ".shellguard-manifest.json"
# Mount points the environment binds over. The base rootfs is mounted
# read-only at run time, so they must exist in the image.
MOUNTPOINTS = ("srv/www", "sg", "var/lib/nginx", "var/log", "etc/nginx", "etc/nginx.staged", "run", "tmp")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(dest: Path, log=print) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and _sha256(dest) == config.ALPINE_SHA256:
        log(f"tarball already present and verified: {dest}")
        return dest
    log(f"downloading {config.ALPINE_URL}")
    tmp = dest.with_suffix(".part")
    req = urllib.request.Request(config.ALPINE_URL, headers={"User-Agent": "shellguard-setup"})
    with urllib.request.urlopen(req, timeout=60) as r, open(tmp, "wb") as f:
        shutil.copyfileobj(r, f)
    got = _sha256(tmp)
    if got != config.ALPINE_SHA256:
        tmp.unlink(missing_ok=True)
        raise SandboxUnavailable(
            f"sha256 mismatch for {config.ALPINE_TARBALL}: expected {config.ALPINE_SHA256}, got {got}",
            "check your network/proxy; do not bypass the checksum",
        )
    tmp.rename(dest)
    log("sha256 verified")
    return dest


def _bwrap_setup_argv(root: Path, *cmd: str) -> list[str]:
    resolv = Path("/etc/resolv.conf").resolve()
    return [
        require("bwrap", "sudo apt install bubblewrap"),
        "--unshare-all", "--share-net", "--die-with-parent", "--new-session",
        "--uid", "0", "--gid", "0",
        "--clearenv", "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin",
        "--bind", str(root), "/",
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", str(resolv), "/etc/resolv.conf",
        *cmd,
    ]


def build(force: bool = False, log=print) -> Path:
    target = config.base_rootfs()
    if target.exists() and (target / MANIFEST).exists() and not force:
        missing = [mp for mp in MOUNTPOINTS if not (target / mp).is_dir()]
        for mp in missing:
            (target / mp).mkdir(parents=True)
        log(f"base rootfs already built: {target}" + (f" (added mount points: {', '.join(missing)})" if missing else ""))
        return target
    require("tar", "install GNU tar")
    tarball = download(config.cache_dir() / config.ALPINE_TARBALL, log=log)
    work = target.with_name(target.name + ".build")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    log(f"extracting into {work}")
    subprocess.run(["tar", "-xzf", str(tarball), "-C", str(work), "--no-same-owner"], check=True)
    log(f"installing {' '.join(config.ROOTFS_PACKAGES)} with apk (network enabled for this step only)")
    r = subprocess.run(
        _bwrap_setup_argv(work, "/sbin/apk", "add", "--no-cache", "--no-scripts", *config.ROOTFS_PACKAGES),
        capture_output=True, text=True,
    )
    log(r.stdout.strip())
    if r.returncode != 0:
        raise SandboxUnavailable(f"apk add failed (exit {r.returncode}):\n{r.stderr.strip()}",
                                 "check network access and retry `shellguard setup --force`")
    versions = subprocess.run(
        _bwrap_setup_argv(work, "/sbin/apk", "info", "-v"), capture_output=True, text=True, check=True
    ).stdout.split()
    for binary in ("usr/sbin/nginx", "usr/bin/curl", "bin/busybox", "bin/ps", "bin/sed", "bin/grep"):
        if not (work / binary).exists():
            raise SandboxUnavailable(f"rootfs is missing /{binary} after install", "run `shellguard setup --force`")
    for mp in MOUNTPOINTS:
        (work / mp).mkdir(parents=True, exist_ok=True)
    manifest = {
        "alpine": config.ALPINE_VERSION,
        "tarball_sha256": config.ALPINE_SHA256,
        "packages": sorted(versions),
        "apk_scripts": "skipped (--no-scripts): Ubuntu's unpriv_bwrap AppArmor profile denies all "
                       "capabilities to bwrap children, so maintainer scripts cannot run. They only "
                       "create the nginx user, /run/nginx and a default vhost, none of which ShellGuard uses.",
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    (work / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n")
    if target.exists():
        shutil.rmtree(target)
    os.rename(work, target)
    log(f"base rootfs ready: {target}")
    return target


def require_built() -> Path:
    target = config.base_rootfs()
    if not (target / MANIFEST).exists():
        raise SandboxUnavailable(f"base rootfs not found at {target}", "run `shellguard setup`")
    missing = [mp for mp in MOUNTPOINTS if not (target / mp).is_dir()]
    if missing:
        raise SandboxUnavailable(f"base rootfs is missing mount points {missing}", "run `shellguard setup`")
    return target


def manifest() -> dict:
    return json.loads((require_built() / MANIFEST).read_text())
