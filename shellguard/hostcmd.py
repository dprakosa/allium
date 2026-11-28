"""Every helper process ShellGuard starts on the host goes through here.

ShellGuard's helpers (``systemctl``, ``systemd-run``, ``bwrap``, the namespace launcher, ``tar``) must not be steered
by the operator's shell environment: an inherited ``LD_PRELOAD``, ``GIT_CONFIG_*`` or ``PYTHONPATH`` would run code in
them, and bwrap's PID 1 environment is readable from inside the sandbox. So each helper starts with a *constructed*
environment: a fixed ``PATH`` and locale, plus only what ``systemd-run``/``systemctl`` need to reach the user manager.

``tests/test_hostcmd.py`` fails if any module calls ``subprocess`` directly. The one deliberate exception is the CLI
re-spawning ShellGuard itself (``shellguard serve``), which is the controller and needs the operator's credentials.
"""

from __future__ import annotations

import os
import subprocess

PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_PASS = ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")   # needed to talk to the systemd user manager


def host_env() -> dict[str, str]:
    env = {"PATH": PATH, "LANG": "C.UTF-8"}
    for k in _PASS:
        if k in os.environ:
            env[k] = os.environ[k]
    return env


def run(argv: list[str], **kwargs) -> subprocess.CompletedProcess:
    if "env" in kwargs:
        raise TypeError("hostcmd.run constructs the environment itself")
    kwargs.setdefault("capture_output", True)
    kwargs.setdefault("text", True)
    return subprocess.run(argv, env=host_env(), **kwargs)


def popen(argv: list[str], **kwargs) -> subprocess.Popen:
    if "env" in kwargs:
        raise TypeError("hostcmd.popen constructs the environment itself")
    return subprocess.Popen(argv, env=host_env(), **kwargs)
