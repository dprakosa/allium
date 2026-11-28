"""Seccomp filters, built with libseccomp (the library Docker, Podman and systemd use).

We use ``pyseccomp``, a ctypes binding whose API matches libseccomp's official
Python bindings, against the system's ``libseccomp.so.2``. libseccomp does
the error-prone parts: architecture checks, rejecting the x32 syscall ABI,
and resolving syscall names to numbers.

Two profiles:

* ``service``: exported as raw BPF for ``bwrap --seccomp`` and applied to the
  target environment's init and nginx. It blocks kernel attack surface a web
  server never needs: mount, namespaces, ptrace, bpf, keyrings, modules and
  io_uring.
* ``agent``: loaded by ``launch.py`` for every command the agent runs. It is
  everything in ``service`` **plus** every signal-sending syscall, so the agent
  can *see* nginx (``ps``) but cannot kill or reload it. Service control is
  privileged and only the broker does it.

``clone`` is refused (EPERM) when any ``CLONE_NEW*`` flag is set. ``clone3``
gets ENOSYS because seccomp cannot inspect its flags; libc then falls back to
``clone``.
"""

from __future__ import annotations

import errno
import tempfile

import pyseccomp as sc

CLONE_NS_FLAGS = (
    0x00020000,  # CLONE_NEWNS
    0x02000000,  # CLONE_NEWCGROUP
    0x04000000,  # CLONE_NEWUTS
    0x08000000,  # CLONE_NEWIPC
    0x10000000,  # CLONE_NEWUSER
    0x20000000,  # CLONE_NEWPID
    0x40000000,  # CLONE_NEWNET
    0x00000080,  # CLONE_NEWTIME
)

COMMON_DENY = (
    "ptrace", "process_vm_readv", "process_vm_writev",
    "mount", "umount2", "mount_setattr", "open_tree", "move_mount",
    "fsopen", "fsconfig", "fsmount", "fspick", "pivot_root", "chroot",
    "unshare", "setns",
    "bpf", "keyctl", "add_key", "request_key", "perf_event_open", "userfaultfd",
    "io_uring_setup", "io_uring_enter", "io_uring_register",
    "kexec_load", "kexec_file_load", "init_module", "finit_module",
    "delete_module", "reboot", "swapon", "swapoff", "acct",
)
SIGNAL_DENY = ("kill", "tkill", "tgkill", "pidfd_send_signal")

PROFILES = {
    "sandbox": COMMON_DENY,              # the workspace sandbox: its one profile (signals stay inside its PID ns)
    "service": COMMON_DENY,              # legacy v0.1 nginx machine
    "agent": COMMON_DENY + SIGNAL_DENY,  # legacy v0.1 agent commands
}


def build_filter(profile: str) -> sc.SyscallFilter:
    """A libseccomp filter for a profile. Unknown syscall names raise; nothing is silently skipped."""
    f = sc.SyscallFilter(defaction=sc.ALLOW)
    for name in PROFILES[profile]:
        f.add_rule(sc.ERRNO(errno.EPERM), name)
    for flag in CLONE_NS_FLAGS:
        f.add_rule(sc.ERRNO(errno.EPERM), "clone", sc.Arg(0, sc.MASKED_EQ, flag, flag))
    f.add_rule(sc.ERRNO(errno.ENOSYS), "clone3")
    return f


def export_bpf(profile: str) -> bytes:
    """Raw ``struct sock_filter[]`` bytes, for ``bwrap --seccomp FD``."""
    with tempfile.TemporaryFile() as t:  # libseccomp writes to a real file descriptor
        build_filter(profile).export_bpf(t)
        t.seek(0)
        return t.read()


def denied_syscalls(profile: str) -> tuple[str, ...]:
    return PROFILES[profile]


def resolve(name: str) -> int:
    """Native syscall number (via libseccomp), e.g. for tests."""
    return sc.resolve_syscall(sc.Arch.NATIVE, name)


