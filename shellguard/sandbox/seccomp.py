"""Seccomp-BPF filters built from first principles (no libseccomp).

Two profiles:

* ``service`` — applied (via ``bwrap --seccomp``) to the target environment's
  init and nginx. Blocks kernel attack surface a web server never needs:
  mount/namespace/ptrace/bpf/keyring/module/io_uring syscalls.
* ``agent``   — applied by ``launch.py`` to every command the agent runs.
  Everything in ``service`` **plus** all signal-sending syscalls, so the agent
  can *see* nginx (``ps``) but cannot kill or reload it: service control is a
  privileged operation that only the broker performs.

Layout of each filter (classic BPF over ``struct seccomp_data``)::

    ld  arch            ; offset 4
    jeq AUDIT_ARCH_X86_64 ? next : KILL_PROCESS
    ld  nr              ; offset 0
    jge 0x40000000 ? KILL_PROCESS : next   ; refuse the x32 ABI alias table
    jeq clone3 ? ERRNO(ENOSYS)              ; flags live in memory: force libc fallback to clone
    jeq clone  ? (check flags) : next
    jeq <denied nr> ? ERRNO(EPERM) : next   ; one pair per denied syscall
    ret ALLOW

Only x86_64 is supported; on any other architecture ``build()`` raises, so we
never silently run without a filter.
"""

from __future__ import annotations

import errno
import platform
import struct

# --- BPF opcodes -----------------------------------------------------------
BPF_LD_W_ABS = 0x20     # BPF_LD | BPF_W | BPF_ABS
BPF_JEQ_K = 0x15        # BPF_JMP | BPF_JEQ | BPF_K
BPF_JGE_K = 0x35        # BPF_JMP | BPF_JGE | BPF_K
BPF_JSET_K = 0x45       # BPF_JMP | BPF_JSET | BPF_K
BPF_RET_K = 0x06        # BPF_RET | BPF_K

SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_ALLOW = 0x7FFF0000

AUDIT_ARCH_X86_64 = 0xC000003E
X32_SYSCALL_BIT = 0x40000000

OFF_NR = 0
OFF_ARCH = 4
OFF_ARG0_LO = 16

# x86_64 syscall numbers (from asm/unistd_64.h)
NR = {
    "kill": 62, "tkill": 200, "tgkill": 234, "pidfd_send_signal": 424,
    "ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311,
    "mount": 165, "umount2": 166, "mount_setattr": 442, "open_tree": 428,
    "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432,
    "fspick": 433, "pivot_root": 155, "chroot": 161,
    "unshare": 272, "setns": 308,
    "bpf": 321, "keyctl": 250, "add_key": 248, "request_key": 249,
    "perf_event_open": 298, "userfaultfd": 323,
    "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
    "kexec_load": 246, "kexec_file_load": 320, "init_module": 175,
    "finit_module": 313, "delete_module": 176, "reboot": 169,
    "swapon": 167, "swapoff": 168, "acct": 163,
    "clone": 56, "clone3": 435,
}

CLONE_NS_FLAGS = (
    0x00020000  # CLONE_NEWNS
    | 0x02000000  # CLONE_NEWCGROUP
    | 0x04000000  # CLONE_NEWUTS
    | 0x08000000  # CLONE_NEWIPC
    | 0x10000000  # CLONE_NEWUSER
    | 0x20000000  # CLONE_NEWPID
    | 0x40000000  # CLONE_NEWNET
    | 0x00000080  # CLONE_NEWTIME
)

# Denied for everything inside the sandbox.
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
    "service": COMMON_DENY,
    "agent": COMMON_DENY + SIGNAL_DENY,
}


def _ins(code: int, jt: int, jf: int, k: int) -> bytes:
    return struct.pack("=HBBI", code, jt, jf, k & 0xFFFFFFFF)


def build(profile: str) -> bytes:
    """Return the raw ``struct sock_filter[]`` bytes for a profile."""
    if platform.machine() != "x86_64":
        raise RuntimeError(
            f"seccomp filter only defined for x86_64, not {platform.machine()}; refusing to run unfiltered"
        )
    deny = PROFILES[profile]
    eperm = SECCOMP_RET_ERRNO | errno.EPERM
    enosys = SECCOMP_RET_ERRNO | errno.ENOSYS
    prog = [
        _ins(BPF_LD_W_ABS, 0, 0, OFF_ARCH),
        _ins(BPF_JEQ_K, 1, 0, AUDIT_ARCH_X86_64),
        _ins(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS),
        _ins(BPF_LD_W_ABS, 0, 0, OFF_NR),
        _ins(BPF_JGE_K, 0, 1, X32_SYSCALL_BIT),
        _ins(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS),
        # clone3: its flags are in a user-memory struct seccomp cannot read.
        _ins(BPF_JEQ_K, 0, 1, NR["clone3"]),
        _ins(BPF_RET_K, 0, 0, enosys),
        # clone: refuse any namespace-creating flag.
        _ins(BPF_JEQ_K, 0, 4, NR["clone"]),
        _ins(BPF_LD_W_ABS, 0, 0, OFF_ARG0_LO),
        _ins(BPF_JSET_K, 0, 1, CLONE_NS_FLAGS),
        _ins(BPF_RET_K, 0, 0, eperm),
        _ins(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    ]
    for name in deny:
        prog.append(_ins(BPF_JEQ_K, 0, 1, NR[name]))
        prog.append(_ins(BPF_RET_K, 0, 0, eperm))
    prog.append(_ins(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW))
    return b"".join(prog)


def denied_syscalls(profile: str) -> tuple[str, ...]:
    return PROFILES[profile]
