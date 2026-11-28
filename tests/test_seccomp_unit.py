"""The seccomp profile (libseccomp) checked against the real kernel.

No sandbox needed: each check loads a filter in a forked child and observes
what the kernel returns.
"""

import os
import struct

import pytest

from shellguard.sandbox import seccomp


def _under_filter(profile: str, probe) -> int:
    """Fork, load the profile's filter, run probe(); return the child's exit code."""
    pid = os.fork()
    if pid == 0:
        try:
            seccomp.build_filter(profile).load()
            os._exit(probe())
        except BaseException:
            os._exit(99)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status)


def _errno_of(fn) -> int:
    try:
        fn()
        return 0
    except OSError as e:
        return e.errno


def test_exported_bpf_checks_architecture_and_rejects_x32():
    prog = seccomp.export_bpf("sandbox")
    ks = [struct.unpack("=HBBI", prog[i:i + 8])[3] for i in range(0, len(prog), 8)]
    assert 0xC000003E in ks, "AUDIT_ARCH_X86_64 check missing"
    assert 0x40000000 in ks, "x32 syscall-bit check missing"


def test_signals_are_allowed():
    """The sandbox's PID namespace confines signals to its own processes, so the profile does not block them."""
    assert _under_filter("sandbox", lambda: 1 if _errno_of(lambda: os.kill(os.getppid(), 0)) else 0) == 0


@pytest.mark.parametrize("call", [lambda: os.unshare(os.CLONE_NEWUSER), lambda: os.unshare(os.CLONE_NEWNET),
                                  lambda: os.setns(0, 0)])
def test_namespaces_are_refused(call):
    assert _under_filter("sandbox", lambda: 1 if _errno_of(call) == 1 else 0) == 1


def test_one_profile():
    assert set(seccomp.PROFILES) == {"sandbox"}


def test_ordinary_syscalls_still_work():
    def probe():
        os.getpid()
        r, w = os.pipe()
        os.write(w, b"x")
        return 0 if os.read(r, 1) == b"x" else 1
    assert _under_filter("sandbox", probe) == 0


def test_every_denied_syscall_name_is_known_to_libseccomp():
    for name in seccomp.PROFILES["sandbox"]:
        assert seccomp.resolve(name) >= 0, name
