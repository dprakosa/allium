"""Seccomp profiles (libseccomp) checked against the real kernel, plus the tracer's filtering.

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
    prog = seccomp.export_bpf("agent")
    ks = [struct.unpack("=HBBI", prog[i:i + 8])[3] for i in range(0, len(prog), 8)]
    assert 0xC000003E in ks, "AUDIT_ARCH_X86_64 check missing"
    assert 0x40000000 in ks, "x32 syscall-bit check missing"


@pytest.mark.parametrize("profile,expected", [("agent", 1), ("service", 0)])
def test_signals_refused_only_for_the_agent(profile, expected):
    # signal 0 to our own parent: allowed by DAC, so only seccomp can refuse it
    code = _under_filter(profile, lambda: 1 if _errno_of(lambda: os.kill(os.getppid(), 0)) == 1 else 0)
    assert code == expected


@pytest.mark.parametrize("profile", ["agent", "service"])
def test_namespaces_refused_for_both(profile):
    code = _under_filter(profile, lambda: 1 if _errno_of(lambda: os.unshare(os.CLONE_NEWUSER)) == 1 else 0)
    assert code == 1


def test_ordinary_syscalls_still_work():
    def probe():
        os.getpid()
        r, w = os.pipe()
        os.write(w, b"x")
        return 0 if os.read(r, 1) == b"x" else 1
    assert _under_filter("agent", probe) == 0


def test_every_denied_syscall_name_is_known_to_libseccomp():
    for name in seccomp.PROFILES["agent"]:
        assert seccomp.resolve(name) >= 0, name


def test_tracer_reports_only_errors_the_sandbox_produces():
    """EACCES from ordinary permissions and EPERM from unfiltered syscalls are not sandbox denials."""
    import io

    from shellguard.sandbox.denials import SyscallObserver

    stream = io.BytesIO(b"".join([
        b"launcher 100\n",
        b"100 close(999) = -1 EBADF (Bad file descriptor)\n",
        b"101 openat(AT_FDCWD, 0x55, O_RDONLY) = -1 EACCES (Permission denied)\n",   # find / walking
        b"101 setpriority(0, 0, -5) = -1 EPERM (Operation not permitted)\n",       # not filtered by seccomp
        b"102 kill(6, SIGHUP) = -1 EPERM (Operation not permitted)\n",             # seccomp wall
        b"102 openat(AT_FDCWD, 0x56, O_WRONLY) = -1 EROFS (Read-only file system)\n",  # read-only mount
        b"102 unshare(CLONE_NEWNET) = -1 EPERM (Operation not permitted)\n",       # seccomp wall
    ]))
    obs = SyscallObserver(stream)
    obs.run()
    facts = {(f["control"], f["evidence"].split(":")[0]) for f in obs.facts()}
    assert obs.ready
    assert facts == {("processes", "kill"), ("filesystem", "openat"), ("unknown", "unshare")}
