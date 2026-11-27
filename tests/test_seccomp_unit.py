"""Pure unit tests of the BPF builder (no sandbox needed)."""

import struct

from shellguard.sandbox import seccomp


def _decode(prog: bytes):
    return [struct.unpack("=HBBI", prog[i:i + 8]) for i in range(0, len(prog), 8)]


def test_filter_checks_architecture_first():
    ins = _decode(seccomp.build("agent"))
    assert ins[0] == (seccomp.BPF_LD_W_ABS, 0, 0, seccomp.OFF_ARCH)
    assert ins[1][0] == seccomp.BPF_JEQ_K and ins[1][3] == seccomp.AUDIT_ARCH_X86_64
    assert ins[2] == (seccomp.BPF_RET_K, 0, 0, seccomp.SECCOMP_RET_KILL_PROCESS)


def test_filter_rejects_x32_abi():
    ins = _decode(seccomp.build("agent"))
    assert (seccomp.BPF_JGE_K, 0, 1, seccomp.X32_SYSCALL_BIT) in ins


def test_agent_profile_denies_signals_service_profile_does_not():
    def denied(profile):
        ins = _decode(seccomp.build(profile))
        return {k for code, jt, jf, k in ins if code == seccomp.BPF_JEQ_K and jf == 1 and jt == 0}

    kill = seccomp.NR["kill"]
    assert kill in denied("agent")
    assert kill not in denied("service")
    for name in ("mount", "unshare", "setns", "ptrace", "bpf"):
        assert seccomp.NR[name] in denied("service") and seccomp.NR[name] in denied("agent")


def test_last_instruction_allows():
    ins = _decode(seccomp.build("service"))
    assert ins[-1] == (seccomp.BPF_RET_K, 0, 0, seccomp.SECCOMP_RET_ALLOW)


def test_jump_targets_stay_in_bounds():
    for profile in seccomp.PROFILES:
        ins = _decode(seccomp.build(profile))
        for i, (code, jt, jf, _k) in enumerate(ins):
            if code & 0x07 == 0x05:  # BPF_JMP class
                assert i + 1 + jt < len(ins) and i + 1 + jf < len(ins)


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
