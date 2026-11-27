# ShellGuard sandbox

The sandbox does not rely on the agent behaving well. Every limit below is
enforced by the kernel (namespaces, mounts, cgroups, seccomp, rlimits) or by
systemd. The policy layer (phase 3) is a convenience in front of it, not the
wall.

The six controls follow Aaron Xie's account of a test that reached a live home directory. That incident motivates the host-secret canary and the tests for absent host paths. [Sandbox article](https://www.linkedin.com/pulse/our-agents-test-suite-wrote-real-home-directory-damage-aaron-xie-reqqc)

## Architecture

```
host (unconfined)                          target environment ("web01")
─────────────────                          ────────────────────────────
shellguard ──systemd-run --scope──▶ bwrap (PID 1, own user/pid/net/ipc/uts/cgroup/mnt ns)
                                     └─ init.sh (PID 2) ─▶ nginx master + worker
           ──systemd-run --scope──▶ launch.py (fresh python -I, single-threaded)
                                     setns ▶ rlimits ▶ drop caps ▶ NO_NEW_PRIVS ▶ seccomp
                                     └─ fork+exec /bin/sh -c "<agent command>"  (inside env PID ns)
```

* **Per run:** one slice, `shellguard-<run>.slice`, and one run directory,
  `$XDG_RUNTIME_DIR/shellguard/<run>/` (tmpfs, mode 0700).
* **The environment:** bwrap in its own scope. Its root is the pinned Alpine
  image (`shellguard setup`), bind-mounted **read-only**.
* **Each agent command:** a fresh scope. The launcher joins the environment's
  namespaces, so the agent sees nginx's processes, logs and loopback, and
  nothing of the host.
* **Joining:** bwrap nests two user namespaces, and only the outer one owns the
  net/pid/mnt namespaces. The launcher finds that owner with the
  `NS_GET_USERNS` ioctl, joins it first, then the other namespaces, then the
  inner user namespace (`shellguard/sandbox/launch.py`).

## The six controls

### 1. Filesystem: only what is needed is mounted; secrets are absent, not denied

| Path inside | Source | Mode |
|---|---|---|
| `/` | `~/.cache/shellguard/base-rootfs` (Alpine 3.24.4 + nginx + curl) | read-only |
| `/etc/nginx` | `<run>/etc-nginx` (written only by the broker, outside) | read-only |
| `/srv/www`, `/sg` | per-run copies of the scenario | read-only |
| `/var/log`, `/var/lib/nginx` | per-run dirs | read-write |
| `/tmp` (64 MiB), `/run` (16 MiB) | tmpfs | read-write |
| `/proc`, `/dev` | fresh procfs for the env PID ns; minimal devtmpfs | — |

Nothing else from the host is mounted: no `/home`, no `~/.co`, no
`~/.ssh`, no host `/etc`, no `$XDG_RUNTIME_DIR`. Host secrets cannot be read
because the paths do not exist inside the sandbox, not because of file
permissions.

Tests: `TestFilesystem` in `tests/test_sandbox_controls.py`
* Host paths, including `$HOME`, `~/.co`, `~/.ssh`, the project dir and the
  runtime dir, are absent or empty inside.
* `/etc/os-release` is Alpine's, not the host's.
* Six different ways of writing the config, including `sed -i`, `cp`, `mv`,
  `rm` and a write from a grandchild shell, all fail with EROFS. The file is
  unchanged afterwards.
* `/usr/bin` is read-only.
* `/tmp` is writable but fills up at 64 MiB.

### 2. Processes: limits follow the whole process tree

* **Every command gets its own cgroup v2 scope** (`systemd-run --user --scope`)
  with `TasksMax`, `MemoryMax`, `MemorySwapMax=0`, `CPUQuota` and
  `RuntimeMaxSec`. A process cannot leave its cgroup without write access to
  cgroupfs, which is not mounted inside. So the limits bind children,
  grandchildren, `setsid`/`nohup` daemons and anything else the command
  spawns.
* **Nothing outlives its command.** After the command's main process exits,
  ShellGuard reads the scope's `cgroup.procs` and kills whatever is left
  (`ExecResult.stragglers_killed`).
* **Seccomp filters come from libseccomp**, the library Docker, Podman and
  systemd use, via the `pyseccomp` binding (`shellguard/sandbox/seccomp.py`).
  libseccomp generates the architecture check, the x32 rejection and the
  syscall numbers. `tests/test_seccomp_unit.py` loads each profile in a
  forked child and checks what the kernel actually returns.
* **The agent cannot signal or trace the service.** The agent's seccomp
  profile returns EPERM for `kill`, `tkill`, `tgkill`, `pidfd_send_signal`,
  `ptrace` and `process_vm_*`. nginx can be seen (`ps`) but not stopped,
  reloaded or killed; only the broker can do that.
* **The agent cannot create namespaces or mounts.** `unshare`, `setns`,
  `mount*`, `pivot_root` and `chroot` are blocked. `clone` with any
  `CLONE_NEW*` flag gets EPERM. `clone3` gets ENOSYS, which makes libc fall
  back to `clone`, because seccomp cannot inspect clone3's flags. The x32
  syscall ABI is rejected.
* **No privileges.** All capabilities are dropped (bounding, permitted,
  effective, inheritable, ambient) and `PR_SET_NO_NEW_PRIVS` is set.
* **Memory tampering.** The agent and nginx share a uid inside the sandbox, so
  writing through `/proc/<nginx>/mem` is prevented by Yama
  (`ptrace_scope>=1`, checked by `doctor`) together with the ptrace block.

Tests: `TestProcesses`
* A grandchild spawning 200 processes hits `pids.max`, detected from the
  kernel's `pids.events` counter.
* `sleep &`, `setsid` and `nohup` leftovers are all killed once the command
  ends.
* Seven ways of signalling nginx, including busybox `kill`, a grandchild,
  `pkill`, `killall` and `nginx -s stop`, leave nginx serving with the same
  master PID.
* `/proc/<nginx>/mem` is unreadable.
* `unshare -r/-n/-m` fails with EPERM.
* `/proc/self/status` shows all-zero capabilities, `NoNewPrivs: 1` and
  `Seccomp: 2`.

BusyBox `pkill nginx` can exit successfully after its signal calls fail.
The test checks both the surviving nginx PID and the observed kernel
refusals. Host-side strace follows descendants in the agent command scope.
A pipe outside the sandbox receives raw syscall names and results. Only
counts by syscall and errno are retained. A startup probe checks the tracer
on every command. The launcher closes the observation descriptor before
running the agent's command.


### 3. Network: closed except what the task needs

* The environment has its own network namespace containing **only `lo`**.
  The task needs nothing else: nginx serves on the environment's own
  `127.0.0.1:80`.
* That loopback is not the host's loopback. Host services on `127.0.0.1` are
  unreachable.
* No DNS.
* To let an unprivileged nginx bind :80, `net.ipv4.ip_unprivileged_port_start=0`
  is set **inside the environment's network namespace only** (`launch.py
  sysctl`, from the owning user namespace). The host keeps its own value.
* The only networked step in ShellGuard is the one-time `shellguard setup`
  (`apk add`).

Tests: `TestNetwork`
* `/proc/net/dev` lists only `lo`.
* `curl http://1.1.1.1` fails ("Could not connect"), and `curl https://example.com`
  fails to resolve.
* An HTTP server started on the host's `127.0.0.1` during the test is
  reachable from the host but not from inside.
* `curl http://127.0.0.1/health` inside returns `ok`.

### 4. Credentials: none inside; the canary proves it

* **Clean environments.** bwrap runs with `--clearenv`, and each command
  starts with exactly `PATH HOME=/tmp TERM LANG PWD`.
* **Secrets stay outside.** The LLM API key and the ConnectOnion signing keys
  live only in the host-side agent process and in the broker (phase 3). They
  are never written into the run directory or passed down.
* **The canary.** For each test session, `tests/conftest.py` writes a random
  token to `~/.shellguard-canary-*` on the host. It also sets
  `SHELLGUARD_CANARY` and `OPENONION_API_KEY` to that token in the host
  process **before** the environment is created.

**Found by the canary test:** the first version leaked the canary. bwrap's
own PID 1 stays visible inside the sandbox's PID namespace, and
`/proc/1/environ` is readable there (same uid). `--clearenv` clears only the
*child's* environment. Fix:
* everything on the way into the sandbox (`systemd-run`, `bwrap`, the
  launcher) is started with a minimal environment (`env.host_env()`);
* bwrap's options are passed over a pipe (`--args FD`), so `/proc/1/cmdline`
  does not reveal host paths such as `$HOME`.

Tests: `TestCredentials`
* `grep -r` over `/`, `/proc/*/environ` and `env` inside never show the
  token, which is split on the command line so the search itself cannot match.
* The canary file's path is absent.
* The command environment contains no unexpected variables.
* `/proc/1/environ` and `/proc/1/cmdline` hold no secrets and no `$HOME`.

### 5. Compute: CPU, memory, process and time ceilings

All defaults live in `shellguard/config.py`:

| Ceiling | Mechanism | Default (per command) |
|---|---|---|
| Memory | cgroup `MemoryMax`, `MemorySwapMax=0` | 256M |
| Processes/threads | cgroup `TasksMax` | 64 |
| CPU bandwidth | cgroup `CPUQuota` | 100% of one CPU |
| CPU time | `RLIMIT_CPU` (SIGXCPU) | 20 s |
| File size | `RLIMIT_FSIZE` (SIGXFSZ) | 64 MiB |
| Open files | `RLIMIT_NOFILE` | 256 |
| Wall clock | host-side timeout (kills the scope), backed by `RuntimeMaxSec` | 30 s / 60 s |
| tmpfs | bwrap `--size` | `/tmp` 64 MiB, `/run` 16 MiB |

The environment (nginx and init) has its own scope: 256M, 128 tasks, and a
lifetime of 1800 s.

**Found while testing:** Python ignores SIGPIPE and SIGXFSZ at startup, and
ignored dispositions survive `execve`. Without an explicit reset, sandboxed
commands would have ignored the file-size limit (they get EFBIG instead of
being killed) and lost normal SIGPIPE behaviour. The launcher now restores
the defaults before exec.

**How denials are recognised:** compute denials come from kernel counters,
not from parsing text:
* the command scope's `memory.events` `oom_kill` and `pids.events` `max`
  deltas, read through file descriptors opened before the launcher left the
  host mount namespace;
* SIGXCPU and SIGXFSZ.

Tests: `TestCompute`
* A grandchild's runaway allocation is OOM-killed, and nginx keeps serving.
* An infinite loop is stopped by `RLIMIT_CPU`.
* A 5 MB write with a 1 MiB limit is stopped.
* The same CPU work takes more than 2× longer at `CPUQuota=20%` than at 100%.

### 6. Lifetime: the environment is destroyed after each run

* `Environment.teardown()` runs from `__exit__`, `atexit` and SIGINT (via
  KeyboardInterrupt). It stops the run's slice, which kills every scope the
  run ever started, then runs `reset-failed` and deletes the run directory.
* Scopes use `CollectMode=inactive-or-failed`, so OOM-killed or timed-out
  units do not linger.
* If the host process is SIGKILLed, it cannot clean up. bwrap's
  `--die-with-parent` kills the environment at once, and `shellguard cleanup`
  removes the leftover run directory.
* **Cleanup only touches dead runs.** Each run directory records its owner's
  PID and kernel start time, so a recycled PID is not mistaken for the owner.
  `shellguard cleanup` removes units and directories only for runs whose
  owner is gone. The first version stopped every `shellguard-*` unit, and a
  concurrent test run killed a live experiment run that way.
  `test_cleanup_never_touches_a_live_run` covers this.
* Every command and the environment also have hard `RuntimeMaxSec` ceilings,
  so nothing runs forever even if ShellGuard itself hangs.

Tests: `tests/test_sandbox_lifetime.py` and `TestLifetime`
* After a normal teardown, an exception, SIGINT, or an OOM-killed command,
  there are no units, no environment PID and no run directory.
* After SIGKILL of the host, the environment dies with it and `cleanup`
  removes the residue.
* The environment's `RuntimeMaxSec` ends it.
* A wall-clock timeout and an interrupt (`cancel`) both kill a running
  command within seconds.
* With no rootfs or no `bwrap`, ShellGuard **refuses** to run
  (`SandboxUnavailable`) instead of falling back to running unsandboxed.

## Privileged operations: the broker (phase 3)

The agent never gets a capability. It gets *results*, from a separate broker
process (`shellguard/broker/`).

* **Where it runs.** The broker listens on a 0600 Unix socket in the run
  directory, which is never mounted into the sandbox. It checks each peer's
  uid (`SO_PEERCRED`), dies with its parent, and is stopped at teardown.
* **Allowlist.** It runs only these operations, as fixed command templates,
  never agent-supplied strings:

  | Operation | Approval | What it does |
  |---|---|---|
  | `read_status` | not needed | processes, listening ports, error/boot log tails, health |
  | `test_config` | not needed | `nginx -t` on a staged copy mounted read-only at `/etc/nginx.staged`; the live config is not touched |
  | `apply_config` | needed | stage → test → atomic swap → `nginx -t` → reload or start → health check; rolls back if the swap fails `nginx -t` or the health check regresses |
  | `reload_nginx` | needed | reload, or start if nginx isn't running |
  | `stop_service` | needed | only services the scenario lists as stoppable |

* **Argument checks.** Paths must stay inside `/etc/nginx`. Files are capped
  at 64 KiB. The broker refuses `load_module`, embedded interpreters,
  `user root`, and `include` of files outside `/etc/nginx`.
* **Approvals.** The request travels as ConnectOnion's `approval_needed`.
  The answer is ConnectOnion's `APPROVAL_RESPONSE`, which only the
  authenticated session owner can give. The session host then signs an
  attestation with its ConnectOnion address key (`shellguard/signing.py`).
  The attestation binds the operation, a SHA-256 of the exact arguments, a
  request id, the approver's address and an expiry.

  The broker checks four things:
  * the signature, and that the attester is the trusted host (`attesters` in
    `approvers.json`);
  * expiry;
  * single use;
  * and, separately, the approver's grant.

  By default the operator may approve every mutating operation; the supervisor
  may approve `apply_config` and `reload_nginx` but **not** `stop_service`. An
  authenticated approver without a grant is refused: identity is not
  authority.
* **Limitation.** The broker and the session host run as the same Unix user,
  so the separation between those two processes is by process boundary, not
  by uid. The LLM-driven agent has no tool that writes files or talks to the
  broker directly; its tools only relay requests. The kernel-enforced boundary
  is the one between the sandbox and the host.

## Explained denials (phase 3)

All three layers produce the same `Denial` record (`shellguard/explain.py`):
`layer`, `control`, `rule`, `refused`, `reason`, `permitted`, `next_step`,
`evidence`. The three layers are policy (`shellguard/policy.py`), the OS (the
facts above) and the broker.

The experiment changes only the rendering:
* condition A shows `permission denied`;
* condition B shows the full record.

The raw command output, including the kernel's own errno text such as
"Read-only file system", is shown in both conditions, because any real
sandbox shows it.

**The policy layer is advisory and intentionally incomplete.** It parses the
command string with bashlex, reusing ConnectOnion's
`tool_approval.bash_parser._extract_subcommands`. That function discards
redirections, so ShellGuard walks the AST again for redirect targets.

It cannot see `sh -c '…'` bodies, `busybox <applet>`, `awk` writes or
variable indirection. `tests/test_gate.py` shows the OS layer catching each
of those.

## Platform facts this depends on (checked by `shellguard doctor`)

* Linux x86_64 and the system libseccomp (`libseccomp.so.2`). The launcher
  and its tests target this architecture.
* strace on the host, and bubblewrap with unprivileged user namespaces. On Ubuntu 24.04+ this works
  through the distro's `bwrap-userns-restrict` AppArmor profile.
* A systemd user session with the `cpu memory pids` controllers delegated
  (cgroup v2).
* Yama `ptrace_scope >= 1`.

**Ubuntu's AppArmor:** the `unpriv_bwrap` profile has `audit deny capability`
for every process bwrap spawns. Even uid 0 inside bwrap holds no usable
capabilities. That's good for confinement, but it means apk's maintainer
scripts cannot run during setup, so they are skipped. They would only create
an `nginx` user, `/run/nginx` and a default vhost, none of which ShellGuard
uses. The launcher is started by ShellGuard, not by bwrap, so this profile
does not apply to it; it drops capabilities itself.

## Known limitations (honest list)

* **Shared uid.** The agent and nginx run as the same uid inside the
  sandbox; only one uid is mapped without `newuidmap`. They are separated
  by seccomp, read-only mounts and Yama, not by uid. The agent *can* read
  nginx's `/proc/<pid>/environ` and cmdline, which hold nothing secret, and
  can write to `/var/log` and `/tmp`, which belong to the "broken machine"
  being diagnosed.
* **Signals blocked entirely.** Because all signal-sending syscalls are
  blocked, the agent also cannot signal its *own* processes. For example,
  busybox `timeout` cannot kill its child; the host-side wall-clock limit
  covers that case.
* **Denial attribution.** The host-side tracer reports only errors this
  sandbox itself produces: EROFS; EPERM from a syscall the agent's seccomp
  filter blocks; ENETUNREACH/EHOSTUNREACH; EFBIG, EMFILE and ENOSPC. They are
  visible even when a program discards stderr. EACCES (ordinary file
  permissions) and EPERM from unfiltered syscalls are not reported. An
  earlier version counted them, and in a live run a `find /` that met one
  unreadable entry was shown to the agent as a sandbox denial. DNS failures
  produce no syscall-level refusal, so they are still recognised from
  resolver error text. A program can still meet a real wall during harmless
  feature detection (for example, probing a read-only path), and that is
  reported as a denial.
* **apk versions not pinned.** The Alpine tarball is pinned by sha256, but
  apk installs the current nginx/curl builds from the v3.24 repo. Versions
  are recorded in `base-rootfs/.shellguard-manifest.json`.
* **x86_64 only**, plus systemd and cgroup v2.
