# P1a spike report: host view, staging, proxy

**Decision requested:** go for P1b with the choices in [§5](#5-decisions). Every spike reached its exit criterion.
Two existing defects (F-1, F-2) and several design refinements came out of the work; [`docs/design.md`](../design.md)
is updated to match.

The spike code was throwaway prototype code. Its findings became production code and tests in P1b, and the code was
then removed; it is preserved at commit `6e923ed` (`git checkout 6e923ed -- spikes`). Reproduce from that commit with:

```sh
uv pip install --python .venv/bin/python dulwich pathspec hypothesis   # spike-only libraries, not in the lockfile
.venv/bin/python -m spikes.hostview probe [--ro PATH ...] [--path DIR ...]
.venv/bin/pytest -q -p no:cacheprovider spikes/          # SG_EXAMPLES=1000 for the long property run
```

**Test machine:**
- Ubuntu 26.04, kernel 7.0.0-43, x86_64;
- bubblewrap 0.11.1;
- Landlock ABI 8;
- `kernel.apparmor_restrict_unprivileged_userns=1`, Yama `ptrace_scope=1`;
- `/home` on ext4, `/tmp` on tmpfs.

## 1. Summary

| Spike | Exit criterion | Result |
|---|---|---|
| **S1:** host view, environment, shared paths | python and node demos run with only documented `--ro` additions; every leak closed or documented | **Met.** 15/15 toolchain probes pass with documented additions. Environment canaries do not reach the sandbox. Two leaks are documented (F-1 is a helper-process gap). |
| **S2:** staging | choose path A or B on correctness, comprehensibility, testability and failure behaviour | **Both paths are correct** on the case matrix and on 1,000 random operation sequences each. **Recommendation:** detect changes by diffing manifests of the frozen merged view (overlay as a black box), and scope v1 to Git workspaces. |
| **S3:** proxy | fd plumbing works; every threat-model row has a test | **Met.** 58 tests, including live pip against PyPI from inside a sandbox. |

## 2. S1: host view, environment isolation, shared paths

### 2.1 Allowlisted host view (`spikes/hostview.py`)

The default view is built as follows:
- `/usr` is read-only, plus the merged-`/usr` symlinks.
- `/etc` is a curated set.
- `passwd`, `group` and `hosts` are synthesised.
- `$HOME` is an empty tmpfs, and so is `/tmp`.
- The sandbox gets its own `/proc` and `/dev`.
- Everything else is absent.

**Curated `/etc`, confirmed by the probes:**
- `ssl/certs`, `ssl/openssl.cnf`, `ca-certificates*`;
- `ld.so.*`;
- `alternatives/`;
- `nsswitch.conf`, `localtime`, `os-release`, `mime.types`;
- `python3*`;
- `bash.bashrc`, `profile`, `inputrc`, `manpath.config`;
- `gai.conf`, `protocols`, `services`.

`resolv.conf` is deliberately absent, because the sandbox has no DNS.

| Probe | Bare view | With documented additions |
|---|---|---|
| system python, `venv` + pip, TLS trust (120 CAs), gcc+make, git, `getent`, timezone | pass | pass |
| uv-managed Python (the workspace `.venv`), `uv run`, pytest in the workspace | fail | pass with `--ro ~/.local/share/uv/python` and `--ro ~/.local/bin/uv` |
| node and npm (fnm) | fail | pass with `--ro ~/.local/share/fnm/node-versions` plus a `PATH` entry |
| go (`/usr/local/go`) | fail | pass with a `PATH` entry only (it is under `/usr`) |
| cargo and rustc (rustup) | fail | pass with `--ro ~/.cargo ~/.rustup` plus a `PATH` entry; offline builds without dependencies work with `~/.cargo` read-only |

**Finding: toolchains belong to the user, not the run.**
- Most real setups install toolchains under `$HOME` or put them on extra `PATH` entries.
- These should be **user config** (`[sandbox] ro = [...]`, `path = [...]`), not per-run flags.
- `doctor` can suggest them by comparing the user's `PATH` with the sandbox view.

**What narrowing `/etc` buys on this machine.** A scan of the host's `/etc` found no readable credentials; every
hit was a false positive. It did expose the host's identity and installed services (anydesk, apache2,
NetworkManager, cloud-init). On this machine, narrowing mainly cuts host fingerprinting. It also protects hosts that
do keep secrets there: CIFS passwords in `fstab`, proxy credentials in `environment`, vendor configs.

**Accepted leaks, documented:**
- `/proc` shows host CPU, memory and kernel version.
- `/proc/self/mountinfo` shows the workspace's host path.
- Supplementary groups appear as `nogroup`.

### 2.2 Environment isolation (`spikes/test_s1_env.py`, 6 tests)

| Check | Result |
|---|---|
| Credential canaries in the controller's environment (`GITHUB_TOKEN`, `GH_TOKEN`, `AWS_*`, `OPENONION_API_KEY`, `ANTHROPIC_API_KEY`, `NPM_TOKEN`, `SSH_AUTH_SOCK`, `DBUS_SESSION_BUS_ADDRESS`, `XDG_RUNTIME_DIR`) | absent from `env`, from every `/proc/*/environ` and `cmdline` (including bwrap's PID 1), and from output |
| The sandbox environment is exactly the constructed set | `PATH LANG LC_ALL TERM TMPDIR HOME USER LOGNAME PWD` plus explicit `--env` |
| Behaviour canaries: `LD_PRELOAD` (marker library), `PYTHONPATH` (marker `sitecustomize`), `BASH_ENV`/`ENV`, `GIT_CONFIG_COUNT`/`KEY`/`VALUE` (alias), `GIT_ASKPASS`, `NODE_OPTIONS=--require`, `PROMPT_COMMAND` | no marker fired in sandboxed commands |
| **Negative control:** the same triggers with the environment passed through on purpose | `LD_PRELOAD`, `PYTHONPATH`, `BASH_ENV`, the git alias and `NODE_OPTIONS` **all fire**, so the canaries are real |
| bwrap itself, a helper ShellGuard starts | does not load the controller's `LD_PRELOAD` |
| The v0.1 production path (systemd-run → bwrap → `python -I` launcher) | nothing reaches the sandboxed command, **but see F-1** |

**F-1 (an existing defect, fixed in P1b): `systemctl` helpers inherit the controller's environment.**
- What happens: `shellguard/sandbox/systemd.py:_systemctl` runs `systemctl --user …` (`is-active`, `kill`, `stop`,
  `list-units`, `reset-failed`) with the controller's full environment.
- Evidence: with an `LD_PRELOAD` that records `/proc/self/comm`, four `systemctl` processes loaded it per session.
  bwrap, `systemd-run` and the launcher already get a constructed environment. `runtime._git_sha()` has the same gap
  for `GIT_*` variables.
- Impact: none for sandbox confinement, because only the user controls the controller's environment. It does break
  the design rule.
- Fix: one function starts every helper process with a constructed environment, plus a test that fails if any
  `subprocess` call bypasses it.

### 2.3 Shared paths and special files (`spikes/test_s1_paths.py`, 17 tests)

| Check | Result |
|---|---|
| `--ro` refuses `/`, `$HOME`, `/home`, `~`, a symlink whose target is `$HOME`, anything inside `~/.ssh` | pass |
| A symlinked toolchain directory resolves to its target and binds there | pass |
| The launch scan refuses sockets and FIFOs in a `--ro` tree | pass |
| **Risk demonstrated:** a read-only bind does **not** stop `connect()` on a pathname Unix socket; the host listener received data from inside the sandbox | confirmed, which is why the scan refuses |
| **Risk demonstrated:** a read-only bind does not stop writes to a FIFO; the host reader received them | confirmed |
| Symlinks inside a shared tree pointing to a host secret resolve to nothing inside | pass |
| Shared binds are `nosuid` and `nodev` | pass |
| **Workspace, plain bind:** a live socket in the workspace is reachable | confirmed |
| **Workspace, overlay:** connecting to a lower-layer socket through the overlay **fails**; writing to a lower-layer FIFO **does not reach** the host reader (it blocks) | **The staged overlay neutralises special files left in the workspace** |
| `--hide`: a file masked inside the overlay is unreadable and refuses writes, its contents never land in the upper layer, and the real file is unchanged | pass. Writes into a hidden *directory* succeed into a throwaway tmpfs; P1b uses a read-only empty directory instead |
| Landlock (ABI 8): which access rights and scopes exist | fs rights 0–15 and scopes 0–1 only: **no right restricts connects to pathname Unix sockets**. The residual risk (sockets created in a `--ro` tree after launch) stays documented. |

## 3. S2: staged workspace and change bundles

### 3.1 What overlayfs writes in a user namespace on this kernel

| Agent action | Upper layer |
|---|---|
| delete a lower file or directory | char 0:0 whiteout |
| `rm -rf dir && mkdir dir` | directory with `user.overlay.opaque=y` |
| rename a lower directory | `rename()` gets EXDEV, and `mv` falls back to copy-and-delete (whiteout plus a full copy); **no** redirect xattr |
| `chmod` a lower file | full copy-up (no metacopy) |
| modify a lower file | full copy-up, with an empty `user.overlay.origin` |

**Also verified:**
- The controller reads the merged view through `/proc/<pid>/root/<workspace>`. Yama restricts only attach-mode
  ptrace access, not this read.
- The overlay works through the real session machinery: systemd scope, bwrap PID 1, the setns launcher. The real
  file stays untouched and the change lands in the upper layer.
- `cgroup.freeze` on the session slice stops a background writer within milliseconds, and thaw resumes it. The
  merged view is readable while frozen.

**F-2 (an existing defect, fixed in P1b): v0.1's init script breaks under dash.**
- What happens: the script hands init its start signal with `read -r _ <&{go_fd}`. busybox ash (Alpine) accepts
  multi-digit fds. **dash, the host's `/bin/sh`, rejects fd numbers ≥ 10**, so init exits whenever the caller has
  more fds open; under pytest's capture `go_fd` was 17.
- Fix: read from `/proc/self/fd/N`, or pass the fd at a fixed low number. Never assume busybox sh in host-root mode.

### 3.2 Bundles and apply (`spikes/bundle.py`)

**Implemented as designed:**
- a canonical manifest;
- blobs addressed by hash, where the stored copy is what gets hashed;
- digest verification;
- a check of every op before any write;
- no-follow traversal with `O_NOFOLLOW` relative to a directory fd;
- writes to a temporary file, then fsync and rename;
- a journal, with rollback on error;
- post-apply re-hashing;
- the review diff rendered from blobs, with no git.

**Refinements found while testing:**
1. **"Before" states come from the session-start manifest, never from a re-read.** If capture re-read the real file,
   a concurrent user edit would be adopted as "before" and later overwritten. `build` now raises `Conflict` when
   the real file no longer matches the session-start snapshot.
2. **Concurrent edits to the real workspace during a session.** The overlayfs documentation calls changes to a lower
   layer under a mounted overlay undefined behaviour. ShellGuard cannot make the agent's view of such edits
   well-defined. It *detects* them through hashes at capture and at apply, and the docs say not to edit the
   workspace during a session.
3. **Capture fails closed on unreadable entries.**
   - The agent can make its staged directories untraversable (`chmod -x dir`).
   - Silently skipping an unreadable subtree would turn it into *deletions*, so capture stops and names the paths.
   - Directory modes are not carried in bundles.
   - Path A reads unchanged files from the lower layer, so an agent's `chmod` on a directory does not block it. Its
     bundle never touches what it could not read.
4. **A directory that holds files outside the bundle cannot be replaced.** If the agent turns `dir/` into a file
   while `dir/` holds an ignored file the bundle does not own, `build` raises `ScopeConflict`. That happens before
   anyone is asked to approve, not at apply.
5. **Ordering.** Deletes run deepest-first, then emptied directories are pruned deepest-first (all ancestors), then
   writes run shallowest-first. This handles file↔directory and symlink↔directory swaps. Two pruning bugs were
   caught by the property tests and fixed.
6. **Non-UTF-8 names make the bundle build fail closed**, with the path named.

**Apply safety tests (all pass):**
- a conflict aborts before any write and names the path;
- a concurrent edit is never adopted as "before";
- an injected disk-full failure after 5 writes rolls back to the exact original tree;
- a tampered digest or a swapped blob is detected;
- a forged bundle that **creates a symlink to outside the workspace and then writes through it** is refused, and the
  symlink is rolled back;
- a write through a pre-existing symlink is refused;
- `.git/…`, `..`, absolute and `./` paths are refused;
- the review diff shows text changes, mode changes and binary files.

### 3.3 Path A vs path B against an independent oracle (`spikes/test_s2_staging.py`, 23 tests)

**The oracle.** After the agent's operations, a manifest is computed **inside the sandbox** by separate code. Each
path builds a bundle, applies it to a pristine copy of the workspace, and must reproduce the oracle, restricted to
scope and with special files dropped. Out-of-scope paths must be untouched.

- **Case matrix:**
  - modify, create, delete, chmod ±x, file rename, directory rename (EXDEV fallback);
  - `rm -rf` and recreate (opaque), new nested directories, binary files;
  - file→directory, directory→file, directory→symlink, symlink→file;
  - FIFO creation, ignored files, a tracked file that matches an ignore pattern, a Unicode name.

  Both paths pass.
- **Property tests (Hypothesis).**
  - Random base trees: files, executables, symlinks.
  - Up to 10 random operations: write, append, rm, `rm -rf`, mkdir, mv, chmod, symlink (relative, absolute,
    dangling, escaping), mkfifo, hard link, non-UTF-8 names.
  - For B, random `.gitignore` rules, including negation.
  - All temporary trees on ext4.
  - Result: **1,000 examples per path pass** (≈30–110 ms each). Final run: `SG_EXAMPLES=1000`, both property tests green (174 s).

| Criterion | Path A: interpret the upper layer | Path B: diff manifests of the frozen merged view |
|---|---|---|
| Correctness | passes all tests | passes all tests |
| Comprehensibility | needs overlay internals: whiteout encoding, opaque xattrs, and refusal of `redirect`/`metacopy`, which this kernel never produced but other kernels or mount options may. Correctness depends on kernel behaviour ShellGuard can only partly verify at runtime. | one rule: *the bundle is the difference between two raw-byte manifests*. The overlay is a black box. |
| Testability | testable, but the interesting cases depend on the kernel | testable on any kernel |
| Failure behaviour | refuses unknown overlay features; works after the sandbox is gone | fails closed on unreadable entries; needs the frozen live view, or a read-only remount, to capture |
| Cost | proportional to what changed | a full walk and hash of everything in scope (1–4 s per ~27k files / 540 MB warm). Pruning ignored directories during the walk keeps typical repos small. |

**The real difficulty for arbitrary directories is scope, not reconciliation.**
- Generic reconciliation turned out *not* to be disproportionate: path A passes.
- What is unprincipled without git is deciding **what belongs in a change set**. A new `node_modules/` or `.venv/`
  would land in the bundle, with no ignore rules to keep it out.

## 4. S3: proxy-mediated HTTP/HTTPS (`spikes/proxy.py`, `spikes/test_s3_proxy.py`, 58 tests)

**Plumbing.**
- A helper (`python -I`, single-threaded) joins the user namespace that owns the sandbox's network namespace, then
  the netns itself.
- It binds `127.0.0.1:0` there and passes the listening fd to the controller over `SCM_RIGHTS`.
- The socket keeps its namespace, and the proxy logic runs in the controller's asyncio loop.
- No forwarder was needed.

| Threat-model row | Test | Result |
|---|---|---|
| IP literals in every form | `1.2.3.4`, `127.1`, `0x7f.0.0.1`, `2130706433`, `017700000001`, `0x7f000001`, `[::1]`, `::ffff:127.0.0.1`, `1.2.3.4.`, `foo.123` | refused |
| Normalisation | case, trailing dot, IDNA (`bücher.de` → `xn--bcher-kva.de`), `1e100.net` stays a hostname | pass |
| Host matching | exact; `*.npmjs.org` matches subdomains only, not the apex and not `evilnpmjs.org`; `pypi.org` does not match `evil-pypi.org` or `pypi.org.evil.com` | pass |
| Internal destinations | loopback, RFC 1918, link-local (169.254.169.254), CGNAT, ULA, multicast, unspecified, IPv4-mapped forms | refused after resolution, even when the name is granted |
| DNS and the connect address | mixed answers (internal + public): resolved **once**, internal answers dropped, connected to the exact checked address | pass |
| No route around the proxy | `curl https://pypi.org` from inside without the proxy | fails (no resolver, no route) |
| CONNECT grants | ports: 443 for CONNECT and 80 for plain HTTP by default, other ports explicit | pass |
| SNI (defence in depth) | mismatching SNI: tunnel closed, nothing forwarded; matching SNI forwarded byte for byte | pass |
| Plain HTTP | Host mismatch, URL userinfo, `https://` absolute-form and origin-form are refused; `Proxy-Authorization` stripped; one request per connection | pass |
| `once` window | revoking a grant closes the tunnels it opened | pass |
| Redirects and an explanation the agent can see | **live:** with only `pypi.org` granted, `pip download six` from inside a sandbox fails, and pip prints `Tunnel connection failed: 403 ShellGuard refused: network access to files.pythonhosted.org:443 is not granted; request it with shell(command, network=["files.pythonhosted.org"])`. After granting it, the download succeeds. | pass |
| Live refusals | `https://1.1.1.1` (IP literal), `https://example.com` (not granted), `http://localhost:22` (granted but internal) | refused |

**Findings.**
- **curl hides the CONNECT reason.** It prints only `CONNECT tunnel failed, response 403`, while pip prints the
  reason phrase. The controller should therefore **append the proxy refusals recorded during an execution to that
  command's tool result**, rather than rely on clients to show the reason.
- **`h11` was sufficient** for parsing. `proxy.py` was not evaluated, because nothing required it and it would add a
  framework dependency.
- **Not yet implemented:** connection, byte and idle limits per session (P2), and audit records (the spike keeps
  in-memory records with host, port, address, grant and byte counts).

## 5. Decisions

| # | Decision | Basis |
|---|---|---|
| D1 | The default host view is the curated `/etc` set in §2.1, and toolchain `ro`/`path` entries live in **user config**; `doctor` suggests them | S1 probes |
| D2 | Every helper process ShellGuard starts gets a constructed environment through one function, with a test enforcing it (fixes F-1) | S1 |
| D3 | `--ro` refuses special files at launch; the docs keep the residual (sockets created later); `--hide` uses read-only masks for files and directories | S1 |
| D4 | The workspace is always staged (overlay), which also neutralises sockets and FIFOs left in it | S1 |
| D5 | **v1 detects changes by diffing manifests of the frozen merged view**, using the overlay as a black box. Path A's upper-layer interpretation is kept only as a possible later optimisation (to narrow which paths are hashed), with a conservative fallback. | S2: equal correctness; B is simpler and does not depend on the kernel |
| D6 | **v1 is scoped to Git workspaces**, with git rules read as data (`dulwich` index, `pathspec` ignores) and the refused layouts listed in design §6.4. Non-git directories are refused in v1; supporting them later needs a scope rule (explicit excludes), not new reconciliation code. | S2: scope is the unprincipled part |
| D7 | Capture fails closed on unreadable entries. Directory modes are not carried. A `ScopeConflict` is raised at build time. "Before" comes from the session-start manifest. Concurrent workspace edits are detected, and documented as unsupported. | S2 |
| D8 | init's start signal is read through `/proc/self/fd/N` (fixes F-2) | S2 |
| D9 | The proxy as spiked: hostnames only, internal destinations refused after resolution, connection to the exact checked address, SNI as defence in depth, one request per plain-HTTP connection, refusal explanations in the status line **and** appended to the tool result | S3 |
| D10 | New dependencies for P1b: `dulwich` and `pathspec` (runtime), `hypothesis` (dev) | S2 |

## 6. Carried into P1b

- Prune ignored directories while walking. Measure capture time on a large repo.
- Decide how to capture after a run ends: keep the frozen sandbox alive until capture, or remount read-only.
- Seed the property tests from the real session machinery as well as plain bwrap.
- Per-session proxy limits; audit records for proxy decisions.
- `spikes/` was removed after P1b promoted its findings into production tests (preserved at `6e923ed`). The proxy
  spike (`spikes/proxy.py`, `spikes/netns_listen.py`) is the reference for P2.
