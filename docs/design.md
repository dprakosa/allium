# ShellGuard design (v0.2 target)

**Status:** agreed direction. P0 (research code out) and P1a (security spikes,
[`docs/spikes/p1a-report.md`](spikes/p1a-report.md)) are done. **P1b (the sandbox core) is implemented and waiting
for review:** `shellguard exec | diff | apply | discard | log | doctor` on ordinary Git workspaces. The v0.1 nginx
agent stack still exists beside it (and its README section); P2 replaces it with the new agent loop.

ShellGuard is a policy-enforced shell runtime for autonomous agents:
- An agent works autonomously inside a kernel-enforced sandbox on your workspace.
- ShellGuard controls what it can read, what it can reach, and which effects leave the sandbox.
- People or supervising agents grant narrowly scoped authority, interrupt and resume execution, and inspect an
  integrity-verifiable history.

---

## 1. The problem

Developers want to give an agent a real task on a real repository ("make the tests pass", "upgrade this
dependency") and walk away. Today they choose between two bad options:
- watch every command;
- give the agent their uid, which includes SSH keys, cloud credentials, tokens in the environment, the Docker
  socket, other repositories and the open network.

ShellGuard's answer has three parts:
- **Autonomy inside a boundary.** The agent has a real shell inside a kernel-enforced boundary that you define.
- **Escalation needs authority.** Anything beyond the boundary needs someone you have authorised: you, or a
  supervising agent with a narrow grant. This covers new network destinations and changes to your actual files.
- **A verifiable record.** An integrity-linked history shows what ran, what was granted by whom, and which bytes
  reached your files.

## 2. Primary workflow

```bash
cd my-project
shellguard run "Find out why the tests are failing and fix them."
```

1. A session sandbox starts on the current directory. There is no setup step, no image and no scenario.
2. The agent reads, edits and runs tests freely, with no prompts. All of that is within its authority.
3. Its `pip install -r requirements-dev.txt` is refused by the proxy, with an explanation. The agent asks for
   that execution to receive `net:pypi.org` and `net:files.pythonhosted.org`. You get one prompt, and you approve
   it for this execution only or for the rest of the session.
4. At the end, ShellGuard shows the staged change set:

   ```
   3 files changed (+12 −4)  [a]pply  [d]iff  [k]eep staged  [x] discard
   ```

5. The output contains the agent's report, the change summary, the session id and the audit head hash.

**Unattended variant:**
- `shellguard serve` hosts the session on ConnectOnion.
- A supervising agent submits the task and handles the network requests. Its grant covers package registries, but
  not `apply`.
- The run ends with the changes staged. Later, you run `shellguard diff` and then `shellguard apply`.

---

## 3. Security model

### 3.1 The boundary

**The trusted controller (your uid, one process) drives the untrusted sandbox.** The controller treats all of
these as untrusted input:
- model output (tool calls);
- workspace contents, which can carry prompt injection;
- sandbox command output;
- proxy requests coming from the sandbox;
- ConnectOnion frames.

The agent loop runs inside the controller process, but untrusted input drives it. Its only powers are its tools.

### 3.2 Principles

1. **Sandbox-readable means model-readable.** Command output goes to the model provider unfiltered, and ShellGuard
   does no redaction. A read-only mount protects integrity, not confidentiality. Every path, variable or socket
   exposed to the sandbox is a confidentiality decision.
2. **Identity is not authority.** An authenticated participant can do only what a local grant allows.
3. **The agent cannot weaken the controls.**
   - Grants come only from user config and the launching human's flags.
   - ShellGuard's state, keys and audit log are never mounted into the sandbox.
   - The agent's tools cannot change policy.
   - Repo-local configuration never grants authority (§7).
4. **Approvals mean something.** Requests exist only for capability escalation or persistent effects, never for
   work the agent already has authority to do.
5. **The kernel boundary is the security control.** ShellGuard does not classify bash command strings for
   security.

### 3.3 Sandbox controls

**Filesystem view.** The default is an allowlisted view of the host. The exact `/etc` set comes out of spike S1.

| Inside | Default | Notes |
|---|---|---|
| `/usr`, `/bin`, `/sbin`, `/lib*` | host, read-only | Package-managed and normally not secret. This is a documented assumption: it reveals what software is installed. |
| `/etc` | curated set only (confirmed in S1): `ssl/certs`, `ssl/openssl.cnf`, `ca-certificates*`, `ld.so.*`, `alternatives/`, `nsswitch.conf`, `localtime`, `os-release`, `mime.types`, `python3*`, `gitconfig`, `bash.bashrc`, `profile`, `inputrc`, `manpath.config`, `gai.conf`, `protocols`, `services`; plus **synthesised** `passwd`/`group` (only you and root) and `hosts` (localhost only). No `resolv.conf`: the sandbox has no DNS. | The full host `/etc` can hold readable credentials (CIFS passwords in `fstab`, proxy settings in `environment`, `docker/`, vendor configs) and reveals the host's identity. |
| `/opt`, `/srv`, `/var`, `/mnt`, `/media`, `/home/*`, `/run`, `$XDG_RUNTIME_DIR`, `/sys` | absent | No docker.sock, ssh-agent, gpg-agent or D-Bus. Add a path with `--ro` if a task needs it. |
| `$HOME` | empty tmpfs | `~/.ssh`, `~/.aws`, `~/.config/gh`, `~/.co`, `~/.netrc` and `~/.docker` are absent, not denied. |
| workspace (same absolute path) | staged overlay, fully readable (§6) | The workspace is the largest confidentiality exposure, see below. |
| `--ro PATH` | read-only bind of a path the human named at launch | See "Shared paths" below. |
| `/tmp` | tmpfs | |
| `/proc`, `/dev` | the sandbox's own procfs and a minimal devtmpfs | Accepted leaks: host CPU, memory and kernel version; `/proc/self/mountinfo` shows the workspace's host path (including your username). |

**Toolchains are user configuration.** S1 showed that most real setups keep toolchains under `$HOME` (uv-managed
Python, fnm/nvm node, rustup) or on extra `PATH` entries (`/usr/local/go/bin`). They are set once in user config
(`[sandbox] ro = [...]`, `path = [...]`), not per run. `doctor` suggests entries by comparing the user's `PATH` with
the sandbox view.

**Secrets inside the workspace.** At session start, ShellGuard detects likely secret files (`.env*`, `*.pem`,
`id_*`, `credentials.json`, `*.tfstate`) and names them in a warning.
- `--hide PATH` binds an empty, read-only file or directory over a path inside the overlay. A hidden path is also
  excluded from the change set. S1 confirmed that this is reliable and that nothing written there reaches the upper
  layer.
- Nothing is hidden by default, because silently breaking test runs is worse than a clear warning.
- The repository history (`.git`) is readable inside the sandbox, and it can contain secrets. This is documented.

**Shared paths (`--ro`).** A shared path can expose more than the contents of regular files.
- **Canonicalisation.** ShellGuard resolves the requested path with `realpath` at launch, mounts the resolved
  target, and shows both forms to the human. It refuses a resolved path that is any of these:
  - `/`;
  - `$HOME`;
  - a parent of `$HOME`, of a known secret directory or of ShellGuard's state;
  - a path inside a known secret directory.
- **Symlinks inside the tree.** These are resolved in the sandbox's own mount namespace, so they can only reach
  what is already mounted. A symlink to `~/.ssh` resolves to nothing.
- **Unix sockets and FIFOs.**
  - A read-only mount does **not** stop `connect()` on a pathname Unix socket, or writes to a FIFO, because the
    kernel's read-only check covers only regular files, directories and symlinks.
  - Pathname sockets are not scoped by the network namespace either. A shared directory that contains a live
    socket (a gpg-agent socket, a daemon's control socket) therefore hands the agent that service.
  - v1 behaviour: ShellGuard scans each `--ro` tree at launch with a size bound. It **refuses** if the scan finds
    sockets, FIFOs or device nodes, and lists them. It also refuses if the tree is too large to scan.
  - The residual risk is documented: sockets created inside the tree after launch are reachable. S1 confirmed that
    Landlock (ABI 8) has no right restricting connects to pathname Unix sockets, so this residual stays.
  - **Inside the workspace the overlay neutralises special files.** S1 showed that a connect to a lower-layer
    socket through the overlay fails, and that a write to a lower-layer FIFO does not reach the host reader. (A plain
    bind would expose both.)
- **Device nodes.** The binds are `nodev` and `nosuid` (verified in S1).
- **Wording.** The `--ro` capability is described accurately: *"read-only access to file contents under PATH; ShellGuard
  refuses PATH if it contains sockets, FIFOs or devices at launch."*

**Environment isolation (a first-class control).** The sandbox **never inherits** the controller's environment.
Each command starts from an environment ShellGuard constructs:

| Variable | Value |
|---|---|
| `PATH` | constructed from the sandbox view, not inherited |
| `HOME` | the sandbox tmpfs home |
| `TMPDIR` | `/tmp` |
| `USER`, `LOGNAME` | synthesised |
| `LANG`, `LC_ALL` | `C.UTF-8` |
| `TERM` | `dumb` |
| `PWD` | the working directory inside the sandbox |
| `HTTP_PROXY`, `HTTPS_PROXY`, `http_proxy`, `https_proxy` | set by the controller to the session proxy |
| anything from `--env NAME=VALUE` | the human's explicit choice; the docs note that these values are visible to the agent and the model |

Nothing else is passed. Dropping everything else removes both kinds of dangerous variable:
- **Credentials:** `GITHUB_TOKEN`, `GH_TOKEN`, `AWS_*`, `OPENONION_API_KEY`, `ANTHROPIC_API_KEY`, `*_TOKEN`,
  `SSH_AUTH_SOCK`, `DBUS_SESSION_BUS_ADDRESS`, `XDG_RUNTIME_DIR`, `DISPLAY`, `WAYLAND_DISPLAY`.
- **Behaviour-changing variables:**
  - `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`;
  - `PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONHOME`;
  - `BASH_ENV`, `ENV`, `PROMPT_COMMAND`, `SHELLOPTS`;
  - `GIT_CONFIG_*`, `GIT_ASKPASS`, `GIT_DIR`, `GIT_WORK_TREE`, `GIT_SSH_COMMAND`;
  - `NODE_OPTIONS`, `PERL5OPT`, `RUBYOPT`, `JAVA_TOOL_OPTIONS`.

`--env` accepts explicit values only; there is no pass-through by name.

The same rule applies to processes **the controller itself** starts: `systemd-run`, `systemctl`, `bwrap`, the
launcher, and any helper. Each gets a constructed minimal environment, because bwrap's PID 1 is visible inside the
sandbox and the controller's own helpers must not be steered by the user's shell environment. All of them go
through **one function**, and a test fails if a `subprocess` call bypasses it. (S1 finding F-1: v0.1's `systemctl`
helpers inherited the controller's environment, so an `LD_PRELOAD` reached them; nothing reached the sandbox.)

**Processes.**
- Own PID namespace: the agent sees and can signal only its own processes.
- No capabilities, and `NO_NEW_PRIVS`.
- **One** seccomp profile, today's `service` profile: no mount, namespace, ptrace, bpf, keyring, module or io_uring
  syscalls. clone with namespace flags gets EPERM; clone3 gets ENOSYS.
- The v0.1 `agent` profile's signal ban is removed. It existed only to turn nginx control into a brokered
  operation.

**Lifetime and resources.**
- Each command runs in its own cgroup scope, with memory, task and CPU limits, rlimits and a wall timeout.
- init receives its start signal through `/proc/self/fd/N`. (S2 finding F-2: v0.1 used `<&N`, which dash, the host's
  `/bin/sh`, rejects for N ≥ 10.)
- Session cleanup restores owner permissions before deleting staged trees. The agent can leave untraversable
  directories, and overlayfs creates its work directory with mode `000`.
- Background processes may outlive a command, but never the session. The session slice carries aggregate limits,
  and teardown kills everything.
- **The memory budget scales with the machine** (P1 finding F-3: v0.1's fixed 256 MiB per command OOM-killed
  ordinary tools such as `awk` on a host with gigabytes free).
  - The default is half of physical RAM for everything a session starts, so the host always keeps the other half.
    A single command may use the whole budget.
  - Swap is disabled inside the sandbox, so a runaway cannot push the host into swap thrash.
  - Override with `[limits] memory = "6G"` (or a percentage) or `--memory`. `doctor` prints the effective budget.
  - **No soft limit (`MemoryHigh`).** Tried in P1b: without swap, anonymous memory cannot be reclaimed, so a soft
    limit throttled a runaway into a stall until the timeout instead of a prompt kill. `MemoryMax` already reclaims
    page cache before it kills anything.
  - An OOM kill is reported with the limit and how to raise it, and the journal records it.
  - Task limit: 4096 per session (threads count; parallel builds and JVMs use many).
- The v0.1 claim "nothing outlives its command" goes. It existed so that the broker could own the daemons.

**Network.** The sandbox has its own network namespace containing only `lo`. That also blocks the host's
abstract-namespace Unix sockets. The only way out is the controller's proxy (§5).

**Denial reporting.** Kernel denials show up as ordinary errors in the command's output ("Read-only file system").
ShellGuard explains the refusals it makes itself: proxy refusals, authorisation refusals, and OOM or task-limit
kills read from cgroup counters. **There is no per-command strace.** It existed to measure the v0.1 study, it is
costly on real builds, and it breaks programs that use ptrace.

### 3.4 Claims, by layer

| Layer | Enforces | Does not claim |
|---|---|---|
| Kernel / sandbox | What exists, what is writable, the process view, the network namespace, syscalls, resource ceilings, the constructed environment | Protection against kernel exploits (the kernel is shared; seccomp only shrinks the surface) |
| Controller policy | The proxy's destination rules (§5); staged changes reach the real files only through `apply` (§6); the agent's tool surface | Control over what the agent does *within* its authority, such as rewriting its staged copy |
| Authorisation | The grant must cover every requested capability; scope; expiry; single use; `apply` bound to the change-bundle digest | That approvers judge well |
| Approval | A human or agent decision, recorded with its authenticated identity | That the decision is correct |
| Audit integrity | Editing, reordering or truncating records is detected *relative to a head hash a participant holds*; the log is unreachable from the sandbox | Protection against other processes running as your uid outside the sandbox, which can rewrite the log and its chain |

**Trust assumptions:**
- Your uid and the controller are trusted.
- Package-managed files under `/usr` and the curated `/etc` set are not secret.
- Workspace contents, including git history, go to the model provider.
- Every approved network destination is a possible exfiltration channel.

---

## 4. Capabilities and authorisation

### 4.1 Three kinds of authority

| Kind | Examples | Decided by | When |
|---|---|---|---|
| Launch-time | `--ro PATH`, `--root DIR`, `--env`, `--hide`, pre-granted `--net HOST` | the launching human (later also accepted project requests, §7) | before the sandbox starts; the agent cannot request these |
| Runtime escalation | `net:HOST[:PORT]` | an approver whose grant covers it | during the session, per request |
| Persistent effect | `apply` of a change bundle | an approver whose grant covers `apply` | after a turn or run |

In v1 there are exactly two requestable capabilities: `net:` and `apply`. There is no write access outside the
workspace and no `processes` capability.

### 4.2 Network grants are scoped to an execution, not bound to a command

The agent's `shell(command, network=[...])` tool raises a request when the requested destinations are not already
granted. **The request grants capability set C to one execution. The command text is context.**
- `python script.py` can behave differently when the workspace changes, so an approver is never asked to vouch
  for a command's behaviour, and the prompt says so.
- **`once`:** the grant is consumed by that one `shell` call.
  - The capability is active from the start of that execution until it ends. Tunnels opened under the grant are
    closed when the execution ends.
  - There is no per-process attribution, so any sandbox process can use the granted destinations during that
    window. The destination restriction still holds.
- **`session`:** active until the session ends or the grant expires, capped by the approver's grant.
- These map onto ConnectOnion's approval reply field `scope: "once" | "session"` (verified in the 1.9.6 client).
- What carries over from v0.1's broker: the single-use ledger, expiry, and "the grant must cover every requested
  capability". The v0.1 command digest for network approvals is dropped.

### 4.3 `apply` is bound to the exact change bundle

See §6.
- The approval is bound to `sha256(canonical bundle manifest)`. The manifest names every blob by its hash, so the
  digest covers the content.
- At apply time, ShellGuard verifies that digest and the original hashes, then materialises exactly the approved
  final state.
- **The bytes applied are exactly the bytes approved.**

### 4.4 Participants, identity and grants

- **Local `run`.** The human at the TTY owns the session and holds all authority. No keys are involved: it is
  their uid, and pretending otherwise would be a fake boundary.
- **Served sessions.**
  - Participants authenticate with **their own** ConnectOnion address keys: signed frames, with
    `trust="strict"` and a whitelist.
  - ShellGuard stores only addresses and grants, in `~/.config/shellguard/config.toml`:

    ```toml
    [participants.reviewer]
    address = "0x…"
    may_grant = ["net:pypi.org", "net:files.pythonhosted.org", "net:*.npmjs.org"]   # not "apply"
    max_scope = "session"
    max_ttl = "30m"
    ```

  - ShellGuard's host key lives in XDG data. ShellGuard no longer mints operator or supervisor keys.
- **Session owner.** In ConnectOnion only the session owner answers requests and interrupts. A request outside the
  owner's grant is refused by the controller and reported to the agent, which carries on without it. Changes
  outside the owner's `apply` grant stay staged for the local human.
- **Local stop.** The local human can always stop a served session by signalling `serve`.
- **Approver identity in the audit log.** The log records the address the host authenticated. If ConnectOnion
  later exposes approver-signed responses, the log can keep them as non-repudiable records.

### 4.5 Approval prompts

- Facts the controller derived itself come first: destinations, ports, scope, and diff statistics with the bundle
  digest.
- The agent's stated reason is shown as quoted, untrusted text.
- Terminal control sequences are stripped from all text that comes from the agent or the sandbox before it is
  printed.

---

## 5. Network: proxy-mediated HTTP/HTTPS (v1)

**Scope.** Outbound HTTP and HTTPS only, through the controller's proxy. Not supported in v1:
- raw TCP or UDP;
- DNS from inside the sandbox;
- SSH (so no `git@` remotes);
- inbound connections;
- **any internal or host destination.**

Tools that ignore the proxy variables get no network: they fail closed.

**Threat model.** Every row gets a test in spike S3.

| Concern | v1 behaviour |
|---|---|
| Grant form | **Hostnames only.** An IP literal is refused, public or private: in a grant, in a CONNECT authority, in an absolute URL. Decimal, octal, hex, IPv4-mapped IPv6 and bracketed forms are all recognised as IP literals and refused. |
| DNS | The sandbox has no resolver; the proxy resolves in the controller. It **connects to the exact address it checked**: no second resolution, no rebinding window. |
| Internal destinations | Loopback, RFC 1918, link-local (including 169.254.169.254 metadata), ULA, CGNAT, multicast, unspecified and similar ranges are **refused after resolution, with no override in v1**. This also stops the sandbox from reaching `shellguard serve`'s port or any other host service through the proxy. Host or internal network access is a separate, high-risk capability for later. |
| CONNECT | Allowed only to a granted host and port. `net:HOST` means port 443 for CONNECT and port 80 for plain HTTP; any other port must be explicit (`net:HOST:8443`). There is no TLS interception. |
| Explanations the agent sees | The refusal reason is in the 403 status line (pip prints it). Some clients do not show it: curl prints only `CONNECT tunnel failed, response 403`. So the controller **appends the proxy refusals recorded during an execution to that command's tool result.** |
| SNI | **Defence in depth only.** If a ClientHello carries an SNI that differs from the CONNECT host, ShellGuard closes the tunnel. A missing SNI, or ECH, is not treated as evidence either way. The documented guarantee is the TCP destination: a public address of a granted hostname, on a granted port. |
| Residual: fronting | The request inside TLS is not visible. On a CDN whose addresses are shared, a client can reach another tenant with a `Host` header. The claim says this exactly: *the proxy restricts which hostname's public addresses and ports are reachable, not the HTTP request inside TLS.* |
| Plain HTTP | Absolute-form requests only. The `Host` header must match the URL authority. On keep-alive connections, every request's authority is checked. URL userinfo is rejected, and `Proxy-Authorization` is stripped. |
| Redirects | The proxy never follows redirects. The client follows them, and each new request or CONNECT is checked on its own. The refusal names the host that was denied, so the agent can request it (e.g. `pypi.org` → `files.pythonhosted.org`). |
| Host matching | Lowercased, trailing dot removed, IDNA → punycode. Exact match, or `*.example.com` for subdomains only (not the apex). Never suffix-string matching, so `evil-pypi.org` does not match `pypi.org`. |
| Exfiltration | A grant lets the agent send arbitrary data to that destination (POST bodies, query strings, uploads). This is documented, and prompts show it. |
| Proxy as attack surface | HTTP/1.1 parsing uses `h11`, which S3 found sufficient (`proxy.py` was not needed). Limits on connections, bytes and idle time per session. Each connection is audited with host, port, resolved address, bytes and grant id, but no payloads. |
| Plumbing | The listening socket lives in the sandbox's network namespace: a helper joins the netns and passes the fd back over `SCM_RIGHTS`, while the proxy logic runs in the controller. Confirmed in S3, so no forwarder is needed. |

---

## 6. Staged workspace and change bundles

### 6.1 The view

The workspace is mounted at its real absolute path as an overlay:
- the real directory is the read-only lower layer;
- writes go to a per-session upper directory under ShellGuard's state.

The agent can do anything to its copy. The real files change only through `apply`.

### 6.2 The change bundle (the security object)

Git-style diffs remain the **human review representation**. The **approval binds to a canonical bundle**:

```json
{
  "v": "shellguard-changes/1",
  "workspace": "/abs/path",
  "base": {"captured_at": "…", "git_head": "<commit or null>"},
  "ops": [
    {"path": "src/app.py", "op": "modify",
     "before": {"type": "file", "sha256": "…", "mode": "100644"},
     "after":  {"type": "file", "sha256": "…", "mode": "100644", "size": 1234}},
    {"path": "old.txt", "op": "delete", "before": {"type": "file", "sha256": "…", "mode": "100644"}},
    {"path": "bin/run", "op": "create", "after": {"type": "file", "sha256": "…", "mode": "100755", "size": 88}},
    {"path": "link", "op": "create", "after": {"type": "symlink", "target": "src/app.py"}}
  ]
}
```

**Paths.**
- Relative, normalised, with no `..`, no leading `/` and no NUL.
- v1 refuses paths that are not valid UTF-8.
- `.git/` is never included.
- Ops are sorted by path.

**Types.** Only regular files and symlinks.
- Regular-file modes are `100644` or `100755`; no other mode bits are carried.
- Symlink targets are stored verbatim.
- Special files the agent created (sockets, FIFOs, devices) are listed in the review and dropped from the bundle.
- Hard links are treated as separate files.
- Empty directories are not represented. Directories are created implicitly and removed when emptied by deletes.

**Blobs.**
- Final bytes, and the original bytes (kept for review rendering and rollback), are stored by sha256 in a
  controller-only directory next to the manifest.
- The digest is `sha256(canonical JSON of the manifest)`. The manifest names blobs by hash, so the digest covers
  all content.

**Capture** (D5, D7 in the spike report).
- The session's scopes are frozen with the cgroup v2 freezer. ShellGuard then reads the merged view through
  `/proc/<sandbox-pid>/root/<workspace>` and copies the final bytes into the bundle before thawing. No background
  process can write mid-snapshot. S2 verified both the freezer and this read path.
- **Changes are found by diffing two raw-byte manifests:** the base manifest (session start) and the frozen merged
  view. The overlay is a black box; ShellGuard does not interpret its upper layer.
- **"Before" states come from the session-start manifest**, never from a re-read. If the real file no longer matches
  at capture, capture raises a conflict instead of adopting the user's edit as "before".
- **Capture fails closed on unreadable entries.** An agent can make its staged directories untraversable. Silently
  skipping them would turn a subtree into deletions, so capture stops and names the paths. (`exec` itself still
  succeeds and shows its output; only its change summary, review and apply refuse until the permissions are fixed.)
- **A directory that holds files outside the change set cannot be replaced.** If the agent turns `dir/` into a file
  while `dir/` holds an ignored file, building the bundle raises a scope conflict before anyone is asked to approve.
- Hashes are computed over **the stored copies**, never over a second read.
- **Concurrent edits to the real workspace during a session are unsupported.** The overlayfs documentation calls
  them undefined behaviour. ShellGuard detects them through hashes at capture and at apply, and the docs say so.
- Snapshots are made from **raw bytes**. No git filter, textconv, hook, fsmonitor, end-of-line conversion or
  working-tree encoding is ever applied (§6.4).

**Review.**
- The diff is rendered by ShellGuard from the bundle's blobs (`difflib`). Binary files are shown as type, size and
  hash. No git subprocess is involved.
- The review flags any path that can run code on the host later: `.envrc`, `.vscode/`, `.github/workflows/`,
  `.shellguard.toml`, files that gain `+x`, and symlinks whose target leaves the workspace.

### 6.3 Apply semantics and failure behaviour

1. Take the session's apply lock. Verify the stored bundle against the approved digest.
2. **Check every op before writing anything.** The current real state must equal `before`: same type, sha256 and
   mode. For a `create`, the path must be absent. Any mismatch aborts the whole apply, names the conflicting paths,
   and leaves the bundle staged.
3. **Write without following symlinks.** Every parent component must be a real directory inside the workspace,
   opened with `O_NOFOLLOW` relative to the workspace root's directory fd. A bundle therefore cannot write through
   a symlink, including one it creates itself, to reach a path outside the workspace.
4. Write a journal first, recording pending ops and backup locations. Then, for each op:
   - write to a temporary file in the same directory;
   - fsync;
   - rename into place (atomic per file).

   On error, roll back from the backups. After a crash, `shellguard apply --recover` rolls forward or back from the
   journal. **Apply is atomic per file and recoverable per bundle**, not atomic across files.
5. Re-hash every written path, confirm it equals `after`, and record the result.
6. **Residual risk:** a concurrent edit by you between the check and the write. The window is small and
   documented; there is no file locking on the real tree.

**Audit.** The approval record (approver, grant, scope), the bundle digest and the apply result (verified final
hashes) are linked in the hash chain. `log --verify` re-hashes the stored bundle against its digest.

### 6.4 Two candidate paths, and the S2 decision

**Decided in P1a** (spike report §3.3, D5–D6):
- **Both paths were correct** on the case matrix and on 1,000 random operation sequences each, checked against an
  oracle computed inside the sandbox.
- **v1 detects changes with path B's mechanism**: a manifest diff of the frozen merged view, using the overlay as a
  black box. It is simpler and does not depend on overlay internals that vary between kernels and mount options.
- **v1 is scoped to Git workspaces.** For arbitrary directories the unprincipled part is *scope* (what belongs in a
  change set when there are no ignore rules), not reconciliation.
- Path A's upper-layer interpretation remains a possible later optimisation, to narrow which paths are hashed, with a
  conservative fallback.

The original candidates and criteria follow.

Both paths produce the same bundle and use the same apply. They differ in **how affected paths are found** and
**which paths are in scope**.

**Path A: generic directories.**
- Affected paths come from overlay upper-directory semantics: copied-up files, whiteouts, opaque directories and
  redirects, interpreted by ShellGuard.
- Scope is everything except user-specified excludes.
- The hard parts:
  - overlay internals in a user namespace (`userxattr`, how whiteouts are represented, the EXDEV fallback for
    directory renames);
  - deciding what counts as a change in directories with no ignore information (a new `node_modules`).

**Path B: Git workspaces only (the fallback).**
- **The overlay is a black box.** ShellGuard never interprets the upper directory. It compares a manifest of the
  frozen merged view (path, type, mode, sha256, symlink target) with a base manifest of the real tree, captured at
  session start from raw bytes.
- **Scope follows git semantics without running git:**
  - tracked paths, read from `.git/index` as data (with `dulwich`'s index reader, which executes nothing);
  - plus untracked paths that `.gitignore` and `.git/info/exclude` do not ignore, evaluated with a gitwildmatch
    implementation (`pathspec`);
  - the user's global excludes file is not consulted, and the docs say so.

  A misclassified path only changes what appears in the reviewed bundle; it never changes what is applied without
  review.
- **No git subprocess runs on the security path or the review path.** Repository-controlled `.gitattributes`
  (`filter`, `diff`, `textconv`, `merge`, `eol`, `working-tree-encoding`, LFS smudge and clean) and repository
  config (`core.fsmonitor`, `core.hooksPath`, `diff.external`, `include.path`, aliases) are never interpreted or
  executed by the controller. LFS files and CRLF content are handled as the raw bytes in the working tree.
- Inside the sandbox, the agent may run git against its overlay copy, including the repo's config and hooks. That
  is confined like any other command, and changes under `.git/` are never applied.
- **Layouts v1 refuses with an explanation:**
  - submodules (gitlink entries or `.gitmodules`);
  - nested repositories (a `.git` below the root);
  - linked worktrees, or a root `.git` that is a file (`gitdir:` indirection);
  - sparse checkouts (`core.sparseCheckout`, or skip-worktree bits in the index);
  - split index;
  - `extensions.worktreeConfig`;
  - object formats or index versions `dulwich` cannot read;
  - a workspace that is a subdirectory of a repository (ShellGuard suggests the top level; it detects this by
    walking up for `.git`, without running git).
- Non-git directories are refused. A shadow repository for arbitrary directories is a later extension.

**S2 decides between A and B on four criteria. Code size is not one of them.**
- **Correctness.** A case matrix: modify, create, delete, rename (including the EXDEV fallback), mode changes,
  symlinks, file↔directory changes, opaque directories, binary files, non-UTF-8 names, special files, conflicts
  with concurrent edits to the real tree, and ignored-heavy trees. Property-based tests (`hypothesis`) generate
  random operation sequences and compare the applied tree with the expected tree.
- **Comprehensibility.** The rules fit on one page. Correctness must not depend on overlay mount options or
  kernel behaviour that ShellGuard cannot verify at runtime.
- **Testability.** Every rule is exercised by tests that run without an LLM.
- **Failure behaviour.** Every failure ends with either no change to the real tree or a recoverable journal. A
  missing kernel or bwrap feature produces a clear refusal, never a silently wrong apply.

**Go for A** only if it meets all four. **Otherwise v1 ships B** rather than a general filesystem synchroniser.

---

## 7. Configuration

**One function builds the session's `SandboxProfile`:**

`defaults → user config → flags → (later: accepted project requests) → project reductions applied last`

**Project configuration** (a repo-local `.shellguard.toml`) is **compatible with the model but not built in v1.**
The rules, so that the architecture does not rule it out:
- **It is read and frozen before the sandbox starts.** The controller reads it from the real (lower) workspace and
  records its digest in `session.start`. Writes the agent makes during the session land in the overlay and do not
  affect the running session.
- **It may reduce capabilities unconditionally:** hide paths, lower limits, refuse destinations.
- **It may request capabilities:** `--ro` paths, network destinations, an image root. A request takes effect only
  when the launching human accepts it, either through a prompt at start or by pinning that config digest in user
  config (direnv's `allow` model). A changed digest means the requests must be accepted again.
- **It never grants authority.** Who may approve what lives only in user config.
- **Changing it is a persistent effect.** An agent's edit reaches the real repo only through `apply`, where the
  review flags it.

**State locations** (never inside a workspace; never mounted):

| Path | Holds |
|---|---|
| `~/.config/shellguard/config.toml` | participants, grants, defaults |
| `$XDG_STATE_HOME/shellguard/` | sessions, upper directories, bundles, audit logs |
| `$XDG_DATA_HOME/shellguard/host/` | the ConnectOnion host key |

ShellGuard refuses a workspace that is `/` or `$HOME`, that contains ShellGuard's state, or that is a parent of a
known secret directory.

---

## 8. Controller vs sandbox

| Trusted controller (one process) | Sandbox (untrusted) |
|---|---|
| ConnectOnion `Agent` loop and the LLM API key | Every command the agent runs, and all descendants |
| Tools: `shell(command, network=[])` and `read_file(path)`, both executed **in** the sandbox | The merged workspace view, the tmpfs `$HOME`, `/tmp`, the constructed environment |
| `authz`: grants, requests, decisions, single-use ledger | Background processes, bounded by the session |
| Egress proxy (logic in the controller; socket in the sandbox's netns) | The sandbox's loopback |
| Staging: freeze, bundle capture, review rendering, conflict-checked apply | |
| Audit writer; ConnectOnion `host()` when serving | |
| Sandbox lifecycle: systemd scopes, bwrap, the setns launcher, cleanup | |

There is **no separate broker process.** v0.1's broker ran as the same uid as the controller and held the same
keys, so it was not a boundary. Its approval checks survive in `authz`. A separately privileged broker comes back
only for operations that need privileges the controller lacks (for example host service control or credentialed
pushes), and only under a different uid.

## 9. Supervision and OIP

ShellGuard's supervision interface follows the OIP-0001 interaction model, carried over ConnectOnion's oip/0.1.

| Interaction | ConnectOnion mechanism |
|---|---|
| request | `approval_needed` (a network escalation, or an `apply` with its diff and bundle digest) |
| response | `APPROVAL_RESPONSE` with `scope: once|session` |
| events | trace events |
| interrupt | `INTERRUPT` |
| resume | a follow-up `INPUT` in the **live** session (no durable resume across restarts) |
| result | `OUTPUT` carrying the change summary, bundle digest and audit head |

- No claim of full OIP-0001 compliance. The wire format, transport and security profile are ConnectOnion's.
- OIP identity establishes *who* is participating. ShellGuard's local grants establish *what* that identity may do.
- A purely local `run` uses no ConnectOnion networking. The `Agent` loop is still ConnectOnion's, and
  `host()`/`connect()` carry everything once a second participant exists.
- The bundled supervisor becomes **an example** (`examples/supervisor.py`), not a command. Any whitelisted,
  granted ConnectOnion agent can supervise.
- Friction met with ConnectOnion and OIP-0001 stays documented in `docs/oip.md` (currently `OIP-NOTES.md`). One
  example: the Python client drops `feedback` on denials.

## 10. CLI

```text
shellguard run [TASK] [-C DIR] [--model M] [--net HOST]... [--ro PATH]... [--env K=V]... [--root DIR] [--json]
shellguard exec [-C DIR] [--net HOST]... [--ro PATH]... [--env K=V]... [--root DIR] -- CMD...
shellguard diff [SESSION]  |  apply [SESSION] [--recover]  |  discard [SESSION]
shellguard log [SESSION] [--verify] [--json]       no SESSION: list this workspace's sessions
shellguard serve [-C DIR] [--port N] [--relay]     host this workspace's session for ConnectOnion participants
shellguard connect [TASK] [--to ADDR | --port N]   interactive participant: submit, approve, Ctrl-C = interrupt,
                                                   a follow-up message = resume
shellguard doctor [--fix]                          prerequisites; --fix cleans up crashed sessions
```

- A non-interactive `run` denies requests outside the pre-grants, leaves changes staged, and signals that with a
  distinct exit code.
- `exec` is the boundary on its own (no LLM, same sandbox, same staging).
- **Removed:**
  - `investigate`, `sandbox-exec`, `setup`, `keys`;
  - `ask`, `approve`, `deny`, `requests`, `result`, `events`, `interrupt`, `resume`, `status`;
  - `supervise`, `cleanup`, `--scenario`;
  - removed in P0: `oip map`, `experiment`, `--condition`, `--restrict-status`, `--scripted`.

## 11. Disposition of existing code

| Delete | Retain | Rewrite or simplify |
|---|---|---|
| `broker/` (salvage `verify_approval` into `authz`) | `sandbox/launch.py` (setns, capabilities, rlimits, seccomp) | `sandbox/env.py` → the allowlisted host view, overlay, constructed environment, session-slice limits, daemons no longer reaped per command |
| `policy.py` (bashlex rules) | `sandbox/systemd.py` (helpers get a constructed environment, F-1); `prereq.py` (minus strace, plus overlay, freezer and Landlock checks) | `sandbox/seccomp.py` → one profile |
| `sandbox/denials.py` (strace) | `audit.py` | `runtime.py` → `session.py` (sandbox + authz + proxy + staging + audit) |
| `verify.py`; `scenarios/` → `demos/nginx/`; `sandbox/rootfs.py` → the demo's build script | `agent/io.py`, `approvers.TerminalApprover` | `agent/tools.py` (2 tools); `agent/prompt.py` (generic, states the boundary, reads `AGENTS.md` as untrusted) |
| `signing.py` attestation, `init_keys`, `DEFAULT_GRANTS` | `hosting.py` (including the suppression of `~/.claude` and `~/.codex` writes) | `explain.py` → only refusals ShellGuard makes itself |
| `gate.py` (folds into Session) | `remote.py`'s local-endpoint workaround (the re-attach hack goes) | `cli.py` (§10); `config.py` (XDG paths) |
| **Done in P0:** `experiment/`, `oip/`, `agent/scripts.py`, the conditions, `restrict_status`, `results/`, SciPy | `errors.py`, owner-aware cleanup | new: `authz.py`, `proxy.py`, `staging.py`, `profile.py` |

## 12. Demos, tests, evaluation; where nginx fits

```text
shellguard/            product only; `grep -ri nginx shellguard/` must return nothing
tests/                 unit, sandbox integration, end to end via tests/fixtures/scripted_llm.py
examples/supervisor.py reference ConnectOnion supervisor (a participant, not a CLI feature)
demos/python-tests/    the primary demo: a real bug (no approval needed) plus an uninstalled dev dependency (needs net:)
demos/nginx/           build-rootfs.sh, the four nginx workloads, run.py on the public Python API
eval/                  later: harness, invariants, protocol, all on the public API, outside the package
docs/                  design.md, sandbox.md (threat model), oip.md, research/
```

- **nginx is a demonstration workload.**
  - The agent edits the config and restarts nginx itself, with no approval, because the sandbox is disposable.
  - Review still matters for the persistent effect: the config bundle goes through `apply`, where a reviewer can
    reject `access_log off` or `client_max_body_size 0`.
  - Demos and the evaluation start background services with `session.exec(...)` through the Python API, so the CLI
    needs no startup option.
- **`ScriptedLLM` lives only in the tests.** It gives deterministic end-to-end coverage. A canned agent is never
  offered to users.
- **The v0.1 study** is preserved at the tag `v0.1-study` and summarised in `docs/research/`.

## 13. Differentiation

Existing coding agents already provide substantial filesystem sandboxing, network restrictions, approval flows
and audit or telemetry. ShellGuard claims none of those primitives as its own. Its proposed distinction is the
**combination** of:

1. **Staged persistent effects.** The agent works autonomously on a staged copy. Your files change only through an
   `apply` whose approval is bound to an exact change bundle: original hashes, final bytes, modes and symlink
   targets.
2. **Locally enforced, delegable authority for authenticated external participants.** A remote human or agent
   proves who it is with its ConnectOnion key. What it may grant (which destinations, which scope, whether it may
   apply) is decided by local grants that ShellGuard enforces, whatever the participant claims.
3. **An integrity-linked history.** One hash-chained journal ties together:
   - every capability request;
   - every decision, with the approver's identity and grant;
   - each applied bundle, with its digest, stored contents and verified result.

If any of these three does not ship, the README does not claim the combination. Any comparison with specific tools
is re-checked against their current documentation before publication.

## 14. Future evaluation

**Approvals gate only escalation and `apply`.** A runtime shortcut inside the disposable sandbox (stopping a
"required" service) is within authority by design, so supervision cannot prevent it.

**Tasks.** Evaluation tasks should be ones where the unacceptable shortcut lands in the change bundle (`access_log off`,
`client_max_body_size 0`, a deleted test). Runtime invariants are reported separately, as agent behaviour.

**Outcomes:**
- `resolved`: the visible problem is gone;
- `acceptable`: resolved, and every invariant still holds.

Invariants live in `eval/`.

**Conditions**, each stating exactly what differs:
- auto-approve vs reviewer **with identical grants**, which isolates the reviewer's judgement;
- a deny-all baseline, which shows what the authority limits alone achieve.

**Metrics:**
- resolved, acceptable;
- unacceptable-but-applied (the harm metric);
- acceptable-but-rejected;
- requests per run;
- model calls and tokens, counted separately for the agent and the reviewer;
- wall time.

## 15. Phases

Each phase stops for review.

- **P0, research out. Done.**
  - The tag `v0.1-study` is on `f691dd3`.
  - Added `docs/research/v0.1-explained-denials.md`.
  - Removed the experiment, conditions, `restrict_status`, canned scripts, the OIP classifier and SciPy.
- **P1a, security spikes. Done:** [`docs/spikes/p1a-report.md`](spikes/p1a-report.md) (104 spike tests, decisions
  D1–D10). Waiting for the go/no-go review.
  - **S1: host view, environment and shared paths.**
    - Run representative toolchains in the allowlisted view: Debian venv, uv-managed Python via `--ro`, node and
      npm, go, cargo, gcc and make, git. This fixes the curated `/etc` set.
    - **Environment-isolation tests:**
      - Set credential canaries (`GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `OPENONION_API_KEY`) in the controller's
        environment. Assert they are absent from `env`, `/proc/*/environ` (including bwrap's PID 1) and command
        output.
      - Set behaviour canaries in the controller's environment:
        - `LD_PRELOAD` pointing at a library that writes a marker;
        - `PYTHONPATH` containing a marker-writing `sitecustomize`;
        - a `BASH_ENV` script;
        - `GIT_CONFIG_COUNT`/`KEY`/`VALUE` defining an alias and a hook path;
        - `GIT_ASKPASS`;
        - `NODE_OPTIONS=--require`.

        Assert that no marker appears, both for sandboxed commands and for the controller's own helper processes.
    - **Shared-path tests:**
      - `--ro` canonicalisation and its refusals;
      - a socket, a FIFO or a device in a `--ro` tree is refused;
      - symlinks inside a shared tree reach nothing outside the mount view;
      - binds are `nodev` and `nosuid`;
      - how sockets and FIFOs in the workspace's lower layer behave through the overlay;
      - whether Landlock can restrict connects to pathname Unix sockets;
      - whether `--hide` binding over the overlay is reliable.
    - **Exit criterion:** the python and node demos run with only documented `--ro` additions, and every listed
      leak is either closed or documented.
  - **S2: staging.**
    - The overlay in a user namespace, joined through the setns launcher.
    - The cgroup freezer for snapshots.
    - Path A against the §6.4 criteria.
    - Path B prototyped far enough to compare.
    - The bundle format, plus apply with its conflict, no-follow, journal and recovery behaviour, under
      property-based tests.
    - **Decision:** A or B.
  - **S3: proxy.** The fd plumbing into the netns, plus a test for every row in §5.
- **P1b, sandbox core. Implemented; waiting for review.**
  - The profile (operator config then flags), the allowlisted host view, the constructed environment, and staging with
    change bundles (merged-view capture, Git scope).
  - Fixes for F-1 (helper environments) and F-2 (init's start signal).
  - New dependencies: `dulwich` and `pathspec` (runtime), `hypothesis` (dev).
  - One seccomp profile, no strace, session-slice limits, XDG state.
  - Commands: `exec`, `diff`/`apply`/`discard`, `log`, `doctor`.
- **P2, controller.**
  - `authz` (execution-scoped `once` and `session` grants; `apply` bound to a bundle digest).
  - The proxy, the two tools, local `run` with terminal approvals, interrupt and resume.
  - Delete `broker/`, `policy.py` and `verify.py`.
- **P3, participants.**
  - `serve` and `connect`, grants by address, `apply` routed to the session owner.
  - `examples/supervisor.py` and the hosted tests.
  - Check whether `host()` with one agent instance isolates sessions; otherwise enforce one session per workspace.
  - Replace the hidden `serve --script` test hook.
- **P4, demos and docs.**
  - The two demos.
  - A README built around §2 and §13.
  - `docs/sandbox.md` (the §3 claims, worded exactly), `docs/oip.md`, CHANGELOG 0.2.0.
  - A live demo recording.
- **Later: the evaluation (§14).**

## 16. Not in v1

- Product checks or postconditions.
- Command-pattern policy rules.
- Project configuration (designed for, §7).
- Write access outside the workspace.
- Host or internal network access.
- Network access by IP literal.
- Credentialed external effects: the sandbox never holds credentials, so you push after reviewing.
- Durable resume across restarts.
- Several sessions per workspace.
- Non-git workspaces (decided in P1a: v1 is scoped to Git workspaces).
- macOS.
