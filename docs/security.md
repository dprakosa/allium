# Security model

Allium lets an autonomous agent do shell work without implicitly giving it the operator's authority. This document
states what is enforced, by which mechanism, and what is not claimed. To report a vulnerability, see
[SECURITY.md](../SECURITY.md).

## The boundary

The trusted **controller** (the `allium` process, running as you) drives an untrusted **sandbox**. The controller
treats all of these as untrusted input: the model's output (tool calls), workspace contents (which can carry prompt
injection), sandboxed command output, requests arriving at the egress proxy, and answers from participants.

The agent loop runs in the controller, but its only powers are two tools, `shell` and `read_file`, and both execute
inside the sandbox.

## Principles

1. **Sandbox-readable means model-readable.** Command output goes to the model provider unfiltered. A read-only
   mount protects integrity, not confidentiality, so every path, variable or socket exposed to the sandbox is a
   confidentiality decision.
2. **Identity is not authority.** Knowing *who* approved something is not enough: a capability takes effect only if
   that approver's local grant covers it.
3. **The agent cannot weaken the controls.** Grants, configuration, state and the journal live outside the
   workspace and are never mounted into the sandbox. Nothing in the repository can grant authority.
4. **Approvals mean something.** Requests exist only for capability escalation (network access) and persistent
   effects (`apply`), never for work already inside the boundary.
5. **The kernel is the wall.** Allium does not classify command strings for security.

## What is enforced

| Area | Control |
|---|---|
| Host filesystem | An allowlisted view: `/usr` read-only, a curated `/etc` (CA certificates, linker and locale files; synthesised `passwd`, `group` and `hosts`), an empty tmpfs `$HOME`, tmpfs `/tmp`, the sandbox's own `/proc` and `/dev`. `/run`, `/var`, `/opt`, `/srv`, `/mnt` and other users' homes are absent, not denied. |
| Shared paths | `--ro PATH` (or `ro` in the config) is canonicalised; `/`, `$HOME`, parents of secret directories and paths inside them are refused. A tree containing sockets, FIFOs or device nodes is refused, because a read-only mount does not stop `connect()` on a socket or writes to a FIFO. Binds are `nosuid,nodev`. |
| Environment | Every command starts from a constructed environment. No inherited tokens or API keys, no `LD_PRELOAD`, `PYTHONPATH`, `BASH_ENV` or `GIT_CONFIG_*`. Allium's own helper processes (`systemd-run`, `systemctl`, `bwrap`, the launcher) also get a constructed environment; a test fails if any code starts a process another way. |
| Network | The sandbox has its own network namespace with only loopback and no DNS. The only way out is the egress proxy (below). Host loopback services are unreachable. |
| Processes | Own PID namespace; no capabilities; `NO_NEW_PRIVS`; one seccomp profile denying mount, namespace creation, ptrace and cross-process memory access, file-handle opens (`open_by_handle_at`), bpf, keyrings, modules, io_uring, kexec and reboot. The agent can manage its own processes; it cannot see or signal yours. |
| Resources | Each session gets a cgroup v2 slice. The memory budget defaults to half of physical RAM, with no swap; there is a task limit of 4096 and a per-command timeout. Background processes never outlive the session. OOM kills are reported with the limit that caused them. |
| Workspace | An overlay: the real tree is the read-only lower layer, so every write is staged. |
| Persistent changes | Only an exact, digest-bound change bundle can be applied (see below). Git metadata (`.git` at any depth, including nested repositories and gitfiles) is never written. |
| Authority | A capability takes effect only if the approver's local grant covers it. Identity always comes from the authenticated session (the local user, or the address ConnectOnion verified), never from session state a participant sends. The local operator holds every capability, including `apply`. Remote participants (`allium serve`) are admitted only by configured ConnectOnion address and hold only their configured grant; the first to send a task owns the session. |
| Journal | Every command, capability request, decision, network connection or refusal, review and applied change is appended to a hash-chained journal outside the sandbox. |

### The egress proxy

Outbound access is HTTP and HTTPS only, through a proxy whose listening socket lives in the sandbox's network
namespace while its logic runs in the controller.

- Destinations must be hostnames. IP literals are refused in every form: decimal, octal, hex, bracketed and
  IPv4-mapped.
- A hostname must be granted, for one command or for the session. `net:HOST` covers HTTPS on 443 and HTTP on 80;
  other ports must be named. `*.domain` patterns in grants match subdomains only.
- Names are resolved by the controller. Only public addresses are used, and the proxy connects to the exact address
  it checked. Loopback, private, link-local (including cloud metadata), CGNAT, ULA and multicast addresses are never
  reachable, granted or not, including when embedded in a NAT64 address.
- A TLS ClientHello whose SNI names another host closes the tunnel (defence in depth). Plain HTTP must use
  absolute-form requests with a matching `Host` header, one request per connection.
- When a `once` grant's command ends, the tunnels it opened are closed.
- Refusals are explained in the 403 status line and in the agent's tool result.

**Limits of this guarantee:** the proxy restricts which hostnames' public addresses and ports are reachable, not the
HTTP request inside TLS. On a CDN whose addresses are shared, a client can reach another tenant with a different
`Host` header. A granted destination can receive anything the agent sends it, including workspace contents. Tools
that ignore `HTTP(S)_PROXY` get no network.

### Change bundles and `apply`

`allium diff` captures the staged changes while the sandbox is frozen (cgroup freezer) and stores them as a canonical
bundle. The bundle holds every affected path, its operation, the original hash and mode, and the final bytes, mode or
symlink target. The approval binds to the bundle's SHA-256 digest. `allium apply DIGEST`:

1. verifies the digest and every stored blob;
2. checks every original against the real tree before writing anything, and refuses on any mismatch;
3. writes without following symlinks: every parent is opened with `O_NOFOLLOW` relative to the workspace's directory
   descriptor, so a bundle cannot write through a symlink, even one it creates itself;
4. journals progress, writes each file to a temporary file and renames it into place, and rolls back on error;
5. re-hashes every written path.

Review shows the change set as it is: file names, contents and symlink targets are printed with control,
bidi and zero-width characters escaped, so escape sequences cannot hide lines from the reviewer. Changes that can act
on your machine once applied are listed at the end of the diff: files host tools read or run (`.envrc`, CI workflows,
editor and dev-container tasks, `.gitattributes`, `.gitmodules`, hook managers, npm configuration), files that become
executable, symlinks pointing outside the repository, and directories shaped like a Git repository.

Capture fails closed: an unreadable path stops it, rather than looking like a deletion. Paths ignored by
`.gitignore` are never part of a change set. Git metadata is read as data; no git command runs on the trusted side,
so repository-defined hooks, filters and config never execute there.

## Claims, by layer

| Layer | Enforces | Does not claim |
|---|---|---|
| Kernel and sandbox | What exists, what is writable, the process view, the network namespace, syscalls, memory, task and time ceilings, the environment | Protection against kernel exploits (the kernel is shared, and seccomp only reduces the attack surface); a disk quota: staged files live under your state directory and can fill its filesystem |
| Controller | The proxy's destination rules; staged changes reach the real tree only through `apply`; the agent's tool surface | Control over what the agent does inside its boundary, such as rewriting its staged copy |
| Authorisation | The approver's grant covers every capability; scope; expiry; `once` grants consumed by one execution; `apply` bound to a bundle digest | That approvers judge well, or that a reviewed change is harmless once applied: flagged changes still need reading |
| Journal | Editing, reordering or truncating records is detected relative to a head hash someone keeps | Protection against other processes running as you outside the sandbox, which could rewrite the journal and its chain |

## Trust assumptions

- Your user account and the `allium` process are trusted.
- Package-managed files under `/usr` and the curated `/etc` set are not secret.
- The workspace, including its git history, is readable by the agent and therefore reaches its model provider.
  `allium exec` and `allium run` name files that look like secrets (`.env`, `*.pem`, …) when a session starts.
- Concurrent edits to the real workspace during a session are unsupported. They are detected at review and apply
  time, but the agent's view of them is undefined.
