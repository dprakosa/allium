# Architecture

```
 operator (terminal)                   remote participants (allium serve)
 task, approvals, Ctrl-C, apply        over ConnectOnion, within their grants
           │                                     │
           ▼                                     ▼
┌─ allium: the trusted controller, running as you ───────────────────────────┐
│                                                                            │
│  ConnectOnion agent loop ──────────────────────────────────────────────────┼──▶ model provider
│      │  tools: shell, read_file                                            │
│      ▼                                                                     │
│  session ── authz (grants, decisions) ── journal (hash-chained)            │
│      │                                                                     │
│      ├── sandbox lifecycle (systemd scope, bubblewrap, seccomp)            │
│      └── egress proxy ─────────────────────────────────────────────────────┼──▶ approved public hosts
│                                                                            │
└───────┬─────────────────────────────────────▲──────────────────────────────┘
        │ commands                            │ HTTP(S)_PROXY, the only way out
        ▼                                     │
┌─ sandbox: untrusted ────────────────────────┴──────────────────────────────┐
│  commands and their child processes                                        │
│  workspace overlay: every write lands in the staged upper layer            │
└─────────────────────────────────────┬──────────────────────────────────────┘
                                      │ allium diff, then allium apply DIGEST
                                      ▼
                     your workspace (the overlay's read-only lower layer)
```

## Modules

| Module | Responsibility |
|---|---|
| `allium/cli.py` | The `allium` command: `run`, `serve`, `exec`, `diff`, `apply`, `discard`, `log`, `doctor` |
| `allium/run.py` | A local run: the agent loop in a worker thread, approvals to the operator, interrupt and resume |
| `allium/hosting.py` | A served session: the worker on ConnectOnion's `host()`, participant ownership, the apply request |
| `allium/agent.py` | The worker: a ConnectOnion `Agent` with `shell` and `read_file`, the system prompt, the tool-call journal plugin |
| `allium/authz.py` | Capabilities (`net:HOST[:PORT]`, `apply`), participants and their grants, requests and decisions |
| `allium/proxy.py` | The egress proxy and its host and address rules |
| `allium/session.py` | Sessions: one per workspace, staged state, the live sandbox and proxy, review, apply, discard, the journal |
| `allium/workspace.py` | Git workspace detection, refused layouts, scope from git rules read as data |
| `allium/manifest.py` | Raw-byte manifests of a tree (never following symlinks; failing closed on unreadable entries) |
| `allium/bundle.py` | Change bundles: build, verify, render as a diff (with the changes that act on the host flagged), apply |
| `allium/text.py` | Showing untrusted text on the terminal: escaped in diffs, paths and the journal; stripped from agent prose |
| `allium/profile.py`, `config.py` | Operator configuration, resource budgets, state locations |
| `allium/hostcmd.py` | The only way Allium starts helper processes, always with a constructed environment |
| `allium/audit.py` | The hash-chained journal |
| `allium/sandbox/` | `base.py` (lifecycle, exec, freezer, cleanup), `staged.py` (the workspace overlay sandbox), `view.py` (host view and environment), `launch.py` (enters the sandbox and drops privileges), `netns.py` (the proxy's socket), `seccomp.py`, `systemd.py`, `prereq.py` (`doctor`) |

## A session

1. **Open.** The first `allium exec` or `allium run` in a Git workspace opens a session. It records a raw-byte
   manifest of the in-scope files: tracked files, plus untracked ones that `.gitignore` doesn't ignore. That
   manifest is the "before" of every change.
2. **Work.** Commands run in a sandbox whose workspace is an overlay over the real tree. Writes land in the session's
   upper directory under `$XDG_STATE_HOME/allium/sessions/<id>/`, and changes accumulate across commands.
3. **Review.** `allium diff` freezes the sandbox, compares a manifest of what the sandbox sees with the session-start
   manifest, and stores the result as a change bundle named by its digest. The diff is rendered from the bundle
   itself, with control characters escaped, and ends with the changes that can act on the host once applied
   (direnv, CI, editor tasks, new executables, outward symlinks and similar). Git metadata is never included.
4. **Apply or discard.** `allium apply DIGEST` materialises exactly that bundle, after checking every original. It
   refuses if the staged state or the real tree changed after review. `allium discard` drops the staged state. Either
   way the session closes; its bundles and journal remain.

A workspace has at most one open session, and commands on it take a lock.

## The worker agent

`allium run TASK` keeps one sandbox and one egress proxy for the whole run, so background processes (a dev server)
persist between commands. ConnectOnion runs the agent loop, and Allium's tools are its only powers:

- `shell(command, network=[], reason="")` runs a command in the sandbox. With `network`, it first requests those
  hosts for *this execution*. The request is an `approval_needed` event on the agent's IO. The approver's answer is
  checked against the approver's local grant before anything takes effect. A `once` grant lasts exactly that
  command; a `session` grant lasts the run, up to its expiry.
- `read_file(path)` prints a file, also inside the sandbox.

Ctrl-C interrupts the turn: a running command's cgroup scope is killed, and an unanswered request is abandoned. The
operator can then resume with guidance. The run ends with the changes staged, and a terminal offers diff, apply,
keep or discard.

## Served sessions

`allium serve` hosts the worker with ConnectOnion's `host()`. Only the addresses of configured participants can
connect (`trust="strict"`). The first participant to send a task owns the session. It receives the worker's
capability requests and, after each turn, a request to apply the staged change set. Every answer is checked against
that participant's grant. Without `apply`, the attempt is refused and recorded, and the change set stays staged.
When serving stops, the operator can review and apply it. `examples/supervisor.py` is a complete supervising
participant.

## Capabilities and grants

| Capability | Meaning |
|---|---|
| `net:HOST` | outbound HTTPS (443) and HTTP (80) to `HOST` through the proxy |
| `net:HOST:PORT` | outbound access to one port |
| `apply` | materialise a reviewed change bundle in the real workspace |

A participant has an identity (`local:<user>` for the operator at the terminal, `co:<address>` for a ConnectOnion
participant), the capability patterns it may grant (`net:*.domain` matches subdomains), the widest scope it may
give and how long session grants last. The local operator holds `*`. Every request and decision, including refusals ("identity is not authority: … may not grant
…"), is journalled.

## The journal

`allium log` lists a workspace's sessions, or shows one session's journal. `allium log --verify` checks the hash chain
(optionally against a head hash recorded elsewhere, `--expect-head`) and re-hashes every stored bundle. Record kinds
include `session.open`, `run.start`, `turn.start`/`turn.end`, `agent.tool_call`, `agent.error`, `exec`, `capability.requested`,
`capability.decided`, `capability.refused`, `net.connection`, `net.refused`, `interrupt`, `participant.joined`,
`host.start`, `changes.reviewed`, `changes.applied` and `session.discarded`.

## Configuration and state

| Path | Holds |
|---|---|
| `~/.config/allium/config.toml` | toolchain shares (`ro`, `path`), variables, resource limits, participants |
| `$XDG_DATA_HOME/allium/host/` | the ConnectOnion host key used by `allium serve` |
| `$XDG_STATE_HOME/allium/` | sessions, staged trees, change bundles, journals |
| `$XDG_RUNTIME_DIR/allium/` | per-sandbox scratch (tmpfs), removed at teardown |

None of these are inside a workspace or visible inside a sandbox.
