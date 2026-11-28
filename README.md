<div align="center">

# Allium

**Bounded autonomy for agents with a shell.**

[![CI](https://github.com/dprakosa/ShellGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/dprakosa/ShellGuard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![Platform](https://img.shields.io/badge/platform-Linux%20x86__64-lightgrey)
![License](https://img.shields.io/badge/license-Apache--2.0-green)

</div>

An autonomous agent can do useful shell work only if it can run real commands. Giving it a shell usually means
giving it all of your authority: your SSH keys and tokens, the rest of your disk, the network, and every file it can
write. Allium separates the two.

- **The agent works autonomously** inside a kernel-enforced sandbox over a *staged* copy of your Git workspace.
  Ordinary work inside that boundary needs no approval.
- **Your credentials and host state are out of reach.** The sandbox sees an allowlisted view of the host, an empty
  home directory, no network, and an environment constructed from scratch.
- **Nothing persists until you say so.** Every change stays staged. You review the exact change set and apply it,
  bound to its digest, or discard it.
- **Capabilities are granted, not assumed.** When the agent needs something it doesn't have, such as outbound
  access to PyPI, it asks. The grant takes effect only if the approver's *local* grant covers it, for one command or
  for the session.
- **Everything is on the record.** Commands, capability requests and decisions, network connections, reviews and
  applied changes go into a hash-chained journal.

*Identity answers who a participant is; Allium's local policy answers what that participant is authorised to
cause.* The agent loop runs on [ConnectOnion](https://github.com/openonion/connectonion).

## Status

Implemented: the staged sandbox, the worker agent (ConnectOnion), capability grants with the local operator as
approver, and the egress proxy. Next ([design](docs/design.md)): remote ConnectOnion participants, such as a
supervising agent that may approve only within its locally configured grant and cannot apply changes.

## Quick start

**Requirements:**
- Linux x86_64 with bubblewrap 0.8+ and libseccomp;
- a systemd user session with cgroup v2 (`cpu memory pids` delegated);
- Python 3.12+ and [uv](https://github.com/astral-sh/uv).

```bash
git clone https://github.com/dprakosa/ShellGuard.git && cd ShellGuard
make setup                                  # venv, install, `allium doctor`
```

In any ordinary Git repository, let the agent work:

```bash
allium run "make the failing tests pass"    # works autonomously; asks you before reaching the network
```

It edits and runs tests without asking. If it needs a dependency, you see the exact hosts, the command (as context)
and its reason, and allow it once, for the session, or not at all. At the end you review the staged change set and
apply it, keep it staged, or discard it. `--model` picks the ConnectOnion model (`co auth` once).

Or drive the sandbox yourself:

```bash
allium exec -- make test                # runs sandboxed; every change stays staged
allium exec --net pypi.org --net files.pythonhosted.org -- pip download six   # outbound access for one command
allium exec -- sh -c 'cat ~/.ssh/id_ed25519; curl -sS https://example.com'   # neither works inside
allium diff                             # the staged change set, rendered from the stored bundle, and its digest
allium apply 3f9c2a1b7e04d6a8           # apply exactly that change set (or: allium discard)
allium log --verify                     # the session's hash-chained journal, and every stored change set
```

Changes accumulate across `exec` calls until they are applied or discarded. Paths your `.gitignore` ignores (build
output, virtualenvs) are never part of a change set.

## What is enforced

| | |
|---|---|
| **Host view** | `/usr` read-only, a curated `/etc` (CA certificates, linker and locale files; synthesised `passwd`/`group`/`hosts`), an empty tmpfs `$HOME`, no `/run`, `/var`, `/opt` or other users' homes. Absent, not merely denied. |
| **Environment** | constructed from scratch: no inherited tokens or API keys, no `LD_PRELOAD`, `PYTHONPATH`, `BASH_ENV` or `GIT_CONFIG_*`. Allium's own helper processes get a constructed environment too. |
| **Network** | no route and no DNS. The only way out is Allium's proxy: outbound HTTP/HTTPS to hostnames granted for one command or for the session. IP literals and internal addresses (loopback, private, link-local, metadata) are never reachable, granted or not. Host loopback services are unreachable. |
| **Authority** | the agent's two tools run only inside the sandbox. A capability takes effect only if the approver's local grant covers it; the local operator holds all of them. `apply` needs the `apply` grant. Approval prompts show the facts first and the agent's text last, with terminal control sequences stripped. |
| **Processes** | own PID namespace, no capabilities, `NO_NEW_PRIVS`, one seccomp profile (no mount, namespaces, ptrace, bpf, keyrings, modules, io_uring). The agent can manage its own processes; it cannot see or signal yours. |
| **Resources** | a session budget of half of physical RAM by default (no swap), 4096 tasks, a per-command timeout; background processes never outlive the session. OOM kills are explained. |
| **Staging** | the workspace is an overlay: writes land in a staged layer. Changes are detected by diffing raw-byte manifests of the frozen sandbox view. Git rules are read as data; no git command runs on the trusted side. |
| **Apply** | only an exact, digest-bound change bundle; every original is checked first, symlinks are never followed, writes are journalled and rolled back on error. `.git/` is never written. |

**Not claimed:** protection against kernel exploits (the kernel is shared), confidentiality of the workspace itself
(everything readable inside the sandbox can reach the agent's model), or protection against other processes running
as your user outside the sandbox. Unsupported repository layouts (submodules, linked worktrees, nested repositories,
sparse checkouts, split index, SHA-256 repositories) are refused rather than handled. The full security model is in
[`docs/design.md`](docs/design.md#3-security-model).

## Configuration

Only you decide these; nothing in the workspace can change them.

```toml
# ~/.config/allium/config.toml
[sandbox]
ro = ["~/.local/share/uv/python", "~/.cargo"]   # read-only shares (toolchains); refused if they hold sockets
path = ["~/.cargo/bin"]                          # prepended to PATH inside
[sandbox.env]
CI = "1"                                         # explicit values only; visible inside
[limits]
memory = "50%"                                   # session budget: share of RAM, or e.g. "6G"
timeout = 600                                    # seconds per command
```

`allium doctor` checks every prerequisite end to end, prints the effective budget, and suggests `ro`/`path`
entries for toolchains on your `PATH` that the sandbox cannot see.

## Development

```bash
make test                                   # the full suite (needs the sandbox prerequisites)
.venv/bin/pytest -m "not sandbox"           # the unit tests CI runs
ALLIUM_EXAMPLES=1000 .venv/bin/pytest tests/test_staging_property.py   # a longer property run
.venv/bin/ruff check allium tests
```

## Documentation

- [docs/design.md](docs/design.md): product direction, security model, capabilities and phases.
- [docs/spikes/p1a-report.md](docs/spikes/p1a-report.md): the security spikes behind the sandbox's design decisions.
- [docs/oip.md](docs/oip.md): how Allium uses ConnectOnion and the OIP-0001 interaction model, with integration
  notes.
- [docs/research/](docs/research): the v0.1 explained-denials study (historical; reproducible from the tag
  `v0.1-study`).
- [CHANGELOG.md](CHANGELOG.md).

## Acknowledgements

- [ConnectOnion](https://github.com/openonion/connectonion): the agent framework and protocol the next phases build on.
- The sandbox follows Aaron Xie's
  [*Our Agent's Test Suite Wrote to the Real Home Directory*](https://www.linkedin.com/pulse/our-agents-test-suite-wrote-real-home-directory-damage-aaron-xie-reqqc):
  controls enforced outside the program.
- The interaction model follows the [OIP-0001 draft](https://open-interaction-protocol.vercel.app/proposal).

## License

[Apache-2.0](LICENSE)
