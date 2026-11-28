<div align="center">

# Allium

**Bounded autonomy for AI agents with a shell.**

[![CI](https://github.com/dprakosa/ShellGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/dprakosa/ShellGuard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey)
![License](https://img.shields.io/badge/license-Apache--2.0-green)

</div>

An agent can only do useful work in a repository if it can run real commands. Giving it a shell usually means giving
it all of your authority: your SSH keys and tokens, the rest of your disk, the network, and every file it can write.

Allium lets an agent work autonomously **without** handing over that authority:

- **It works freely inside a boundary.** Commands run in a kernel-enforced sandbox over a *staged* copy of your Git
  repository. Editing, building and testing need no approval.
- **It asks for what it doesn't have.** Outbound access (say, to PyPI) is requested per command and takes effect only
  if the approver's *local* grant covers it.
- **Nothing persists until you apply it.** You review the exact change set and apply it, bound to its digest, or
  discard it.
- **Everything is on the record.** Commands, requests, decisions, network connections and applied changes go into a
  hash-chained journal.

## Install

Allium runs on Linux. It needs bubblewrap 0.8+, libseccomp, a systemd user session with cgroup v2 delegation
(`cpu memory pids`; the default on most current distributions), and Python 3.12+.

```bash
git clone https://github.com/dprakosa/ShellGuard.git allium && cd allium
make setup                    # creates .venv, installs Allium, runs `allium doctor`
```

`allium doctor` checks every prerequisite end to end. It also suggests configuration for toolchains on your `PATH`
that the sandbox cannot see (uv-managed Python, cargo, node), since `$HOME` is empty inside.

## Quick start

In any Git repository:

```bash
co auth                                    # once: ConnectOnion model access
allium run "make the failing tests pass"
```

The agent reads code, edits files and runs the tests without asking. If it needs a dependency, you see exactly which
hosts, the command it is for, and the agent's reason:

```
The agent asks for network access, for one command:
  pypi.org (HTTPS/HTTP), files.pythonhosted.org (HTTPS/HTTP)
Command (context only; what it does depends on the workspace):
  pip install -r requirements-dev.txt
Allow? [o]nce / [s]ession / [N]o:
```

When it finishes, review the staged change set and apply it, keep it staged, or discard it. Ctrl-C interrupts at any
time; you can resume with guidance.

## Core workflow without an agent

The same sandbox and staging work for any command:

```bash
allium exec -- make test                         # sandboxed; changes stay staged across commands
allium exec --net pypi.org --net files.pythonhosted.org -- pip download six
allium diff                                      # the staged change set and its digest
allium apply 3f9c2a1b7e04d6a8                    # apply exactly that change set
allium discard                                   # or drop it
allium log --verify                              # the session's journal, integrity-checked
```

Paths your `.gitignore` ignores (build output, virtualenvs) are never part of a change set.

## Security model

| | |
|---|---|
| **Host** | `/usr` read-only, a curated `/etc`, an empty `$HOME`; no `/run`, `/var` or other users' files. Your SSH keys, tokens and cloud credentials are absent, not merely denied. |
| **Environment** | Constructed from scratch: no inherited secrets, no `LD_PRELOAD`, `PYTHONPATH` or `GIT_CONFIG_*`. |
| **Network** | No route and no DNS. The only way out is Allium's proxy: HTTP/HTTPS to granted hostnames only. IP literals and internal addresses (loopback, private, cloud metadata) are never reachable. |
| **Processes** | Own PID namespace, no capabilities, a seccomp filter, a memory and task budget per session. |
| **Changes** | Staged in an overlay; applied only as an exact, digest-bound change set, without following symlinks. |
| **Authority** | A capability takes effect only if the approver's local grant covers it. |

Details, trust assumptions and what is *not* claimed are in [docs/security.md](docs/security.md). In short:
everything readable inside the sandbox (your repository included) can reach the agent's model provider, the kernel
is shared, and processes running as you outside the sandbox are trusted.

## ConnectOnion

The agent loop runs on [ConnectOnion](https://github.com/openonion/connectonion), which also provides agent identity
and the request, approval, interrupt and resume interaction model. Allium decides what those identities may cause:
*identity answers who a participant is; Allium's local policy answers what that participant is authorised to
cause.* See [docs/connectonion.md](docs/connectonion.md).

## Configuration

Only you decide these; nothing in a repository can change them.

```toml
# ~/.config/allium/config.toml
[sandbox]
ro = ["~/.local/share/uv/python", "~/.cargo"]   # read-only shares for toolchains
path = ["~/.cargo/bin"]                          # prepended to PATH inside
[sandbox.env]
CI = "1"                                         # explicit values only; visible to the agent
[limits]
memory = "50%"                                   # session memory budget: share of RAM, or e.g. "6G"
timeout = 600                                    # seconds per command
```

## Limitations

- Linux only (x86_64), with systemd and cgroup v2.
- Ordinary Git repositories only. Submodules, linked worktrees, nested repositories, sparse checkouts, split index
  and SHA-256 repositories are refused.
- Network access is HTTP and HTTPS through the proxy; tools that ignore proxy settings get none, and SSH remotes
  don't work.
- Approvals come from the operator at the terminal. Remote participants over ConnectOnion, such as a supervising
  agent with its own narrow grant, are on the [roadmap](docs/architecture.md#roadmap).

## Documentation

- [Architecture](docs/architecture.md): components, sessions, change bundles, capabilities, the journal.
- [Security model](docs/security.md): what is enforced, by what, and what is not claimed.
- [ConnectOnion integration](docs/connectonion.md): the interaction model and known ConnectOnion limitations.
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)

## License

[Apache-2.0](LICENSE)
