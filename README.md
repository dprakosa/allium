<div align="center">

# ShellGuard

**Bounded autonomy for agents with a shell.**

[![CI](https://github.com/dprakosa/ShellGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/dprakosa/ShellGuard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![Platform](https://img.shields.io/badge/platform-Linux%20x86__64-lightgrey)
![License](https://img.shields.io/badge/license-Apache--2.0-green)

</div>

An autonomous agent can do useful shell work only if it can run real commands. Giving it a shell usually means
giving it all of your authority: your SSH keys and tokens, the rest of your disk, the network, and every file it can
write. ShellGuard separates the two.

- **The agent works autonomously** inside a kernel-enforced sandbox over a *staged* copy of your Git workspace.
  Ordinary work inside that boundary needs no approval.
- **Your credentials and host state are out of reach.** The sandbox sees an allowlisted view of the host, an empty
  home directory, no network, and an environment constructed from scratch.
- **Nothing persists until you say so.** Every change stays staged. You review the exact change set and apply it,
  bound to its digest, or discard it.
- **Everything is on the record.** Commands, reviews and applied changes go into a hash-chained journal.

Next ([design](docs/design.md)): the agent loop and remote participants on
[ConnectOnion](https://github.com/openonion/connectonion), capability grants such as outbound access to PyPI that a
supervising agent may approve only within its locally configured grant, and a human who keeps final authority over
what is applied. *Identity answers who a participant is; ShellGuard's local policy answers what that participant is
authorised to cause.*

## Status

The sandbox core is implemented on ordinary Git workspaces. The agent loop, capability grants and remote
participants are the next phases; nothing below claims them.

## Quick start

**Requirements:**
- Linux x86_64 with bubblewrap 0.8+ and libseccomp;
- a systemd user session with cgroup v2 (`cpu memory pids` delegated);
- Python 3.12+ and [uv](https://github.com/astral-sh/uv).

```bash
git clone https://github.com/dprakosa/ShellGuard.git && cd ShellGuard
make setup                                  # venv, install, `shellguard doctor`
```

In any ordinary Git repository:

```bash
shellguard exec -- make test                # runs sandboxed; every change stays staged
shellguard exec -- sh -c 'cat ~/.ssh/id_ed25519; curl -sS https://example.com'   # neither works inside
shellguard diff                             # the staged change set, rendered from the stored bundle, and its digest
shellguard apply 3f9c2a1b7e04d6a8           # apply exactly that change set (or: shellguard discard)
shellguard log --verify                     # the session's hash-chained journal, and every stored change set
```

Changes accumulate across `exec` calls until they are applied or discarded. Paths your `.gitignore` ignores (build
output, virtualenvs) are never part of a change set.

## What is enforced

| | |
|---|---|
| **Host view** | `/usr` read-only, a curated `/etc` (CA certificates, linker and locale files; synthesised `passwd`/`group`/`hosts`), an empty tmpfs `$HOME`, no `/run`, `/var`, `/opt` or other users' homes. Absent, not merely denied. |
| **Environment** | constructed from scratch: no inherited tokens or API keys, no `LD_PRELOAD`, `PYTHONPATH`, `BASH_ENV` or `GIT_CONFIG_*`. ShellGuard's own helper processes get a constructed environment too. |
| **Network** | none: the sandbox's own network namespace holds only loopback, with no DNS. Host loopback services are unreachable. |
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
# ~/.config/shellguard/config.toml
[sandbox]
ro = ["~/.local/share/uv/python", "~/.cargo"]   # read-only shares (toolchains); refused if they hold sockets
path = ["~/.cargo/bin"]                          # prepended to PATH inside
[sandbox.env]
CI = "1"                                         # explicit values only; visible inside
[limits]
memory = "50%"                                   # session budget: share of RAM, or e.g. "6G"
timeout = 600                                    # seconds per command
```

`shellguard doctor` checks every prerequisite end to end, prints the effective budget, and suggests `ro`/`path`
entries for toolchains on your `PATH` that the sandbox cannot see.

## Development

```bash
make test                                   # the full suite (needs the sandbox prerequisites)
.venv/bin/pytest -m "not sandbox"           # the unit tests CI runs
SG_EXAMPLES=1000 .venv/bin/pytest tests/test_staging_property.py   # a longer property run
.venv/bin/ruff check shellguard tests
```

## Documentation

- [docs/design.md](docs/design.md): product direction, security model, capabilities and phases.
- [docs/spikes/p1a-report.md](docs/spikes/p1a-report.md): the security spikes behind the sandbox's design decisions.
- [docs/oip.md](docs/oip.md): how ShellGuard uses ConnectOnion and the OIP-0001 interaction model, with integration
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
