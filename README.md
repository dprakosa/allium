# Allium

A sandbox for autonomous coding agents.

[![CI](https://github.com/dprakosa/allium/actions/workflows/ci.yml/badge.svg)](https://github.com/dprakosa/allium/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![License](https://img.shields.io/badge/license-Apache--2.0-green)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey)

Run AI coding agents against your repository without giving them unrestricted access to your machine. Allium isolates
execution, mediates network access, and stages every change for review before it reaches your working tree.

![Allium terminal demonstration](docs/demo.gif)

<sub>Live agent execution: an approved dependency installation, a blocked outbound connection, and a reviewed change
set.</sub>

## How it works

```
agent ── commands ──▶ sandbox: a staged copy of your repository
                        │
                        ├── network ──▶ egress proxy ──▶ approved hosts only
                        │
                        └── changes ──▶ allium diff ──▶ allium apply ──▶ your working tree

every command, approval, connection and applied change ──▶ hash-chained journal
```

## Features

- **Staged execution**: agents edit, build and test in an isolated copy of your repository. Review changes before
  applying them.
- **Process isolation**: Linux sandboxing with bubblewrap, seccomp and cgroups, with restricted filesystem and
  process access.
- **Controlled network access**: outbound connections are denied by default and mediated by host-scoped approvals.
- **Delegated supervision**: humans and other agents can supervise sessions within explicitly configured grants.
- **Auditable execution**: a hash-chained journal records commands, approvals, network connections and applied
  changes.

Built on [ConnectOnion](https://github.com/openonion/connectonion) for the agent loop, identities and remote
participants; supervision follows the OIP-0001 interaction model. See
[ConnectOnion integration](docs/connectonion.md).

## Requirements

- Linux (x86_64) with systemd and cgroup v2
- bubblewrap ≥ 0.8 and libseccomp
- Python ≥ 3.12

## Quickstart

```bash
uv tool install git+https://github.com/dprakosa/allium
allium doctor

cd your-project
allium run "make the failing tests pass"

allium diff
allium apply <digest>
```

## Usage

Choose a model:

```bash
allium run "..."                                # ConnectOnion models (co auth)
allium run --model gpt-6-luna "..."             # OpenAI (OPENAI_API_KEY)
allium run --model gemini-3.8-flash "..."       # Google AI Studio (GEMINI_API_KEY)
```

Run commands in the sandbox yourself:

```bash
allium exec -- make test                        # changes stay staged
allium exec --net pypi.org -- pip download six
allium diff                                     # review the staged changes
allium apply <digest>                           # apply exactly what you reviewed
allium discard                                  # or throw it away
allium log --verify                             # check the journal
```

Let a supervising agent drive the worker over ConnectOnion. It can approve what its grant allows, but only you can
apply changes unless you grant it `apply`:

```bash
allium serve                                    # prints the host address
python examples/supervisor.py --allium 0x<host> "make the failing tests pass"
```

[examples/](examples/README.md) has a demo repository that walks through both.

## Configuration

`~/.config/allium/config.toml`:

```toml
[sandbox]
ro = ["~/.cargo"]          # extra read-only paths, e.g. toolchains
path = ["~/.cargo/bin"]

[limits]
memory = "50%"             # of RAM, or e.g. "6G"
timeout = 600              # seconds per command

[participants.supervisor]  # who may join `allium serve`, and what they may grant
address = "0x…"            # their ConnectOnion address
may_grant = ["net:pypi.org", "net:files.pythonhosted.org"]
```

## Documentation

- [Architecture](docs/architecture.md)
- [Security model](docs/security.md)
- [ConnectOnion integration](docs/connectonion.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
