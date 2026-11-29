# Allium

A sandbox for autonomous coding agents.

[![CI](https://github.com/dprakosa/allium/actions/workflows/ci.yml/badge.svg)](https://github.com/dprakosa/allium/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![License](https://img.shields.io/badge/license-Apache--2.0-green)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey)

Run AI coding agents without giving them your machine. Allium isolates execution, controls network access, and
stages repository changes for review before they reach your working tree.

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
- **Process isolation**: Linux sandboxing through bubblewrap, seccomp and cgroups; restricted filesystem and process
  access.
- **Controlled network access**: outbound connections are denied by default and mediated by host-scoped approvals.
- **Delegated supervision**: humans and other agents can supervise sessions within explicitly configured grants.
- **Auditable execution**: a hash-chained journal records commands, approvals, network connections and applied
  changes.

Built on [ConnectOnion](https://github.com/openonion/connectonion), with remote supervision through the OIP-0001
interaction model. See the [integration documentation](docs/connectonion.md).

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

allium diff                    # review the change set; prints its digest
allium apply <digest>          # apply exactly that change set
```

## Usage

### Running an agent

```bash
allium run "make the failing tests pass"                    # ConnectOnion models (co auth)
allium run --model gpt-6-luna "..."                         # OpenAI (OPENAI_API_KEY)
allium run --model gemma-4-26b-a4b-it "..."                 # Google AI Studio (GEMINI_API_KEY)
```

### Running commands directly

```bash
allium exec -- make test                                    # changes stay staged
allium exec --net pypi.org --net files.pythonhosted.org -- pip download six
```

### Reviewing changes

```bash
allium diff                    # review the staged changes
allium apply <digest>          # apply exactly what you reviewed
allium discard                 # or throw it away
allium log --verify            # check the journal
```

### Remote supervision

A supervising agent drives the worker over ConnectOnion. It can approve what its grant allows, but only you can
apply changes unless you grant it `apply`:

```bash
allium serve                   # prints its ConnectOnion address
python examples/supervisor.py --allium 0x<address> "make the failing tests pass"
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

## Security

Allium uses Linux isolation primitives and shares the host kernel. Paths you share with `--ro` and network
destinations you approve extend the sandbox's trust boundary, and anything the sandbox can read, including your
repository, can reach the model provider.

See the [security model](docs/security.md) for the threat model, isolation guarantees and known limitations. Report
vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Documentation

- [Architecture](docs/architecture.md)
- [Security model](docs/security.md)
- [ConnectOnion integration](docs/connectonion.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[Apache-2.0](LICENSE)
