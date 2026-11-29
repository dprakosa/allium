# Allium

A sandbox for autonomous coding agents.

[![CI](https://github.com/dprakosa/allium/actions/workflows/ci.yml/badge.svg)](https://github.com/dprakosa/allium/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/allium-sandbox)](https://pypi.org/project/allium-sandbox/)
![License](https://img.shields.io/badge/license-Apache--2.0-green)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey)

Run AI coding agents without giving them your machine. Allium isolates execution, controls network access, and
stages repository changes for review before they reach your working tree.

![Allium terminal demonstration](https://github.com/dprakosa/allium/raw/main/docs/demo.gif)

<sub>Live agent execution: an approved dependency installation, a blocked outbound connection, and a reviewed change
set.</sub>

## Features

- **Staged execution**: edit, build and test without touching your working tree.
- **Isolation**: bubblewrap, seccomp and cgroups.
- **Network approvals**: denied by default, allowed per command and host.
- **Delegated supervision**: scoped approvals from humans or other agents.
- **Audit trail**: hash-chained records of execution and approvals.

Built on [ConnectOnion](https://github.com/openonion/connectonion), with remote supervision through the
[OIP-0001](https://open-interaction-protocol.vercel.app/proposal) interaction model. See the
[integration documentation](https://github.com/dprakosa/allium/blob/main/docs/connectonion.md).

## Requirements

- Linux (x86_64) with systemd and cgroup v2
- bubblewrap ≥ 0.11 and libseccomp
- Python ≥ 3.12

`sudo apt install bubblewrap` (Ubuntu 25.04+, Debian 13+) or `sudo dnf install bubblewrap` (Fedora 43+). Older
releases ship a bubblewrap without overlay mounts.

## Quickstart

```bash
uv tool install allium-sandbox --with-executables-from connectonion
co auth                        # sign in for ConnectOnion's models
allium doctor

cd your-project
allium run "make the failing tests pass"

allium diff                    # review the changes and print their digest
allium apply <digest>          # apply them
```

## Usage

```bash
allium run "..."                                            # ConnectOnion models (co auth)
allium run --model gpt-6-luna "..."                         # OpenAI (OPENAI_API_KEY)
allium run --model gemma-4-26b-a4b-it "..."                 # Google AI Studio (GEMINI_API_KEY)

allium exec -- make test                                    # run a command yourself (changes stay staged)
allium exec --net pypi.org --net files.pythonhosted.org -- pip download six

allium discard                                              # drop the staged changes
allium log --verify                                         # check the journal
```

Provider keys are read from the environment or from `~/.co/keys.env`.

Let a supervising agent drive the worker over ConnectOnion. It can approve what its grant allows, but only you can
apply changes unless you grant it `apply`:

```bash
allium serve                                                # prints its ConnectOnion address
python examples/supervisor.py --allium 0x<address> "..."
```

[examples/](https://github.com/dprakosa/allium/blob/main/examples/README.md) has a demo repository that walks through both.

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

See the [security model](https://github.com/dprakosa/allium/blob/main/docs/security.md) for the threat model, isolation guarantees and known limitations. Report
vulnerabilities as described in [SECURITY.md](https://github.com/dprakosa/allium/blob/main/SECURITY.md).

## Documentation

- [Architecture](https://github.com/dprakosa/allium/blob/main/docs/architecture.md)
- [Security model](https://github.com/dprakosa/allium/blob/main/docs/security.md)
- [ConnectOnion integration](https://github.com/dprakosa/allium/blob/main/docs/connectonion.md)

## Contributing

See [CONTRIBUTING.md](https://github.com/dprakosa/allium/blob/main/CONTRIBUTING.md).

## License

[Apache-2.0](https://github.com/dprakosa/allium/blob/main/LICENSE)
