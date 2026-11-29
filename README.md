# Allium

![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![License](https://img.shields.io/badge/license-Apache--2.0-green)

Run AI coding agents without giving them your machine. Allium sandboxes the agent on a staged copy of your Git
repository, asks before it uses the network, and changes nothing until you apply the result.

![allium run with a live model: it asks for PyPI, a dependency's install script tries to reach another server and is blocked, the tests pass, and the change is applied only after review](docs/demo.gif)

<sub>A real `allium run`: the agent gets PyPI for the install; a dependency's install script tries to reach another server and is blocked. Your files change only when you apply.</sub>

## Features

- **Staged workspace**: the agent edits, builds and tests freely; your files change only when you apply the reviewed
  change set.
- **Isolation**: no access to your home directory, credentials, host processes or network (bubblewrap, seccomp,
  cgroups).
- **Network on request**: outbound access is approved per command and per host, through an egress proxy.
- **Remote supervision**: other ConnectOnion agents or people can drive a session over the
  [OIP-0001](docs/connectonion.md#the-interaction-model) interaction model; their approvals count only within the
  grants you configured for them.
- **Local authority**: every approval is checked against your local grants, whoever gives it.
- **Audit log**: a hash-chained journal of commands, approvals, network connections and applied changes.
- Built on [ConnectOnion](https://github.com/openonion/connectonion).

## Requirements

- Linux (x86_64) with systemd and cgroup v2
- bubblewrap ≥ 0.8 and libseccomp
- Python ≥ 3.12

## Installation

```bash
uv tool install git+https://github.com/dprakosa/allium
allium doctor
```

## Usage

Let an agent work on a task:

```bash
allium run "make the failing tests pass"                            # ConnectOnion models (co auth)
GEMINI_API_KEY=... allium run --model gemma-4-26b-a4b-it "..."      # or a Google AI Studio key
```

Or run commands in the sandbox yourself:

```bash
allium exec -- make test                  # changes stay staged
allium exec --net pypi.org -- pip download six
allium diff                               # review the staged changes
allium apply <digest>                     # apply exactly what you reviewed
allium discard                            # or throw it away
allium log --verify                       # check the journal
```

Let a supervising agent drive the worker over ConnectOnion. It can approve what its grant allows, but only you can
apply changes unless you grant it `apply`:

```bash
allium serve                              # prints the host address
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
