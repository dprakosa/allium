# Allium

![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![License](https://img.shields.io/badge/license-Apache--2.0-green)

Run AI coding agents without giving them your machine. Allium runs the agent in a sandbox on a staged copy of your
Git repository, asks before it uses the network, and changes nothing until you apply the result.

![allium run with a live model: PyPI is granted, a dependency's request to another server is blocked, and the fix is applied after review](docs/demo.gif)

<sub>A real `allium run`: PyPI is granted for the install, a dependency's request to another server is blocked, and
the fix is applied after review.</sub>

## Features

- **Staged changes**: the agent works on a copy; you review the diff and apply it.
- **Sandboxed**: no access to your home directory, credentials, processes or network (bubblewrap, seccomp, cgroups).
- **Network on request**: approved per command and per host, through an egress proxy.
- **Remote supervision**: [ConnectOnion](https://github.com/openonion/connectonion) agents or people can drive a
  session using the [OIP-0001](docs/connectonion.md#the-interaction-model) interaction model, within the grants you
  give them.
- **Audit log**: a hash-chained journal of every command, decision and applied change.

## Install

Requires Linux with systemd and cgroup v2, bubblewrap ≥ 0.8, libseccomp and Python ≥ 3.12.

```bash
uv tool install git+https://github.com/dprakosa/allium
allium doctor
```

## Usage

```bash
allium run "make the failing tests pass"
allium run --model gpt-6-luna "make the failing tests pass"
```

Models: `co/…` (`co auth`), `gpt-…` (`OPENAI_API_KEY`), or `gemini-…` and `gemma-…` (`GEMINI_API_KEY`).

Run commands in the sandbox yourself:

```bash
allium exec -- make test                       # changes stay staged
allium exec --net pypi.org -- pip download six
allium diff                                    # review
allium apply <digest>                          # apply exactly what you reviewed
allium discard
allium log --verify
```

Let another agent supervise over ConnectOnion. It can approve only what its grant allows:

```bash
allium serve                                   # prints the host address
python examples/supervisor.py --allium 0x<host> "make the failing tests pass"
```

See [examples/](examples/README.md) for a demo repository.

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

[Architecture](docs/architecture.md) · [Security model](docs/security.md) ·
[ConnectOnion integration](docs/connectonion.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
