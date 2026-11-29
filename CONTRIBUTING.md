# Contributing

## Setup

Requires the system packages listed in the [README](README.md#requirements) and [uv](https://github.com/astral-sh/uv).

```bash
uv sync --locked --extra dev   # reproducible development environment
uv run allium doctor           # verify the host can run the sandbox
make check                     # lint, portable tests and package build
make test                      # full suite, including sandbox integration tests
```

Tests marked `sandbox` need bubblewrap and a systemd user session; `make test-unit` runs the portable suite. Run the
full suite for changes under `allium/` or the security boundary. Agent tests use a scripted model, so no API key or
network access is needed.

## Pull requests

- Keep changes focused, and include tests. Security-relevant behaviour needs a test that fails without the change.
- Start subprocesses only through `allium.hostcmd`; never run git or repository-controlled programs outside the
  sandbox.
- Update user-facing documentation and `CHANGELOG.md` when behavior changes.
- `make check` must pass. CI runs it and the sandbox tests (`make test-sandbox`) on every push and pull request.

## Releases

`allium.__version__` is the single source of truth for the package and CLI version. Before tagging a release:

1. replace the development version and move the relevant changelog entries under a dated heading;
2. run `uv lock`, `make check` and the full `make test` on a supported host;
3. build from the tag with `uv build --clear` and publish both artifacts as `allium-sandbox`.

The distribution is named `allium-sandbox`; the import package and executable remain `allium`.
