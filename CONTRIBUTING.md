# Contributing

## Setup

Requires the system packages listed in the [README](README.md#requirements) and [uv](https://github.com/astral-sh/uv).

```bash
make setup    # .venv with dev dependencies, then `allium doctor`
make test     # full test suite
make lint     # ruff
```

Tests marked `sandbox` need bubblewrap and a systemd user session, which CI runners lack; CI runs
`pytest -m "not sandbox"`. Please run the full suite locally for changes under `allium/`. Agent tests use a scripted
model, so no API key is needed.

## Pull requests

- Keep changes focused, and include tests. Security-relevant behaviour needs a test that fails without the change.
- Start subprocesses only through `allium.hostcmd`; never run git or repository-controlled programs outside the
  sandbox.
- `make lint` must pass.
