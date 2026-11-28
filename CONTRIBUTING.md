# Contributing

Thanks for your interest in Allium.

## Development setup

You need Linux with the prerequisites listed in the [README](README.md#install), Python 3.12+ and
[uv](https://github.com/astral-sh/uv).

```bash
make setup        # .venv with Allium and the dev dependencies, then `allium doctor`
make test         # the full suite, including the sandbox tests
make lint
```

The sandbox tests (marked `sandbox`) need bubblewrap and a systemd user session with delegated cgroups, which hosted
CI runners do not provide. CI runs the rest: `pytest -m "not sandbox"`. Run the full suite locally before sending a
change that touches `allium/sandbox/`, `session.py`, `bundle.py`, `proxy.py` or `agent.py`.

The agent tests use a scripted model (`tests/scripted_llm.py`), so no API key is needed. The staging property test
runs 25 examples by default; `ALLIUM_EXAMPLES=1000 make test` runs a longer pass.

## Guidelines

- Keep changes focused on Allium's purpose: bounded autonomy for agents with a shell. A feature should strengthen
  the boundary, the grants, staged changes or the journal, or make them easier to use.
- Security-relevant behaviour needs a test that would fail without it, ideally checked from inside a real sandbox.
- Start helper processes only through `allium.hostcmd` (a test enforces this).
- Never run git, or any repository-controlled program, on the trusted side.
- `ruff check allium tests` must pass.

## Reporting security issues

Please don't open public issues for vulnerabilities; see [SECURITY.md](SECURITY.md).
