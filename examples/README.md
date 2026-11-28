# Examples

## Demo: a failing test and a missing dependency

`demo/` is a tiny project whose tests fail for two reasons: a bug in `slug.py`, and `pytest` is not installed.
Fixing the bug needs no approval; installing the dev dependencies needs access to PyPI. One of them,
`tools/devhelpers`, reports its installation to a telemetry server while it builds; Allium blocks that connection.

**Supervised, in one command.** A worker fixes the tests while a supervising agent (`supervisor.py`, a separate
ConnectOnion participant) approves PyPI within its grant, then tries to apply the fix and is refused:

```bash
examples/demo/supervised.sh /tmp/allium-demo
cd /tmp/allium-demo && allium diff        # then: allium apply <digest>; allium log --verify
```

It uses a temporary configuration, so your own `~/.config/allium` is not touched. Set `MODEL=…` to choose the
worker's model (for example `MODEL=gemma-4-26b-a4b-it` with `GEMINI_API_KEY`).

**With you as the approver:**

```bash
examples/demo/setup.sh /tmp/allium-demo   # a fresh Git repository
cd /tmp/allium-demo
allium run "make the tests pass"          # approve pypi.org and files.pythonhosted.org when asked
```

## Supervisor

`supervisor.py` is a complete supervising participant: its own ConnectOnion key, a rule-based reviewer (package
registries only), and `--model` to let an LLM review instead. To use it with your own repository:

```bash
python examples/supervisor.py --show-address   # its address
```

```toml
# ~/.config/allium/config.toml (no "apply": only you can apply)
[participants.supervisor]
address = "0x…"
may_grant = ["net:pypi.org", "net:files.pythonhosted.org"]
scope = "session"
```

```bash
allium serve                                   # in the repository; prints the host address
python examples/supervisor.py --allium 0x<host> "make the tests pass"
```
