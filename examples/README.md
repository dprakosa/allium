# Examples

## Demo: a failing test and a missing dependency

`demo/` is a tiny project whose tests fail for two reasons: a bug in `slug.py`, and `pytest` is not installed.
Fixing the bug needs no approval; installing pytest needs access to PyPI.

```bash
examples/demo/setup.sh /tmp/allium-demo        # creates a fresh Git repository
cd /tmp/allium-demo
```

**With you as the approver:**

```bash
allium run "make the tests pass"               # approve pypi.org and files.pythonhosted.org when asked
```

**With a supervising agent:**

```bash
python examples/supervisor.py --show-address   # the supervisor's ConnectOnion address
```

Add it to `~/.config/allium/config.toml`, without `apply`:

```toml
[participants.supervisor]
address = "0x…"
may_grant = ["net:pypi.org", "net:files.pythonhosted.org"]
scope = "session"
```

```bash
allium serve                                   # in /tmp/allium-demo; prints the host address
python examples/supervisor.py --allium 0x<host> "make the tests pass"
```

The supervisor approves PyPI and then tries to apply the fix; Allium grants the first and refuses the second. Stop
`allium serve`, review the change set and apply it yourself. `allium log` shows who did what.

## Supervisor

`supervisor.py` is a complete supervising participant: its own ConnectOnion key, a rule-based reviewer (package
registries only), and `--model` to let an LLM review instead.
