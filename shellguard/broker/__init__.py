"""The broker: the only component that performs privileged operations.

It runs as its own process, outside the sandbox, with an explicit allowlist.
The agent asks it for *results* ("apply this exact file", "reload nginx") and
never receives a capability (no writable mount, no signal rights, no keys).
"""
