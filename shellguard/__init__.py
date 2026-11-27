"""ShellGuard: a sandboxed ConnectOnion troubleshooting agent driven over OIP-0001.

Kept import-light on purpose: shellguard.sandbox.launch is executed with
`python -I -m` inside freshly joined namespaces and must not drag in
connectonion or any third-party code.
"""

__version__ = "0.1.0"
