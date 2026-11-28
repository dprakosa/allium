"""ShellGuard: bounded autonomy for agents with a shell.

An agent works autonomously inside a kernel-enforced sandbox over a staged copy of a Git workspace. ShellGuard keeps
credentials and host state out of reach, keeps every change staged until a reviewed change set is explicitly
applied, and records commands, decisions and persistent changes in a hash-chained journal.

Kept import-light on purpose: shellguard.sandbox.launch is executed with `python -I -m` inside freshly joined
namespaces and must not drag in third-party code.
"""

__version__ = "0.1.0"
