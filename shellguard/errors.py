"""Exceptions that make failure explicit. Nothing in ShellGuard falls back to
running a command without the sandbox: if a prerequisite is missing we raise
SandboxUnavailable and stop."""


class ShellGuardError(Exception):
    """Base class."""


class SandboxUnavailable(ShellGuardError):
    """A sandbox prerequisite is missing or broken. Carries a fix hint."""

    def __init__(self, what: str, fix: str = ""):
        self.what = what
        self.fix = fix
        super().__init__(f"{what}" + (f"\n  fix: {fix}" if fix else ""))


class EnvFailure(ShellGuardError):
    """The disposable target environment failed to start or was lost."""
