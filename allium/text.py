"""Showing untrusted text (from the agent, the sandbox or the workspace) on the operator's terminal."""

from __future__ import annotations

import re
import unicodedata

# C0/C1 controls and ESC sequences: removed from agent prose and command output.
_CONTROL = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]|[\x00-\x08\x0b-\x1f\x7f-\x9f‪-‮⁦-⁩]")


def sanitize(text: str) -> str:
    """Strip terminal control sequences and bidi overrides from text that came from the agent or the sandbox."""
    return _CONTROL.sub("", text)


_THOUGHT = re.compile(r"<thought>.*?(</thought>|$)", re.S)


def final_text(text: str) -> str:
    """The agent's answer without reasoning some models (Gemma) inline as ``<thought>…</thought>``."""
    return _THOUGHT.sub("", text or "").strip()


def _escape(c: str) -> str:
    return f"\\x{ord(c):02x}" if ord(c) < 0x100 else f"\\u{ord(c):04x}"


def visible(text: str) -> str:
    """Show every control, format (bidi, zero-width) and line-separator character as an escape, so what the operator
    reviews is what the bytes say. Used for paths, diffs and journal records, where silently dropping characters would
    misrepresent the change."""
    return "".join(_escape(c) if c != "\t" and unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") else c
                   for c in text)
