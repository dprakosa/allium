"""Terminal presentation: one visual language for every command.

Status lines are a right-aligned label and a message (``  staged  1 change, not applied``). Colour is used only on a
terminal and never with ``NO_COLOR``: green for done, red for refused or removed, yellow for what needs attention,
dim for what is secondary. Untrusted text is escaped by the caller (``allium.text``) before it gets here.
"""

from __future__ import annotations

import os
import re
import sys
import time
from typing import TextIO

LABEL = 11
_CODES = {"bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33", "cyan": "36"}


def _err(stream: TextIO | None) -> TextIO:
    return stream if stream is not None else sys.stderr       # looked up per call: sys.stderr can be replaced


def color_on(stream: TextIO | None = None) -> bool:
    stream = _err(stream)
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    return bool(os.environ.get("FORCE_COLOR")) or stream.isatty()


def style(text: str, *names: str, stream: TextIO | None = None) -> str:
    if not names or not color_on(_err(stream)):
        return text
    return f"\x1b[{';'.join(_CODES[n] for n in names)}m{text}\x1b[0m"


def plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def line(label: str, text: str = "", *names: str, stream: TextIO | None = None) -> str:
    return f"{style(label.rjust(LABEL), 'bold', *names, stream=stream)}  {text}"


def say(label: str, text: str = "", *names: str, stream: TextIO | None = None) -> None:
    stream = _err(stream)
    print(line(label, text, *names, stream=stream), file=stream, flush=True)


def more(text: str, stream: TextIO | None = None) -> None:
    """A continuation line, aligned with the messages above it."""
    print(" " * (LABEL + 2) + text, file=_err(stream), flush=True)


def changes(ch: list[tuple[str, str]], stream: TextIO | None = None, hint: bool = True) -> None:
    from .text import visible

    if not ch:
        say("staged", "no changes", stream=stream)
        return
    say("staged", f"{plural(len(ch), 'change')}, not applied", "yellow", stream=stream)
    colors = {"A": "green", "D": "red", "M": "yellow"}
    for code, path in ch[:20]:
        more(f"{style(code, colors.get(code, 'bold'), stream=stream)} {visible(path)}", stream)
    if len(ch) > 20:
        more(style(f"… and {len(ch) - 20} more", "dim", stream=stream), stream)
    if hint:
        say("next", style("allium diff", "dim", stream=stream), stream=stream)


def diff(text: str, stream: TextIO | None = None) -> str:
    """Colour a rendered change set (``bundle.render_diff``) for the terminal."""
    stream = stream if stream is not None else sys.stdout
    if not color_on(stream):
        return text
    out = []
    for ln in text.splitlines(True):
        if ln.startswith(("new ", "modified ", "deleted ")):
            out.append(style(ln.rstrip("\n"), "bold", stream=stream) + "\n")
        elif ln.startswith(("+++", "---")):
            out.append(style(ln.rstrip("\n"), "dim", stream=stream) + "\n")
        elif ln.startswith("@@"):
            out.append(style(ln.rstrip("\n"), "cyan", stream=stream) + "\n")
        elif ln.startswith("+"):
            out.append(style(ln.rstrip("\n"), "green", stream=stream) + "\n")
        elif ln.startswith("-"):
            out.append(style(ln.rstrip("\n"), "red", stream=stream) + "\n")
        elif ln.startswith(("Review carefully", "  ! ")):
            out.append(style(ln.rstrip("\n"), "yellow", stream=stream) + "\n")
        else:
            out.append(ln)
    return "".join(out)


# ------------------------------------------------------------- live events
_CO_ADDRESS = re.compile(r"\bco:(0x[0-9a-f]{10})[0-9a-f]{54}\b")


def short(text: str, names: dict[str, str] | None = None) -> str:
    """Participants by their configured name, else a shortened address."""
    for pid, name in (names or {}).items():
        text = text.replace(pid, name)
    return _CO_ADDRESS.sub(lambda m: m[1] + "…", text)


def room(used: int = 0) -> int:
    """Columns left for a message after the label column (and ``used`` more), on this terminal."""
    import shutil

    return max(30, shutil.get_terminal_size((100, 24)).columns - LABEL - 2 - used)


def wrapped(label: str, text: str, *names: str, stream: TextIO | None = None) -> None:
    """A status line whose message wraps under itself, aligned with the other messages."""
    import textwrap

    lines = textwrap.wrap(text, room(), break_long_words=True, break_on_hyphens=False) or [""]
    say(label, lines[0], *names, stream=stream)
    for ln in lines[1:]:
        more(ln, stream)


def markdown(text: str, stream: TextIO | None = None) -> None:
    """The agent's report, rendered as Markdown and wrapped to the terminal (plain text when not a terminal)."""
    stream = stream if stream is not None else sys.stdout
    if not color_on(stream):
        print(text, file=stream)
        return
    import shutil

    from rich.console import Console
    from rich.markdown import Markdown
    from rich.theme import Theme

    width = min(shutil.get_terminal_size((100, 24)).columns, 100)
    theme = Theme({"markdown.code": "bold cyan", "markdown.code_block": "cyan"})
    Console(file=stream, width=width, force_terminal=True, highlight=False, theme=theme).print(
        Markdown(text, code_theme="ansi_dark"))


def fit(text: str, width: int) -> str:
    return text if len(text) <= width else text[:width - 1] + "…"


def command(text: str, width: int | None = None, stream: TextIO | None = None) -> str:
    """A command on one line: the first line, shortened to the terminal, and how many lines follow."""
    lines = text.strip("\n").splitlines() or [""]
    width = width or room(12)
    first = lines[0] if len(lines[0]) <= width else lines[0][:width - 1] + "…"
    return first + (style(f"  +{len(lines) - 1} lines", "dim", stream=stream) if len(lines) > 1 else "")


def digest(d: str, stream: TextIO | None = None) -> str:
    """A change-set digest, shortened and highlighted like a git commit hash."""
    return style(d[:16], "yellow", stream=stream)


def hosts(caps, color: str, stream: TextIO | None = None) -> str:
    return ", ".join(style(c.removeprefix("net:"), color, stream=stream) for c in caps)


def status(code: int, stream: TextIO | None = None) -> str:
    return style(f"exit {code}", "dim", "green" if code == 0 else "red", stream=stream)


def event(rec: dict, names: dict[str, str] | None = None, stream: TextIO | None = None) -> str | None:
    """A journal record as one line of a live view (``allium serve``, ``allium run``), or None for records not
    shown live. Participants appear by name; ``you`` is the operator."""
    from .text import visible

    d, kind = rec["data"], rec["kind"]

    def s(x, n: int = 120) -> str:
        return short(visible(" ".join(str(x).split())), names)[:n]

    def dim(x: str) -> str:
        return style(x, "dim", stream=stream)

    def ln(label: str, text: str, *colors: str) -> str:
        return line(label, text, *colors, stream=stream)

    def by(who: str) -> str:
        return "" if who == "you" else f" · {who}"

    if kind == "participant.joined":
        return ln("joined", s(d["participant"]), "cyan")
    if kind == "turn.start":
        return ln("task", s(d.get("prompt", "")))
    if kind == "exec":
        staged = f" · {plural(d['staged_count'], 'staged change')}" if d.get("staged_count") else ""
        shown = command(short(visible(str(d["command"])), names), room(30), stream)
        return ln("$", f"{shown}  {status(d['exit_code'], stream)}{dim(staged)}", "dim")
    if kind == "capability.requested":
        return ln("request", hosts(d.get("capabilities", []), "cyan", stream), "yellow")
    if kind == "capability.decided":
        who = s(d["approver"])
        if d["approved"]:
            return ln("granted", hosts(d["granted"], "green", stream) + dim(f" · {d.get('scope', 'once')}{by(who)}"),
                      "green")
        reason = s(d.get("reason") or "declined", 80)
        return ln("refused", hosts(d.get("capabilities") or [], "red", stream) + dim(f" · {reason}{by(who)}"), "red")
    if kind == "capability.refused":
        return ln("refused", f"{d.get('capability')}" + dim(f" · not in {s(d.get('approver'))}'s grant"), "red")
    if kind == "net.connection":
        return ln("network", dim(f"{d['host']}:{d['port']}"), "dim")
    if kind == "net.refused":
        return ln("blocked", style(f"{d['host']}:{d['port']}", "red", stream=stream) + dim(" · not granted"), "red")
    if kind == "changes.reviewed":
        return ln("staged", f"{plural(len(d.get('ops', [])), 'change')} · change set {digest(d['digest'], stream)}",
                  "yellow")
    if kind == "changes.applied":
        return ln("applied", f"change set {digest(d['digest'], stream)}{dim(by(s(d.get('applied_by'))))}", "green")
    if kind == "agent.error":
        return ln("error", s(d.get("error", "")), "red")
    if kind == "interrupt":
        return ln("interrupt", s(d.get("by") or ""), "yellow")
    return None


def follow(path, stop, names: dict[str, str] | None = None, stream: TextIO | None = None) -> None:
    """Print journal records as they are appended; consecutive identical lines are collapsed."""
    import json

    stream = _err(stream)
    with open(path, encoding="utf-8") as f:
        f.seek(0, os.SEEK_END)                   # only what happens from now on
        buf, last, repeats = "", None, 0
        while True:
            chunk = f.readline()
            if not chunk:
                if stop.is_set():
                    break
                stop.wait(0.2)
                continue
            buf += chunk
            if not buf.endswith("\n"):
                continue
            raw, buf = buf, ""
            try:
                text = event(json.loads(raw), names, stream)
            except (ValueError, KeyError):
                continue
            if text is None:
                continue
            if text == last:
                repeats += 1
                continue
            if repeats:
                more(style(f"(repeated {repeats}×)", "dim", stream=stream), stream)
            last, repeats = text, 0
            print(text, file=stream, flush=True)
        if repeats:
            more(style(f"(repeated {repeats}×)", "dim", stream=stream), stream)


def clock(ts: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(ts))
