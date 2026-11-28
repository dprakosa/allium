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
        say("next", "allium diff", "dim", stream=stream)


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


def event(rec: dict, names: dict[str, str] | None = None, stream: TextIO | None = None) -> str | None:
    """A journal record as one line of ``allium serve``'s live view, or None for records not worth showing live."""
    from .text import visible

    d, kind = rec["data"], rec["kind"]

    def s(x) -> str:
        return short(visible(" ".join(str(x).split())), names)

    def ln(label, text, *colors) -> str:
        return line(label, text[:160], *colors, stream=stream)

    if kind == "participant.joined":
        return ln("joined", s(d["participant"]), "cyan")
    if kind == "turn.start":
        return ln("task", s(d.get("prompt", "")))
    if kind == "exec":
        status = f"exit {d['exit_code']}" + (f" · {plural(d['staged_count'], 'staged change')}"
                                             if d.get("staged_count") else "")
        return ln("$", f"{s(d['command'])[:110]}  {style(status, 'dim', stream=stream)}", "dim")
    if kind == "capability.requested":
        hosts = ", ".join(c.removeprefix("net:") for c in d.get("capabilities", []))
        return ln("request", f"network: {hosts}", "yellow")
    if kind == "capability.decided":
        who = s(d["approver"])
        if d["approved"]:
            scope = "this command" if d.get("scope") == "once" else "the session"
            return ln("granted", f"{', '.join(c.removeprefix('net:') for c in d['granted'])} by {who}, for {scope}",
                      "green")
        return ln("refused", s(d.get("reason") or f"by {who}"), "red")
    if kind == "capability.refused":
        return ln("refused", f"{d.get('capability')}: {s(d.get('approver'))} has no {d.get('capability')} grant", "red")
    if kind == "net.connection":
        return ln("network", f"{d['host']}:{d['port']}", "dim")
    if kind == "net.refused":
        return ln("blocked", f"{d['host']}:{d['port']} · not granted", "red")
    if kind == "changes.reviewed":
        n = len(d.get("ops", []))
        return ln("staged", f"{plural(n, 'change')} · change set {d['digest'][:16]}", "yellow")
    if kind == "changes.applied":
        return ln("applied", f"change set {d['digest'][:16]} by {s(d.get('applied_by'))}", "green")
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
