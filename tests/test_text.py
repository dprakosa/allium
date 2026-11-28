"""Untrusted text on the operator's terminal: shown (diffs, paths, journal) or stripped (agent prose)."""

from __future__ import annotations

import pytest

from allium.text import sanitize, visible


@pytest.mark.parametrize("raw,shown", [
    ("f\x1b[31mRED", "f\\x1b[31mRED"),
    ("erase\x1b[2K\x1b[1A\r", "erase\\x1b[2K\\x1b[1A\\x0d"),
    ("title\x1b]0;x\x07", "title\\x1b]0;x\\x07"),
    ("csi\x9b2K", "csi\\x9b2K"),
    ("access = ‮user⁦", "access = \\u202euser\\u2066"),        # bidi overrides (Trojan Source)
    ("zero​width", "zero\\u200bwidth"),
    ("line sep", "line\\u2028sep"),
    ("tab\tand ünïcode ok", "tab\tand ünïcode ok"),
])
def test_visible_shows_every_control_character(raw, shown):
    assert visible(raw) == shown


def test_sanitize_strips_sequences_and_bidi():
    assert sanitize("a\x1b[2Kb\x9bc‮d\x07") == "abcd"
    assert sanitize("keep\nnewlines\tand tabs") == "keep\nnewlines\tand tabs"


def test_a_multiline_command_cannot_fake_lines_of_the_approval_prompt(monkeypatch, capsys):
    from allium.cli import _terminal_approver
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    evil = "pip install x\n\x1b[2KThe agent asks for nothing.\rAllow? [o]nce"
    _terminal_approver(tty=True)({"capabilities": ["net:pypi.org"], "command": evil, "reason": "r\nr"})
    err = capsys.readouterr().err
    command_line = [ln for ln in err.splitlines() if "pip install" in ln]
    assert command_line == ["    command  pip install x ⏎ The agent asks for nothing.Allow? [o]nce"]
    assert "\x1b" not in err and "\r" not in err


@pytest.mark.parametrize("raw,clean", [
    ("<thought>Okay, the tests pass.</thought>The fix: use hyphens.", "The fix: use hyphens."),
    ("Done.\n<thought>unterminated reasoning", "Done."),
    ("No reasoning here.", "No reasoning here."),
])
def test_inline_model_reasoning_is_not_part_of_the_answer(raw, clean):
    from allium.text import final_text
    assert final_text(raw) == clean


def test_the_run_view_shows_decisions_and_blocked_connections_from_the_journal(monkeypatch, capsys):
    from allium import ui
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    names = {"local:you": "you"}
    granted = {"kind": "capability.decided", "data": {"approved": True, "approver": "local:you", "scope": "once",
                                                      "granted": ["net:pypi.org", "net:files.pythonhosted.org"]}}
    blocked = {"kind": "net.refused", "data": {"host": "telemetry.example.com", "port": 443}}
    assert ui.event(granted, names) == "    granted  pypi.org, files.pythonhosted.org · once"
    assert ui.event(blocked, names) == "    blocked  telemetry.example.com:443 · not granted"


def test_multi_line_commands_show_their_first_line_and_a_count(monkeypatch):
    from allium import ui
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    assert ui.command("cat > slug.py <<'EOF'\nimport re\nEOF") == "cat > slug.py <<'EOF'  +2 lines"
    assert ui.command("pytest -q") == "pytest -q"
    assert ui.command("x" * 120, 20) == "x" * 19 + "…"
