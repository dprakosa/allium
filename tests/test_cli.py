"""Small contract tests for the executable's first-run surface."""

from __future__ import annotations

import pytest

from allium import __version__, cli


def test_version_is_available_without_starting_the_sandbox(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out == f"allium {__version__}\n"


def test_top_level_help_points_to_the_first_safe_steps(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "allium doctor" in out
    assert "allium exec -- COMMAND" in out
    assert "Changes stay staged until `allium apply DIGEST`" in out


def test_keyboard_interrupt_has_a_shell_standard_exit_code(monkeypatch, capsys):
    parser = cli.build_parser()
    args = parser.parse_args(["doctor"])

    def interrupt(_):
        raise KeyboardInterrupt

    monkeypatch.setattr(args, "fn", interrupt)
    monkeypatch.setattr(cli, "build_parser", lambda: _Parser(args))
    assert cli.main([]) == 130
    assert capsys.readouterr().err == "\nallium: interrupted\n"


class _Parser:
    def __init__(self, args):
        self.args = args

    def parse_args(self, _):
        return self.args
