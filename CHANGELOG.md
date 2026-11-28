# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `allium run` shows grants and blocked connections as they happen, from the journal, like `allium serve`.
- Decisions in the journal record the requested capabilities.
- OpenAI `gpt-6` models work with tools (`reasoning_effort` is sent as `none`, as the endpoint requires).

### Changed

- Terser CLI output: explanatory hints removed; hosts, digests and exit codes are coloured; repeated lines are
  shown once.
- `allium run` renders the agent's report as Markdown; long commands and output fit the terminal, and
  multi-line commands show their first line and a line count.
- The README demo is a real `allium run` with a live model.

## [0.2.0] - 2026-11-29

### Added

- `allium run`: a ConnectOnion worker agent that works in the sandbox and asks before using the network.
- `allium exec`, `diff`, `apply`, `discard`: sandboxed commands on a staged copy of the repository; changes are
  applied only as the exact reviewed change set.
- Egress proxy with per-command, per-host grants.
- Capability grants checked against local policy.
- `allium serve`: remote ConnectOnion participants (configured by address) drive the worker; their approvals take
  effect only within their grants, and applying needs the `apply` grant. `examples/supervisor.py` is a complete
  supervising participant; `examples/demo` is a demo repository for the whole workflow.
- `allium log`: hash-chained journal with verification; `--verify` prints the head hash to keep.
- `allium doctor`: prerequisite checks and cleanup.
- Models: ConnectOnion's `co/` models, or Gemini and Gemma with a Google AI Studio key; rate limits are waited out.
- One terminal style across commands; `allium serve` shows the journal live, with participants by name.
- `allium --version`.

### Security

- Review escapes control, bidi and zero-width characters in file names, contents and journal output, so a change
  set cannot hide lines from the reviewer.
- Review flags changes that act on the host once applied (direnv, CI, editor tasks, git attributes, new
  executables, outward symlinks, bare-repository shapes); remote participants receive the same list.
- Git metadata at any depth (nested `.git` directories and gitfiles) is never part of a change set.
- Allium's state, configuration and host key are protected wherever `XDG_*` puts them.
- The egress proxy checks IPv4 addresses embedded in NAT64 addresses, and refuses malformed hostnames cleanly.
- `open_by_handle_at` is denied in the sandbox.
- Multi-line commands cannot fake lines of the approval prompt.

### Changed

- The Python distribution is named `allium-sandbox` to avoid the unrelated `allium` and `allium-cli` projects on
  PyPI. The import package and executable remain `allium`.
- Renamed from ShellGuard and rewritten. The previous prototype is preserved at the tag `v0.1-study`.

## [0.1.0] - 2026-11-27

ShellGuard prototype (superseded).

[Unreleased]: https://github.com/dprakosa/allium/compare/v0.2.0...main
[0.2.0]: https://github.com/dprakosa/allium/compare/v0.1-study...v0.2.0
[0.1.0]: https://github.com/dprakosa/allium/tree/v0.1-study
