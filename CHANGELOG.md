# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Local models through Ollama (`--model ollama/...`) are documented.

### Fixed

- A missing provider key (e.g. `OPENAI_API_KEY`) is a clear error naming where to put it, not a traceback.
- The quickstart installs ConnectOnion's `co` command, which `co auth` needs.
- The documented minimum is bubblewrap 0.11, the first release with overlay mounts (it said 0.8).

### Changed

- CI runs the sandbox tests (isolation, seccomp, cgroups, egress proxy) on a GitHub runner.

## [0.1.0] - 2026-11-29

First release.

### Added

- `allium run`: a ConnectOnion worker agent that works in the sandbox and asks before using the network. Grants and
  blocked connections are shown as they happen, and the agent's report is rendered as Markdown.
- `allium exec`, `diff`, `apply`, `discard`: sandboxed commands on a staged copy of the repository; changes are
  applied only as the exact reviewed change set.
- Egress proxy with per-command, per-host grants.
- Capability grants checked against local policy.
- `allium serve`: remote ConnectOnion participants (configured by address) drive the worker; their approvals take
  effect only within their grants, and applying needs the `apply` grant. The journal is shown live, with
  participants by name. `examples/supervisor.py` is a complete supervising participant; `examples/demo` is a demo
  repository for the whole workflow.
- `allium log`: hash-chained journal with verification; `--verify` prints the head hash to keep.
- `allium doctor`: prerequisite checks and cleanup.
- Models: ConnectOnion's `co/` models, OpenAI models with `OPENAI_API_KEY`, and Gemini and Gemma with
  `GEMINI_API_KEY`; provider rate limits are waited out.
- One terminal style across commands: status lines, colour by outcome, output that fits the terminal.
- `allium --version`.
- Distributed as `allium-sandbox` (the `allium` and `allium-cli` names on PyPI belong to unrelated projects); the
  command is `allium`.
- CI: `make check` on Python 3.12 and 3.13 for every push and pull request.
- Releases are published to PyPI by a GitHub Actions workflow with trusted publishing.

### Security

- Review escapes control, bidi and zero-width characters in file names, contents and journal output, so a change
  set cannot hide lines from the reviewer.
- Review flags changes that act on the host once applied (direnv, CI, editor tasks, git attributes, new
  executables, outward symlinks, bare-repository shapes); remote participants receive the same list.
- Git metadata at any depth (nested `.git` directories and gitfiles) is never part of a change set.
- Allium's state, configuration and host key are protected wherever `XDG_*` puts them.
- The egress proxy refuses IP literals, internal addresses (including IPv4 embedded in NAT64 addresses) and
  malformed hostnames.
- `open_by_handle_at` is denied in the sandbox.
- The approval prompt cannot be faked by multi-line commands.

[Unreleased]: https://github.com/dprakosa/allium/compare/v0.1.0...main
[0.1.0]: https://github.com/dprakosa/allium/releases/tag/v0.1.0
