# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `allium run`: a ConnectOnion worker agent that works in the sandbox and asks before using the network.
- `allium exec`, `diff`, `apply`, `discard`: sandboxed commands on a staged copy of the repository; changes are
  applied only as the exact reviewed change set.
- Egress proxy with per-command, per-host grants.
- Capability grants checked against local policy.
- `allium serve`: remote ConnectOnion participants (configured by address) drive the worker; their approvals take
  effect only within their grants, and applying needs the `apply` grant. `examples/supervisor.py` is a complete
  supervising participant; `examples/demo` is a demo repository for the whole workflow.
- `allium log`: hash-chained journal with verification.
- `allium doctor`: prerequisite checks and cleanup.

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

- Renamed from ShellGuard and rewritten. The previous prototype is preserved at the tag `v0.1-study`.

## [0.1.0] - 2026-11-27

ShellGuard prototype (superseded).

[Unreleased]: https://github.com/dprakosa/allium/compare/v0.1-study...main
[0.1.0]: https://github.com/dprakosa/allium/tree/v0.1-study
