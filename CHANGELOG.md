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

### Changed

- Renamed from ShellGuard and rewritten. The previous prototype is preserved at the tag `v0.1-study`.

## [0.1.0] - 2026-11-27

ShellGuard prototype (superseded).

[Unreleased]: https://github.com/dprakosa/allium/compare/v0.1-study...main
[0.1.0]: https://github.com/dprakosa/allium/tree/v0.1-study
