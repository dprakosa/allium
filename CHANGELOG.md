# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

First release under the name **Allium**: bounded autonomy for AI agents with a shell.

### Added

- `allium run TASK`: a worker agent on ConnectOnion whose tools run only in a kernel-enforced sandbox over a staged
  copy of a Git repository. Ordinary work needs no approval. Outbound access is requested per command and takes
  effect only if the approver's local grant covers it, for one command or for the session. Ctrl-C interrupts; the
  run can resume with guidance; it ends with a review of the exact change set.
- `allium exec`, `diff`, `apply`, `discard`: the same sandbox and staging for any command. Changes are applied only
  as an exact, digest-bound change bundle: originals are checked first, symlinks are never followed, writes are
  journalled and rolled back on error.
- An egress proxy as the sandbox's only way out: HTTP/HTTPS to granted hostnames only; IP literals and internal
  addresses are never reachable. `allium exec --net HOST` grants a host for one command.
- Capability grants with participants, scopes and expiry; `apply` is a capability. *Identity is not authority.*
- `allium log [--verify]`: a hash-chained journal of commands, capability requests and decisions, network
  connections, reviews and applied changes.
- `allium doctor [--fix]`: end-to-end prerequisite checks, toolchain suggestions and cleanup after crashes.
- An allowlisted host view, a constructed environment, one seccomp profile, and per-session cgroup limits (memory
  budget scaled to the machine, no swap).

### Changed

- The project was previously a prototype called ShellGuard (an nginx-repair agent with a broker process). That
  design was replaced entirely. It is preserved at the git tag `v0.1-study`.

## [0.1.0] - 2026-11-27

ShellGuard prototype (superseded; see the tag `v0.1-study`).

[Unreleased]: https://github.com/dprakosa/ShellGuard/compare/v0.1-study...main
[0.1.0]: https://github.com/dprakosa/ShellGuard/tree/v0.1-study
