# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

ShellGuard is being redesigned as a policy-enforced shell runtime for agents working on the user's
own workspace; see `docs/design.md`. The v0.1 study is preserved at the tag `v0.1-study`.

### Removed

- The explained-denials experiment: `shellguard experiment`, `shellguard/experiment/`, the A/B
  `--condition` switch, `--restrict-status`, the published `results/` (summarised in
  `docs/research/v0.1-explained-denials.md`), and the SciPy dependency.
- The canned keyless agent (`--scripted`, `shellguard/agent/scripts.py`) and `make demo`.
- The OIP frame classifier (`shellguard oip map`, `shellguard/oip/`). JSON output from the
  served-session commands now labels results with `kind` instead of `oip_op`.

## [0.1.0] - 2026-11-27

First release.

### Added

- **ShellGuard agent.** A `connectonion.Agent` that diagnoses and repairs nginx
  faults, served with `connectonion.host()` and reached with
  `connectonion.connect()`.
- **Sandbox.** A disposable Alpine machine per run, built on:
  - bubblewrap namespaces and a read-only root;
  - libseccomp profiles;
  - dropped capabilities;
  - cgroup v2 scopes per command;
  - no network beyond loopback;
  - owner-aware cleanup.
- **Broker.** Five allowlisted privileged operations, applied only with an
  approval attested by the host and checked against the approver's grant.
- **Explained denials.** One record for refusals from the policy check, the
  kernel and the broker.
- **Approval flows.** Human–Agent (`investigate`, plus non-interactive `ask`,
  `approve`, `deny`, `interrupt`, `resume`, `result`) and Agent–Agent
  (`supervise`), on ConnectOnion's approval protocol.
- **Verification and audit.** Independent verification appended to every
  OUTPUT, and a hash-chained audit log (`shellguard log --verify`).
- **OIP-0001 mapping.** ConnectOnion frames mapped onto the nine OIP-0001
  operations (`shellguard oip map`).
- **Experiment harness.** A/B runs comparing plain and explained denials,
  with SciPy statistics.
- **Scenarios.** Four broken-nginx scenarios: `nginx_syntax`, `port_conflict`,
  `bad_root` and `missing_include`.

[0.1.0]: https://github.com/dprakosa/ShellGuard/releases/tag/v0.1.0
