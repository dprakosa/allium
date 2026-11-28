# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

Allium is being redesigned as a policy-enforced shell runtime for agents working on the user's
own workspace; see `docs/design.md`. The v0.1 study is preserved at the tag `v0.1-study`.

**Renamed:** the project formerly called ShellGuard is now **Allium** (package `allium`, command `allium`,
state under `$XDG_STATE_HOME/allium`, config at `~/.config/allium/config.toml`). Released history keeps its name.

### Added

- **Staged workspace sandbox** for ordinary Git repositories:
  - `allium exec -- COMMAND` runs a command in a kernel-enforced sandbox over a staged copy of the workspace.
    The host view is an allowlist (curated `/etc`, empty `$HOME`, no network, no host processes), the environment is
    constructed from scratch, and every change stays staged across commands.
  - `allium diff` renders the staged change set and prints its digest; `allium apply DIGEST` materialises
    exactly that change set (checked against the real tree, no symlink following, journalled, rolled back on error);
    `allium discard` drops it.
  - `allium log [--verify]` shows a session's hash-chained journal and re-hashes every stored change set.
  - `allium doctor [--fix]` checks the prerequisites end to end and suggests toolchain shares from `PATH`.
  - Toolchain shares, extra `PATH` entries, variables and limits come from `~/.config/allium/config.toml` or flags.
- **The worker agent** (`allium run TASK`): a ConnectOnion `Agent` whose two tools (`shell`, `read_file`) run only
  in the staged sandbox. Ordinary work needs no approval. Outbound access is requested per command
  (`shell(command, network=[hosts], reason)`) and takes effect only if the approver's local grant covers it, for one
  execution or the session. Ctrl-C interrupts the running command; guidance resumes the same session. The run ends
  with a review: apply the exact change set, keep it staged, or discard it.
- **Capability grants** (`allium.authz`): participants, scoped and expiring grants, `once` grants consumed by their
  execution, and `apply` as a capability. *Identity is not authority:* an approval outside the approver's grant is
  refused and recorded.
- **Egress proxy**: the sandbox's only way out, HTTP/HTTPS to granted hostnames only; IP literals and internal
  addresses are never reachable; refusals are explained to the agent. `allium exec --net HOST` grants a host for one
  command.
- The journal records tool calls, capability requests and decisions, and every network connection or refusal.
- New dependencies: `dulwich` and `pathspec` (Git scope read as data, never by running git), `hypothesis` (tests).

### Fixed

- Helper processes (`systemctl` in particular) inherited the operator's environment; every helper now starts with a
  constructed environment through `allium.hostcmd` (P1a finding F-1).
- The sandbox's init script used an fd redirect that dash rejects for fd numbers of 10 or more (P1a finding F-2).
- Realistic workloads were OOM-killed by v0.1's fixed 256 MiB per-command memory ceiling (finding F-3). The staged
  sandbox's budget defaults to half of physical RAM per session, is configurable (`[limits] memory`, `--memory`),
  and OOM kills are explained.

### Removed

- The v0.1 nginx troubleshooting stack, which the staged workspace sandbox replaces: the broker process and its
  service operations, the scenarios and their Alpine image (`allium setup`), the bashlex policy check, the
  strace denial tracer, independent nginx verification, the v0.1 agent, supervisor and served-session commands
  (`investigate`, `serve`, `ask`, `approve`, `deny`, `interrupt`, `resume`, `requests`, `result`, `events`,
  `status`, `supervise`, `keys`, `cleanup`), and their tests. The agent loop, capability grants and remote
  participants are rebuilt on the new core in the next phases. Everything remains at the tag `v0.1-study`.
- `SANDBOX.md` (the v0.1 controls; the current model is in `docs/design.md`), the v0.1 demo recording and the P1a
  spike code (preserved at `6e923ed`). `OIP-NOTES.md` moved to `docs/oip.md`, trimmed to what still applies.
- `allium sandbox-exec` (replaced by `allium exec`).
- The explained-denials experiment: `allium experiment`, `allium/experiment/`, the A/B
  `--condition` switch, `--restrict-status`, the published `results/` (summarised in
  `docs/research/v0.1-explained-denials.md`), and the SciPy dependency.
- The canned keyless agent (`--scripted`, `allium/agent/scripts.py`) and `make demo`.
- The OIP frame classifier (`allium oip map`, `allium/oip/`). JSON output from the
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
