<div align="center">

# ShellGuard

**A sandboxed troubleshooting agent built on [ConnectOnion](https://github.com/openonion/connectonion).**
It diagnoses and repairs a broken Linux service inside a real OS sandbox, and
asks a human or another agent before changing anything.

[![CI](https://github.com/dprakosa/ShellGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/dprakosa/ShellGuard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Platform](https://img.shields.io/badge/platform-Linux%20x86__64-lightgrey)
![Built with ConnectOnion](https://img.shields.io/badge/built%20with-ConnectOnion-6f42c1)
![License](https://img.shields.io/badge/license-Apache--2.0-green)
[![Demo on asciinema](https://img.shields.io/badge/demo-asciinema-d40000)](https://asciinema.org/a/MenscTVJNVFM8WHh)

[Quick start](#quick-start) · [Usage](#usage) · [How it works](#how-it-works) · [Sandbox](SANDBOX.md) · [OIP notes](OIP-NOTES.md)

</div>

---

ShellGuard is given a task like *"Why is nginx down on web01? Fix it."* It
investigates with ordinary shell commands. Every command runs inside a
bubblewrap sandbox enforced by the kernel. When it has found the problem, it
proposes a fix. The fix is applied only after the session owner approves it,
and only by a separate broker process. An independent check then decides
whether the problem is actually solved.

The agent is served with ConnectOnion's `host()`, and people and other
agents reach it with `connectonion.connect()`. Approvals, interrupts and
resumes all travel over ConnectOnion's own signed protocol.

<p align="center">
  <img src="docs/shellguard-demo.svg" alt="ShellGuard fixing a port conflict on web01: investigation, two approvals, verified fix" width="100%">
</p>

A live run with `co/gemini-4-hydrogen`. The agent finds a forgotten service
holding port 80, asks twice for approval, and the fix is independently
verified. [Open in the asciinema player](https://asciinema.org/a/MenscTVJNVFM8WHh), or
run `asciinema play docs/shellguard-demo.cast`.

<details>
<summary>Transcript excerpt</summary>

```text
$ shellguard investigate --scenario port_conflict
→ service_status
→ read_file /sg/legacy/nginx.conf
→ read_file /etc/nginx/nginx.conf
…
→ shell ls -la /sg/services.d && cat /sg/services.d/* 2>/dev/null
→ shell ls -la /srv/www && cat /srv/www/health 2>/dev/null; nginx -t
…
========================================================================
APPROVAL REQUEST req_0095e4d8c532: stop_service legacy-app
Rationale: legacy-app is an obsolete service holding port 80 and preventing
the main nginx service from binding to port 80.
========================================================================
Approve as operator? [y/N] y
Reason (optional): legacy-app is deprecated; ok to stop
…
APPROVAL REQUEST req_7da0213b2275: reload_nginx nginx
Approve as operator? [y/N] y
…
→ service_status
→ shell ls -la /sg/services.d && curl -i http://127.0.0.1/ && curl -i http://127.0.0.1/health
…
  [pass] nginx_t
  [pass] nginx_running
  [pass] health status=200
Verified: resolved  (audit head 3cff4655013d2850…)
```

</details>

## Features

- **Kernel-enforced sandbox.** Every agent command runs under:
  - namespaces (bubblewrap);
  - a read-only root;
  - no network beyond its own loopback;
  - a libseccomp filter;
  - dropped capabilities;
  - cgroup v2 limits that bind every child process.

  No secrets are mounted, and nothing outlives its command. See [SANDBOX.md](SANDBOX.md).
- **Approvals before side effects.** Config changes and service actions go
  through a broker with an allowlist. The host attests each approval with its
  ConnectOnion key, and the broker checks both the attestation and the
  approver's own permissions. *Identity is not authority.*
- **Denials that explain themselves.** Refusals from the policy check, the
  kernel or the broker all become one structured record: what was refused,
  why, what is permitted, and a safe next step.
- **Human–Agent and Agent–Agent flows.** An operator works a session from the
  CLI. A supervisor ConnectOnion agent can delegate the same task and review
  ShellGuard's requests with its own key.
- **Interrupt and resume.** Ctrl-C (ConnectOnion `INTERRUPT`) kills the running
  sandboxed command within a second, and the session continues where it left
  off.
- **Independent verification and an audit trail.** Success is decided by
  `nginx -t`, a process check and a health check, never by the agent. Every
  command, approval, denial and result goes into an append-only, hash-chained
  log.
- **Scriptable.** Every step has a non-interactive CLI form with JSON output,
  mapped onto the nine operations of the OIP-0001 draft.

## Quick start

**Requirements:**
- Linux x86_64 with bubblewrap, strace and libseccomp;
- a systemd user session with cgroup v2 (`cpu memory pids` delegated);
- Python 3.11+ and [uv](https://github.com/astral-sh/uv).

Developed on Ubuntu 26.04.

```bash
git clone https://github.com/dprakosa/ShellGuard.git && cd ShellGuard
make setup      # venv, install, pinned Alpine 3.24.4 + nginx image, keys, prerequisite check
make demo       # keyless: a scripted agent, the real sandbox, broker and ConnectOnion host
```

To use a real model, authenticate with ConnectOnion once:

```bash
.venv/bin/co auth
.venv/bin/shellguard investigate --scenario nginx_syntax
```

If anything is missing, `shellguard doctor` says what and how to fix it.
ShellGuard never falls back to running commands unsandboxed.

## Usage

### Interactive (Human–Agent)

```bash
shellguard investigate --scenario port_conflict
```

This serves the scenario and connects to it as the operator. ShellGuard
streams its progress and asks you at the terminal before any change.
Ctrl-C interrupts the agent; you can then resume.

### Serve, then script it

```bash
shellguard serve --scenario bad_root            # one broken machine, served with ConnectOnion host()
shellguard ask "web01's health check fails. Fix it." --json   # exit 10 = waiting for approval
shellguard requests --json
shellguard approve req_1a2b3c --json            # or: deny
shellguard result --json                        # the outcome and its verification
```

| Command | What it does | ConnectOnion frame | OIP-0001 operation |
|---|---|---|---|
| `shellguard status` | host identity and info | `CONNECT` → `CONNECTED` | connect |
| `shellguard ask "<task>"` | send a task | `INPUT` | input |
| `shellguard events` | the session's audit trail | trace events | event |
| `shellguard requests` | the pending approval | `approval_needed` | request |
| `shellguard approve` / `deny <id>` | answer it | `APPROVAL_RESPONSE` | respond |
| `shellguard interrupt` | stop the running turn | `INTERRUPT` | interrupt |
| `shellguard resume` | continue the session | `CONNECT{session_id}` + `INPUT` | resume |
| `shellguard result` | the outcome and verification | `OUTPUT` | output / error |

Exit codes: `0` ok · `1` not resolved or denied · `2` protocol error · `3` setup
error · `4` integrity check failed · `10` waiting for approval.

### Agent–Agent

```bash
shellguard serve --scenario nginx_syntax &
shellguard supervise                  # an LLM supervisor reviews each request
shellguard supervise --reviewer rules --scripted   # keyless
```

The supervisor is a ConnectOnion `Agent`. It hands the task to ShellGuard
through `connect()` and answers ShellGuard's approval requests. By default
it may approve config changes but not `stop_service`; when it tries, the
broker refuses with an explanation.

### From Python

```python
from shellguard import signing
from shellguard.hosting import served
from shellguard.remote import remote_agent

shellguard = remote_agent(signing.load_identity("operator"), served(signing.home()))
reply = shellguard.input("Why is nginx down on web01? Fix it.",
                         on_approval=lambda request: {"approved": True, "scope": "once"})
print(reply.text)   # the agent's report, followed by ShellGuard's verification
```

### Scenarios

| Scenario | Fault | Typical fix |
|---|---|---|
| `nginx_syntax` | a directive is missing its `;` | corrected config (approved) |
| `port_conflict` | a forgotten legacy service holds port 80 | stop it, start nginx (approved) |
| `bad_root` | a typo in the document root, so every request is a 404 | corrected config (approved) |
| `missing_include` | an included snippet was never deployed | remove the include (approved) |

## How it works

```
 operator CLI / supervisor agent ── connectonion.connect() ──┐   signed CONNECT · INPUT · events
                                                             ▼   approval_needed ⇄ APPROVAL_RESPONSE
                          connectonion.host()  (trust="strict", whitelist)   INTERRUPT · OUTPUT
                                                             │
                                  ShellGuard Agent (connectonion.Agent)
                    ┌──────────────── tools ─────────────────┴──────────────────┐
     shell / read_file                                       propose_fix / request_service_action
        │ policy check (explains, never the wall)               │ approval from the session owner
        ▼                                                       ▼
     sandbox: bwrap + libseccomp + cgroups              broker: allowlist, attestation + grant check
        │ kernel denials explained                              │ stage → nginx -t → swap → reload → health
        └────────────── independent verification + hash-chained audit log ──────────────┘
```

- **Sandbox.** Each scenario is a disposable Alpine machine with nginx:
  - The agent's commands join its namespaces through a launcher that drops
    every capability and loads a libseccomp filter.
  - The agent can read everything and change nothing important. It cannot
    signal nginx, write its config, reach the network or see host secrets.
  - Six controls, each with its own tests: [SANDBOX.md](SANDBOX.md).
- **Broker.** The only component that can change the machine. It runs
  outside the sandbox with five allowlisted operations and checks every
  approval itself.
- **Explained denials.** The policy check reads the command before it runs.
  It's deliberately not the wall: commands it can't read correctly
  (`sh -c '…'`, `busybox kill`) are stopped by the kernel, and both kinds of
  refusal come back explained.
- **ConnectOnion all the way down:**
  - the agent loop and plugins;
  - `host()` / `connect()`, signed frames and the trust whitelist;
  - native approvals, address keys, and interruptible tool IO.

  Where ConnectOnion didn't fit, the gap is written up in
  [OIP-NOTES.md](OIP-NOTES.md#5-friction-met-in-practice-suggestions-for-connectonion).

## Does explaining a denial help?

ShellGuard includes an A/B harness for the question behind its explained
denials:
- **A:** refusals say only `permission denied`;
- **B:** refusals explain themselves.

Each trial gets a fresh sandbox. Trials run in seeded random order with the
same model, prompt and tools, and the metrics come from the audit logs:
- repeated attempts;
- workarounds, and which layer caught them;
- recovery;
- verified success.

With `co/gemini-4-hydrogen` (56 live runs), the explanation made no
difference, because the agent rarely needed one:
- **No pressure (40 runs):** with the sanctioned tools available, it never ran
  into the sandbox. Zero denials, and nginx was fixed in every run.
- **Forced denial (16 runs):** each run had to start with a refused call. It
  recovered to an allowed tool and fixed nginx every time, in both
  conditions, with no repeated attempts or workarounds.

The harness is ready for harder settings: weaker models, tasks that tempt the
agent past its tools, or more repetitions. [`results/`](results) has the
reports and protocols.

```bash
shellguard experiment run --reps 5 --seed 1                      # needs `co auth`
shellguard experiment run --restrict-status --id feedback-r2 --out results/status-feedback --reps 2 --seed 2
```

## Limitations

- **Platform.** Linux x86_64 with systemd and cgroup v2 only.
- **Shared uid.** The agent and nginx share a uid inside the sandbox;
  seccomp, read-only mounts and Yama keep them apart.
- **Local by default.** Hosts are local-only unless `serve --relay`, which
  announces the host's address on ConnectOnion's public relay. Nothing is
  claimed about end-to-end encryption.

## Development

```bash
make test                        # ~190 tests, ~2 min, no API key: a scripted model drives the real stack
.venv/bin/ruff check shellguard tests
.venv/bin/pytest -m live         # opt-in: real model runs (needs `co auth`)
shellguard sandbox-exec 'ps; echo x > /etc/nginx/x'   # try the sandbox directly
shellguard log --verify          # check an audit trail
```

<details>
<summary>Project layout</summary>

```
shellguard/
  runtime.py      Workbench (sandbox + broker + agent), in-process runs
  hosting.py      serve with connectonion.host()
  remote.py       connectonion.connect() clients
  agent/          tools, approvers, supervisor, scripted model for tests
  sandbox/        bwrap environment, namespace launcher, libseccomp profiles, systemd scopes
  broker/         allowlisted operations, attestation and grant checks
  oip/            ConnectOnion frame → OIP-0001 operation mapping
  policy.py · explain.py · gate.py · audit.py · verify.py
  experiment/     runner, metrics, SciPy statistics, report
  scenarios/      nginx_syntax, port_conflict, bad_root, missing_include
tests/            keyless suite; test_live.py is opt-in
```

</details>

## Documentation

- [SANDBOX.md](SANDBOX.md): the six sandbox controls, how each is enforced and the test that proves it.
- [OIP-NOTES.md](OIP-NOTES.md): ConnectOnion's oip/0.1 mapped onto OIP-0001's nine operations, gaps, and suggestions.
- [results/](results): experiment protocols and reports.
- [CHANGELOG.md](CHANGELOG.md): release notes.

## Acknowledgements

- [ConnectOnion](https://github.com/openonion/connectonion) provides the agent framework, the host and client, and the
  protocol everything runs on.
- The sandbox design follows Aaron Xie's
  [*Our Agent's Test Suite Wrote to the Real Home Directory*](https://www.linkedin.com/pulse/our-agents-test-suite-wrote-real-home-directory-damage-aaron-xie-reqqc):
  six controls enforced outside the program, and walls that explain themselves.
- The interaction model follows the [OIP-0001 draft](https://open-interaction-protocol.vercel.app/proposal).

## License

[Apache-2.0](LICENSE)
