# OIP-0001 on ConnectOnion: implementation notes from ShellGuard

These are notes from running both flows that
[OIP-0001](https://open-interaction-protocol.vercel.app/proposal) (Draft,
2026-09-01) asks to see demonstrated, on ConnectOnion's own stack:
* **Human–Agent:** an operator at the CLI.
* **Agent–Agent:** a supervisor ConnectOnion agent delegating to and
  reviewing another.

The setting is ShellGuard: a ConnectOnion agent that repairs a broken nginx
inside a bubblewrap sandbox. It is served with `connectonion.host()` and
reached with `connectonion.connect()`. Every message on the wire is
ConnectOnion's `oip/0.1`.

Two of the proposal's acceptance criteria are addressed directly:
* "ConnectOnion's current messages are mapped to the proposed lifecycle"
  (section 2; `shellguard/oip/mapping.py`; `shellguard oip map`);
* "at least one Human–Agent and one Agent–Agent flow are demonstrated"
  (section 3; `tests/test_hosted.py`).

What `oip/0.1` cannot express is reported as a gap with a suggestion. None
of it is patched with an invented wire format.

Sources:
* **OIP-0001:** the raw markdown at `/rfcs/0001-open-interaction-protocol.md`.
* **ConnectOnion:** connectonion **1.9.6** (PyPI) source, cited by file and
  line.

> Where to post this: `protocol.json` lists issue #998 as the discussion link,
> but #998 ("Make OIP the canonical ConnectOnion protocol…") was closed as
> not planned on 15 Aug 2026, before OIP-0001 existed.

---

## 1. Summary

* **The nine operations covered both flows** on unmodified ConnectOnion
  1.9.6: approval, denial, interrupt and resume, with no tenth operation.
* **`oip/0.1` already realises the lifecycle.** It cannot express four
  things: turn identity, per-event sequence numbers, resume beyond the
  running turn, and an interruption distinguishable from success (section 2).
* **"Identity is not authority" held up best in practice**, and ConnectOnion
  enforces the identity half well:
  * signed CONNECT, INPUT and APPROVAL_RESPONSE frames;
  * `trust="strict"` plus a whitelist refusing unknown keys at CONNECT;
  * only the session owner may answer a request.

  ShellGuard adds the authority half at the side effect. Its broker accepts
  an approval only if the session host attests it and the approver's own
  grant covers the operation. A test has the supervisor agent approve a
  `stop_service` outside its grant; the broker refuses with an explanation
  (section 4).
* **Integration friction met in practice is in section 5:** local `connect()`
  without the relay, re-attaching to a session from another process, deny
  reasons dropped by the client, and approvals with no approver signature.

## 2. ConnectOnion `oip/0.1` → OIP-0001

The dispatcher is `network/host/ws_router/session.py:219-912`; client frames
are built in `network/connect.py`. `shellguard/oip/mapping.py` classifies
frames this way, and `tests/test_oip_mapping.py` checks one frame per
operation.

| OIP-0001 | `oip/0.1` | What does not carry over |
|---|---|---|
| connect | `CONNECT` → `CONNECTED` (`ws_router/connect.py`) | Only `payload{to,timestamp,signed_commands}` is signed; `session_id`/`last_msg_id` ride unsigned. The Python client sends no `protocol` field (`protocol.py:59-62`). |
| input | `INPUT` (v2: whole command + `nonce` + `to` signed) | The client sends `input_id`, but the host's INPUT path never reads it (it appears only in `relay.py`'s response helper): **no turn identity**, only an integer `session['turn']`. |
| event | lowercase trace events (`tool_call`, `tool_result`, `llm_call`, `turn_result`, …) with uuid `id` | **No sequence number**; order is the index into an in-memory per-turn list. `llm_call` and `llm_result` share one id (`core/agent.py:926-1015`), so a reconnect after an `llm_result` id replays an event. |
| request | `approval_needed`, `ask_user`; one pending per turn (`network/io/websocket.py:140-152`) | No host-side timeout. |
| respond | `APPROVAL_RESPONSE`/`ASK_USER_RESPONSE` with `request_id` | No approver signature of its own (see 5.4). The Python client drops `mode`/`feedback` (see 5.3). |
| interrupt | `INTERRUPT` (`session.py:609-627`) | No acknowledgement; the turn ends as an ordinary `OUTPUT` ("Stopped by you."). |
| resume | `CONNECT{session_id,last_msg_id}` → `position_after` (`ws_router/agent_io.py:172-189`); continuing work = another `INPUT` in the session | Replay only within the running turn, from memory. An unknown `last_msg_id` replays from 0 (`network/io/websocket.py:498-510`). |
| output | `OUTPUT{result,duration_ms,session,chat_items}` | No slot for evidence. ShellGuard appends independent verification and the audit head hash to `result`. |
| error | flat `ERROR{message,code?,…}`, mixed numeric and string codes | No `scope`. Many auth failures carry only a message prefix (`auth.py:9`). |

**Other observations from the host code:**
* **Replay ledger.** `host()` uses an in-memory `MemoryReplayStore`
  (`server.py:1380`); only `create_app()` uses SQLite (`server.py:1557`).
  `docs/network/websocket-protocol.md:451` says the ledger survives a worker
  restart in SQLite; line 737 of the same document says `co host` keeps it in
  memory. The code matches line 737.
* **`create_app()` recipient.** It binds the recipient to
  `sha256(agent.name)[:40]` (`auth.py:597-600`, `server.py:1534`), which is
  not a key address.
* **Custom trust agents.** `host(trust=<Agent>)` is documented, but a
  non-string, non-`TrustAgent` value becomes `TrustAgent("careful")`
  (`server.py:1362-1368`).
* **Requester level.** A whitelisted client admitted under `trust="strict"`
  still reaches the agent as `requester.level == "stranger"`.

**Open question 4 (evolve `oip/0.1` or a new version):** the four gaps above
change what clients can rely on: turn ids, seq, resume scope and the
interrupt outcome. That argues for a new version string, which the proposal
already prefers to silently redefining `0.1`.

## 3. The two flows, as run

**Human–Agent.** `shellguard investigate` and the non-interactive forms
(`ask`/`approve`/`deny`/`interrupt`/`resume`):
1. The operator's `RemoteAgent` sends INPUT.
2. The host streams events.
3. ShellGuard's tool raises `approval_needed` with `tool`, `arguments`,
   `summary`, `rationale` and `diff`.
4. The operator answers, interactively through `on_approval` or later
   through `respond_to_approval()` after `input()` raised
   `ApprovalPendingError`.
5. OUTPUT carries the agent's report and ShellGuard's verification.

Ctrl-C calls `RemoteAgent.stop()` (INTERRUPT); the sandboxed command is
killed within about 0.2 s. Resume is another INPUT in the same session.

**Agent–Agent.** `shellguard supervise`:
1. The supervisor is a ConnectOnion `Agent` whose tool `delegate_to_shellguard`
   calls `connect(shellguard).input(task, on_approval=review)`.
2. The supervisor owns that session, so ShellGuard's approval requests come
   to it.
3. Its reviewer (rules, or a second ConnectOnion agent) answers each one.

Both flows are tested end to end against a real `host()` process
(`tests/test_hosted.py`).

## 4. Identity is not authority: where each half is enforced

| Point | Check | Whose |
|---|---|---|
| CONNECT | signature valid; key on the whitelist (`trust="strict"`), otherwise "forbidden: Denied by fast rules" | ConnectOnion |
| INPUT / APPROVAL_RESPONSE | signed by the connection's key; an answer only from the session owner, and only to the pending `request_id` | ConnectOnion |
| side effect (broker) | approval attested by the trusted session host; bound to the op, the exact arguments, a single use and an expiry; **the approver's grant covers the op** | ShellGuard |

Each broker refusal is an explained denial. For example, "the approver's
identity is authenticated, but identity is not authority: this identity is
not authorised to approve stop_service".

## 5. Friction met in practice (suggestions for ConnectOnion)

### 5.1 `connect()` to a local, relay-less host
`RemoteAgent` resolves direct endpoints only through the relay registry
(`network/connect.py`, `_ways_to_reach`, `_try_resolve_endpoint`). A host
served with `relay_url=None` can't be reached without setting the private
`_resolved_endpoint`. ShellGuard does that, and points the relay fallback at
a closed local port so nothing leaves the machine.
**Suggestion:** accept a direct `ws://` URL, e.g. `connect(address, url=...)`.

### 5.2 Re-attaching to a session from another process
`respond_to_approval()` and `stop()` are designed for a turn "an earlier call
left running on the Host". But a new `RemoteAgent` can't be told the session
id or the pending request except through private attributes (`_session_id`,
`_pending_request`, `_last_event_id`). ShellGuard persists them after each
call.
**Suggestion:** public `RemoteAgent.attach(session_id, pending=None)`, or
constructor arguments for these.

### 5.3 Deny reasons never reach the agent through the Python client
The host accepts `{approved:false, mode, feedback}`
(`network/io/websocket.py:433-456`). But the client builds `APPROVAL_RESPONSE`
from `approved` and `scope` only (`network/connect.py:1443-1450`), and
`respond_to_approval()` takes no reason. A supervisor's "deny: this opens
port 8080" arrives as a bare "no".
**Suggestion:** forward `mode`/`feedback` from `on_approval`'s dict, and add
a `feedback` parameter to `respond_to_approval()`.

### 5.4 Approvals bound to a side effect performed elsewhere
`APPROVAL_RESPONSE` is authenticated as a command from the session owner,
but it carries no statement of its own that a downstream enforcer could
verify. ShellGuard's broker is a separate process. So the session host
signs an attestation with its ConnectOnion key:

> the authenticated owner X approved op O with arguments whose SHA-256 is H;
> request R; expires at T

The broker verifies that the attester is trusted and, separately, that X's
grant covers O.
**Suggestion for OIP-0001:** "approval … must be explicit and scoped to the
request it answers" could add that an approval should be verifiable by
whichever component performs the side effect, either signed by the approver
or attested by the host.

### 5.5 Smaller items
* **No host-side approval timeout:** a request waits until answered or
  interrupted. Clients have their own deadlines.
* **Host startup touches the home directory.** `host()` refreshes the `co`
  command block in `~/.claude/CLAUDE.md` and `~/.codex/AGENTS.md` when those
  directories exist (`cli/commands/agent_index.py`, called from
  `server.py:1289`). On this machine the first `host()` start would have
  added the block to the operator's personal Claude Code and Codex
  instructions. `shellguard serve` turns that one step off
  (`hosting._keep_home_instruction_files_untouched`), and a test checks it.
  **Suggestion:** make it opt-in for `host()`. It belongs to
  `co init`/`co skills index`, not to serving an agent.
* **`tool_approval` couldn't be reused for argument-bound approvals.** It
  gates a tool call and hands the tool nothing back. ShellGuard sends the
  same `approval_needed` shape itself, so every ConnectOnion client answers
  it unchanged. `shell_approval` is TTY-only (`tui.pick`) and never consults
  `agent.io`.
* **`bash_parser._extract_subcommands` drops redirections**, so `echo x >
  /etc/nginx/nginx.conf` looks like `echo`.
* **`address.load` returns `None`** for a missing key, a corrupt key and
  missing PyNaCl alike.

## 6. The proposal's ambiguities, as they showed up

| OIP-0001 says | What running both flows needed | Suggestion |
|---|---|---|
| events are "ordered"; "arrival order alone is not enough" | a stable position to resume and de-duplicate from | a host-assigned, signed, per-session sequence number |
| "a stable session identity and a distinct turn identity" | to tell which turn an event, request or OUTPUT belongs to | read the client's turn id (`input_id`) or assign one |
| resume: "continue from a known session event" | two meanings: replay after reconnect, and continue paused work | name both; make an unknown event id an error, not a replay from 0 |
| interrupt: "request that current work stop" | to know that it stopped, and to tell "stopped" from "completed" | an acknowledgement and a distinct stopped state |
| error: "a structured failure and its scope" | denials that are *not* terminal (the agent hit a wall and carried on) | defined scopes, e.g. action / request / turn / session, with only `session` terminal |
| output: "complete a task successfully" | whose judgement? the agent saying "done" is not evidence | output should carry evidence (ShellGuard appends independent verification and an audit anchor) |
| commands "bound to the intended recipient" | events go to every viewer of a session | say how a one-to-many stream is addressed and what its signature promises |
| canonical encoding (open question 2) | ConnectOnion's host accepts three byte forms (`auth.py:64-80`) | one canonical rule |
| every operation needs a non-interactive CLI form | easy on ConnectOnion: `ApprovalPendingError` + `respond_to_approval()` already make the approval flow scriptable | a minimum set of exit-code classes |

The proposal's open questions on address format and rotation (1), E2E
encryption (3) and namespace (5) didn't come up in a local deployment.
ShellGuard uses the reference address profile through `connectonion.address`,
and claims nothing about E2E.
