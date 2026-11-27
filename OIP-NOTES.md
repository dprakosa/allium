# OIP-0001 implementation notes from ShellGuard

These are notes from implementing the nine operations of
[OIP-0001](https://open-interaction-protocol.vercel.app/proposal) (Draft,
created 2026-09-01) end to end. The setting is ShellGuard: a ConnectOnion
agent repairing a broken nginx inside a bubblewrap sandbox.

Two flows drive the same session:
* **Human–Agent:** an operator at the CLI.
* **Agent–Agent:** a supervisor, which is a second ConnectOnion agent with
  its own address key.

The proposal's acceptance criteria ask for one flow of each kind. These
notes record what the proposal left open when it met running code, how
ConnectOnion's current `oip/0.1` maps onto it, and the provisional choices
made here.

**Status of everything below:** ShellGuard's wire format is a local
experiment (profile string `OIP-0001-draft+shellguard/0`, a Unix socket, JSON
Lines). Every concrete field is **PROVISIONAL**, which means it was chosen
because the proposal does not define it. None of it is offered as part of
the spec.

Where these notes quote the proposal, they quote the raw markdown at
`/rfcs/0001-open-interaction-protocol.md`. Where they describe
ConnectOnion's behaviour, they cite connectonion **1.9.6** (PyPI) source by
file and line.

> Where to post: `protocol.json` lists issue #998 as the discussion link, but
> #998 ("Make OIP the canonical ConnectOnion protocol…") was closed as
> not planned on 15 Aug 2026, before OIP-0001 was created. The right place
> for this feedback is therefore unclear.

---

## 1. Summary for reviewers

* **The nine operations were enough** for a real Human–Agent and Agent–Agent
  approval flow, including interrupt and resume. No tenth operation was
  needed.
* **The gaps are below the operation names:**
  * an envelope;
  * a sequence number for "ordered" events;
  * a turn identifier;
  * what `resume` means;
  * what `interrupt` produces;
  * what `error.scope` can be;
  * how a one-to-many event stream is addressed;
  * how a `respond` is bound to a side effect performed by a component other
    than the host.

  Each one forced a choice (section 3).
* **"Identity is not authority" was the most useful sentence in the
  proposal.** ShellGuard enforces it twice: the session host decides who may
  connect, control and approve, and the broker re-checks every approval at
  the point of the side effect. A test sends a validly signed approval from a
  key with no grant and shows it refused (section 4).
* **`oip/0.1` already implements most of the lifecycle.** It cannot express
  four things (section 2):
  * turn identity;
  * per-event sequence numbers;
  * resume beyond the turn currently running;
  * an interruption that is distinguishable from success.

## 2. How `oip/0.1` maps onto the nine operations

Mapped from connectonion 1.9.6. The dispatcher is
`network/host/ws_router/session.py:219-912`.

| OIP-0001 | `oip/0.1` today | What does not carry over |
|---|---|---|
| connect | `CONNECT` → `CONNECTED` (`ws_router/connect.py`) | Only `payload{to,timestamp,signed_commands}` is signed; `session_id` and `last_msg_id` ride unsigned. The Python client sends no `protocol` field (`protocol.py:59-62`). |
| input | `INPUT` (v2: whole command + `nonce` + `to` signed); while a turn runs it becomes runtime input → `RUNTIME_INPUT_ACK` | The client sends `input_id`, but the host's INPUT path never reads it (it appears only in `relay.py`'s response helper), so there is **no turn identity**, only an integer `session['turn']`. |
| event | lowercase trace events (`tool_call`, `tool_result`, `llm_call`, `turn_result`, `session_sync`, …) with uuid `id` and float `ts` | **No sequence number.** Order is the index into an in-memory per-turn list. `llm_call` and `llm_result` share one id (`core/agent.py:926-1015`), so a reconnect "after" an `llm_result` id finds the earlier `llm_call` first and replays an event. |
| request | `approval_needed`, `ask_user`; one pending request per turn (`network/io/websocket.py:140-152`) | No host-side timeout. |
| respond | `APPROVAL_RESPONSE` / `ASK_USER_RESPONSE` with `request_id` = the request event's `id` | The reply is normalised to `{approved, scope}` and is not handed to the tool, so it cannot carry an approver-signed statement bound to arguments (see 3.8). |
| interrupt | `INTERRUPT` → mailbox (`session.py:609-627`) | No acknowledgement. The interrupted turn ends with an ordinary `OUTPUT` whose result is "Stopped by you.", so a client cannot tell interruption from completion by operation alone. |
| resume | `CONNECT{session_id, last_msg_id}` → `position_after` (`ws_router/agent_io.py:172-189`) | Works only inside the turn currently running, from memory. An unknown `last_msg_id` silently replays from 0 (`network/io/websocket.py:498-510`). |
| output | `OUTPUT{result, duration_ms, session, chat_items}` | No slot for verification evidence or an audit anchor. |
| error | flat `ERROR{message, code?, …}` mixing numeric JSON-RPC-style codes (`-32603`, `-32010`, …) and string codes | No `scope`. Many auth failures carry only a message prefix (`auth.py:9`). |

**Related observations from reading the host code:**
* **Replay ledger.** `host()` uses an in-memory `MemoryReplayStore`
  (`server.py:1380`); only `create_app()` uses the SQLite ledger
  (`server.py:1557`). `docs/network/websocket-protocol.md:451` says the
  ledger "survives a worker restart" in `.co/replay.sqlite3`, while line 737
  of the same document says a `co host` process keeps it in memory. The code
  matches line 737.
* **`create_app()` recipient.** `create_app()` sets the agent's address to
  `sha256(agent.name)[:40]` (`auth.py:597-600`, `server.py:1534`). That is
  not a key address, so recipient binding there is to a name hash.
* **Custom trust agents.** `host(trust=<Agent>)` is documented as accepted
  (`server.py`, docstring of `host`), but a value that is neither a string
  nor a `TrustAgent` becomes `TrustAgent("careful")` (`server.py:1362-1368`).
* **Dead code.** `_final_agent_event` (`ws_router/agent_io.py:24-61`) has no
  callers.

**On open question 4 (evolve `oip/0.1` or start a new version):** the four
gaps above change what clients can rely on: turn ids, seq, resume scope and
the interrupt outcome. That argues for a new version string rather than
silently redefining `0.1`, which the proposal already rules out ("OIP-0001
does not silently redefine that wire format").

## 3. Ambiguities met in practice, and the provisional choice made for each

### 3.1 There is no envelope
The proposal requires correlation, ordering, recipient binding, freshness
and signatures, but defines no fields.

**PROVISIONAL:**
```json
{"oip": "OIP-0001-draft+shellguard/0", "op": "respond", "id": "msg_…", "session": "ses_…",
 "turn": 2, "seq": null, "ts": 1795800000.12, "from": "0x…", "to": "0x…",
 "reply_to": "req_…", "body": {…}, "sig": "…128 hex…"}
```
This is the smallest set that satisfied every requirement in the proposal's
text. Schemas and validators for all nine operations are in
`shellguard/oip/envelope.py`; `tests/test_oip_messages.py` has a valid and
several invalid examples per operation.

### 3.2 "Ordered" events need an explicit sequence
The proposal says events are ordered and that "arrival order alone is not
enough", but names no ordering field.

**PROVISIONAL:** the host assigns `seq`, strictly increasing per session, to
every message it journals: its own messages, plus accepted inbound
`input`/`respond`/`interrupt`/`resume`. Outgoing messages carry their `seq`
inside the signed envelope, so a replayed message can be verified on its own.

**Suggestion:** make a host-assigned, signed, per-session sequence part of the
core. Resume, de-duplication and audit all depend on it, and `oip/0.1` lacks
it.

### 3.3 Turn identity
The proposal requires "a stable session identity and a distinct turn
identity".

**PROVISIONAL:** `turn` is an integer, incremented by the host each time work
starts or resumes. This was enough because the host is the only party that
starts turns. If clients ever start turns concurrently, it would need to be a
client-supplied id instead (which is what `oip/0.1`'s unused `input_id`
looks like it was for).

### 3.4 What `resume` means
"Continue from a known session event" covered two different needs here:

* a client that reconnects or joins late wants the messages it missed;
* a paused session (after `interrupt`) needs to continue the work.

**PROVISIONAL:** `resume{from_seq}` always replays journaled messages after
`from_seq` to the caller. If the session is paused and the caller may control
sessions, it also starts a new turn. An unknown `from_seq` is an explicit
`error` (`invalid_seq`), not a silent replay from 0. Late joiners can also
ask for history with `connect{replay_from}`.

**Suggestion:** say whether resume is "replay", "continue" or both, and
require that an unknown event id is an error.

### 3.5 What `interrupt` produces
The proposal gives only "request that current work stop".

**PROVISIONAL:**
* the host acknowledges the interrupt;
* it emits `event{kind:"state", state:"interrupting"}`;
* when the agent has actually stopped, including killing the running
  sandboxed command, it emits `event{kind:"state", state:"paused"}`.

A paused session is neither `output` nor `error`. If nobody resumes it within
a TTL, it ends with `error{code:"abandoned_after_interrupt", scope:"session"}`.

**Suggestion:** specify an acknowledgement and a distinct "stopped" state.
Reporting an interruption as successful `output`, as `oip/0.1` does, is
misleading to an Agent–Agent client.

### 3.6 `error.scope` has no defined values
The proposal says "report a structured failure and its scope".

**PROVISIONAL scopes:**
* `message` — this message was rejected: bad signature, wrong state, replay, …
* `action` — one action inside the work was refused; work continues.
* `request` — this answer to a request was refused; the request stays open.
* `turn`.
* `session` — terminal.

Only `session` errors end a session.

A detected sandbox denial becomes an action-scoped error. It carries the refused action, reason, permitted range, and a safe next step. The client can keep the session open for recovery. This combines Aaron Xie's guidance on actionable denials with the draft's shared lifecycle. [Sandbox article](https://www.linkedin.com/pulse/our-agents-test-suite-wrote-real-home-directory-damage-aaron-xie-reqqc) · [OIP article](https://www.linkedin.com/pulse/oip-0001-nine-operations-every-ai-agent-interface-could-aaron-xie-v2btc)

### 3.7 Addressing a one-to-many stream
The proposal says commands are "bound to the intended recipient". Events and
requests, though, go to every participant: the operator CLI, the supervisor
agent and any observers.

**PROVISIONAL:**
* host stream messages are addressed `to: <session id>` and signed once;
* replies meant for one connection (connect accept, acknowledgements,
  message-level errors) are addressed to that client's address.

This is worth deciding explicitly, because it determines what a signature
over an event actually promises.

### 3.8 Binding a `respond` to a side effect performed elsewhere
In ShellGuard the host receives the `respond`, but a separate broker process
performs the side effect (rewrite the nginx config, reload, stop a service).
The envelope signature binds the `respond` to the host as recipient, which
does not help the broker.

**PROVISIONAL:** an approving `respond` carries a second signed object, the
approval. It binds the request id, the operation, a SHA-256 of the exact
arguments, the approver address, an expiry and a nonce. The broker verifies
it independently, refuses reuse, and checks the approver's grant itself.

**Suggestion:** "approval … must be explicit and scoped to the request they
answer" could also say that an approval should be verifiable by whichever
component enforces the side effect, not only by the host.

### 3.9 Several possible responders
The proposal is silent on who may answer a request and what happens when
several can.

**PROVISIONAL:**
* the first *authorised* answer closes the request;
* a later answer gets `error{code:"unknown_request", scope:"request"}`;
* an answer from a validly signed but unauthorised identity gets
  `error{code:"not_authorized", scope:"request"}`, and the request stays open
  for someone who is authorised.

This came up concretely: by default the supervisor agent may approve config
changes but not `stop_service`. In the port-conflict scenario it is refused,
and the operator answers instead (`tests/test_oip_flows.py`).

### 3.10 `connect` in both directions
**PROVISIONAL:** a client's `connect{role, client, replay_from?}` is answered
by a host `connect{accepted, profile, state, seq_head, open_requests, grant,
ops, provisional}`. The `provisional` list tells the client which parts of
the profile are not settled.

### 3.11 What "complete a task successfully" means
The proposal doesn't say whose judgement `output` reflects.

**PROVISIONAL:** the host emits `output` only when ShellGuard's own
verification passes: `nginx -t`, the nginx master running, and the scenario's
health check returning the expected status and body. It never relies on the
agent's claim. Otherwise the host emits `error{scope:"session"}`. Both carry
the verification evidence and the audit log's head hash, so a reader can
check that the log was not truncated up to that point.

**Suggestion:** say that `output` should carry evidence. An agent saying "done"
is not an observable terminal outcome.

### 3.12 Encoding and signing (open question 2)
**PROVISIONAL:** canonical JSON with sorted keys, `(",", ":")` separators and
UTF-8 (`ensure_ascii=False`), with Ed25519 via `connectonion.address`.

ConnectOnion's client signs with `ensure_ascii=True`, and its host accepts
three byte forms (`auth.py:64-80`). Accepting several canonical forms
multiplies what a verifier must try. One rule would be simpler.

### 3.13 The CLI requirement
"Every normative OIP operation must have a non-interactive CLI expression":

| Operation | CLI expression |
|---|---|
| connect | `shellguard oip connect` |
| input | `investigate` / `oip send input` |
| event | `events [--after N] [--follow]` |
| request | `requests` |
| respond | `approve` / `deny <id>` |
| interrupt | `interrupt` |
| resume | `resume [--from N]` |
| output / error | `result` |

* The operation commands in the table support JSON output.
* Commands addressing an existing session take `--session` and `--as`.
  `investigate` creates a new session.
* **Stable exit codes:** 0 ok, 1 not resolved / denied, 2 OIP error reply,
  3 setup error, 4 integrity failure.

The requirement was easy to meet and very useful for testing.
`tests/test_oip_flows.py::test_cli_forms_are_non_interactive_json` drives a
whole approval through separate processes. Suggestion: the spec could name a
minimum set of exit-code classes.

## 4. Identity is not authority: where it is enforced

| Point | Check |
|---|---|
| host, `connect` | signature valid **and** the signer has a grant in the local `approvers.json`; otherwise `error not_authorized` |
| host, `input`/`interrupt`/`resume` | grant has `may_control` (operator yes, supervisor no) |
| host, `respond` | grant's `may_approve` includes the requested operation; the approval inside is signed by the responder for this request and operation |
| broker, side effect | re-verifies the approval: signature, exact arguments, expiry, single use, **and** the grant; `tests/test_broker_ops.py::test_identity_is_not_authority` |

Each check produces an explained refusal, not a bare `unauthorized`.

## 5. The proposal's five open questions, as met here

1. **Address format and rotation.** I used the reference profile (`0x` + 64
   hex Ed25519 public key) through `connectonion.address`. Rotation never came
   up within a session. Identity rotation would invalidate the grant entries
   keyed by address, so grants probably need to name identities, not raw keys.
2. **Canonical encoding and signing.** See 3.12.
3. **End-to-end encryption profile.** Not applicable: the transport is a
   local Unix socket (0600, peer uid checked). Nothing here claims E2E.
4. **Evolve `oip/0.1` or a new version.** See section 2. The gaps argue for a
   new version string.
5. **Namespace.** I avoided a bare `oip` token; the profile string is
   `OIP-0001-draft+shellguard/0`.

## 6. Reuse of ConnectOnion, and mismatches

**Reused (verified in 1.9.6 source):**
* `Agent`, with tools that take an `agent` parameter to get interruptible IO
  leases;
* `network.io.WebSocketIO`, for its mailbox and `request_interrupt` /
  `take_interrupt`;
* `address.generate/save/load/sign/verify`;
* `tool_approval.bash_parser._extract_subcommands`, which uses bashlex.

**Not reused, and why:**
* **`shell_approval`** prompts through `tui.pick` (termios) and never
  consults `agent.io`, so it cannot be driven over a protocol.
* **`tool_approval`** works over `agent.io`, but its reply is normalised to
  `{approved, scope}` and is not passed to the tool, so it has no place for
  an approver-signed, argument-bound approval.
* **`_extract_subcommands` drops redirections** (`echo x >
  /etc/nginx/nginx.conf` looks like `echo`), so ShellGuard walks the bashlex
  AST again for redirect targets.
* **`address.load` returns `None`** for a missing key, a corrupt key and
  missing PyNaCl alike; ShellGuard turns each into an explicit error.
* **A private dependency:** ShellGuard observes agent events by overriding
  `WebSocketIO._append_agent_message`, a private method.
