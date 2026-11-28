# Allium, ConnectOnion and OIP-0001

Allium's supervision interface follows the
[OIP-0001](https://open-interaction-protocol.vercel.app/proposal) (Draft, 2026-09-01) interaction model: requests,
responses, approvals, events, interruption, resumption and results. It is carried over ConnectOnion's own protocol,
`oip/0.1`. Allium does not claim full OIP-0001 compliance: the wire format, transport and security profile are
ConnectOnion's.

The division of labour:
* **ConnectOnion** establishes *who* is participating: address keys, signed frames, `trust="strict"` with a
  whitelist, sessions, and the request/response, approval, interrupt and resume interaction.
* **Allium** decides *what that participant may cause*: local grants, enforced at the effect, whatever a
  participant claims. Identity answers who; Allium's local policy answers what they are authorised to cause.

How this maps onto the design (P2 and P3 of [`docs/design.md`](design.md)) is in section 3. Sections 2, 4 and 5 are
observations from integrating ConnectOnion 1.9.6 in ShellGuard v0.1 (preserved at the tag `v0.1-study`), where both
OIP-0001 flows (Human–Agent and Agent–Agent) ran on unmodified ConnectOnion. What `oip/0.1` cannot express is
reported as a gap with a suggestion, never patched with an invented wire format.

Sources:
* **OIP-0001:** the raw markdown at `/rfcs/0001-open-interaction-protocol.md`.
* **ConnectOnion:** connectonion **1.9.6** (PyPI) source, cited by file and line.

---

## 2. ConnectOnion `oip/0.1` → OIP-0001

The dispatcher is `network/host/ws_router/session.py:219-912`; client frames
are built in `network/connect.py`. (A frame classifier and its tests existed in
v0.1, preserved at the tag `v0.1-study`.)

| OIP-0001 | `oip/0.1` | What does not carry over |
|---|---|---|
| connect | `CONNECT` → `CONNECTED` (`ws_router/connect.py`) | Only `payload{to,timestamp,signed_commands}` is signed; `session_id`/`last_msg_id` ride unsigned. The Python client sends no `protocol` field (`protocol.py:59-62`). |
| input | `INPUT` (v2: whole command + `nonce` + `to` signed) | The client sends `input_id`, but the host's INPUT path never reads it (it appears only in `relay.py`'s response helper): **no turn identity**, only an integer `session['turn']`. |
| event | lowercase trace events (`tool_call`, `tool_result`, `llm_call`, `turn_result`, …) with uuid `id` | **No sequence number**; order is the index into an in-memory per-turn list. `llm_call` and `llm_result` share one id (`core/agent.py:926-1015`), so a reconnect after an `llm_result` id replays an event. |
| request | `approval_needed`, `ask_user`; one pending per turn (`network/io/websocket.py:140-152`) | No host-side timeout. |
| respond | `APPROVAL_RESPONSE`/`ASK_USER_RESPONSE` with `request_id` | No approver signature of its own (see 5.4). The Python client drops `mode`/`feedback` (see 5.3). |
| interrupt | `INTERRUPT` (`session.py:609-627`) | No acknowledgement; the turn ends as an ordinary `OUTPUT` ("Stopped by you."). |
| resume | `CONNECT{session_id,last_msg_id}` → `position_after` (`ws_router/agent_io.py:172-189`); continuing work = another `INPUT` in the session | Replay only within the running turn, from memory. An unknown `last_msg_id` replays from 0 (`network/io/websocket.py:498-510`). |
| output | `OUTPUT{result,duration_ms,session,chat_items}` | No slot for evidence. Allium appends independent verification and the audit head hash to `result`. |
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

## 3. How Allium uses the interaction model

| OIP-0001 | ConnectOnion | Allium meaning |
|---|---|---|
| request | `approval_needed` | a capability request (e.g. outbound access to `pypi.org` for one execution), or a request to apply an exact change bundle (its digest and diff) |
| respond | `APPROVAL_RESPONSE` with `scope: once\|session` | the participant's decision; Allium then checks that participant's **local grant** before anything takes effect |
| event | trace events | commands, refusals and decisions as they happen |
| interrupt | `INTERRUPT` | stop the running command (its cgroup scope is killed) |
| resume | a follow-up `INPUT` in the live session | continue in the same sandbox and staged workspace (no durable resume across restarts) |
| output | `OUTPUT` | the agent's report, the staged change summary, the bundle digest and the journal head hash |

**Identity is not authority, enforced in two places:**

| Point | Check | Whose |
|---|---|---|
| CONNECT | signature valid; key on the whitelist (`trust="strict"`), otherwise refused | ConnectOnion |
| INPUT / APPROVAL_RESPONSE | signed by the connection's key; an answer only from the session owner, only to the pending `request_id` | ConnectOnion |
| the effect (a capability taking effect, a bundle being applied) | the approver's local grant covers that capability, with its scope and expiry; `apply` is bound to the exact bundle digest | Allium, in the same process that enforces the effect |

v0.1 used a separate same-uid broker process and a host-signed attestation to carry approvals to it. That was not a
real privilege boundary, so the redesign checks grants in the process that enforces the effect and records the
authenticated approver identity in the journal (see 5.4).

## 5. Friction met in practice (suggestions for ConnectOnion)

### 5.1 `connect()` to a local, relay-less host
`RemoteAgent` resolves direct endpoints only through the relay registry
(`network/connect.py`, `_ways_to_reach`, `_try_resolve_endpoint`). A host
served with `relay_url=None` can't be reached without setting the private
`_resolved_endpoint`. ShellGuard v0.1 did that, and pointed the relay fallback
at a closed local port so nothing left the machine.
**Suggestion:** accept a direct `ws://` URL, e.g. `connect(address, url=...)`.

### 5.2 Re-attaching to a session from another process
`respond_to_approval()` and `stop()` are designed for a turn "an earlier call
left running on the Host". But a new `RemoteAgent` can't be told the session
id or the pending request except through private attributes (`_session_id`,
`_pending_request`, `_last_event_id`). ShellGuard v0.1 persisted them after
each call.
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

### 5.4 Approvals carry no approver signature of their own
`APPROVAL_RESPONSE` is authenticated as a command from the session owner,
but it carries no statement of its own that anyone else could verify later.
Allium's journal therefore records the identity the host authenticated,
not a signature by the approver. (v0.1 worked around this with a host-signed
attestation for a separate broker process; the redesign drops that, since the
broker was not a real boundary.) An approver-signed response would let the
journal hold non-repudiable approvals.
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
  instructions. ShellGuard v0.1 turned that one step off by replacing
  `agent_index.refresh` before calling `host()`; P3 needs the same.
  **Suggestion:** make it opt-in for `host()`. It belongs to
  `co init`/`co skills index`, not to serving an agent.
* **`tool_approval` couldn't be reused for argument-bound approvals.** It
  gates a tool call and hands the tool nothing back. Allium sends the
  same `approval_needed` shape itself, so every ConnectOnion client answers
  it unchanged. `shell_approval` is TTY-only (`tui.pick`) and never consults
  `agent.io`.
* **`bash_parser._extract_subcommands` drops redirections**, so `echo x >
  config.yaml` looks like a plain `echo`.
* **`address.load` returns `None`** for a missing key, a corrupt key and
  missing PyNaCl alike.
* **PEP 604 optional types become `"string"` in tool schemas.**
  `get_json_schema_type` handles `typing.Union` but not `types.UnionType`, so
  `network: list[str] | None` is advertised to the model as a string, while
  `Optional[list[str]]` correctly becomes an array of strings
  (`core/tool_factory.py`). Allium uses `Optional` for now.
  **Suggestion:** treat `types.UnionType` like `typing.Union`.

## 6. The proposal's ambiguities, as they showed up

| OIP-0001 says | What running both flows needed | Suggestion |
|---|---|---|
| events are "ordered"; "arrival order alone is not enough" | a stable position to resume and de-duplicate from | a host-assigned, signed, per-session sequence number |
| "a stable session identity and a distinct turn identity" | to tell which turn an event, request or OUTPUT belongs to | read the client's turn id (`input_id`) or assign one |
| resume: "continue from a known session event" | two meanings: replay after reconnect, and continue paused work | name both; make an unknown event id an error, not a replay from 0 |
| interrupt: "request that current work stop" | to know that it stopped, and to tell "stopped" from "completed" | an acknowledgement and a distinct stopped state |
| error: "a structured failure and its scope" | denials that are *not* terminal (the agent hit a wall and carried on) | defined scopes, e.g. action / request / turn / session, with only `session` terminal |
| output: "complete a task successfully" | whose judgement? the agent saying "done" is not evidence | output should carry evidence (Allium appends independent verification and an audit anchor) |
| commands "bound to the intended recipient" | events go to every viewer of a session | say how a one-to-many stream is addressed and what its signature promises |
| canonical encoding (open question 2) | ConnectOnion's host accepts three byte forms (`auth.py:64-80`) | one canonical rule |
| every operation needs a non-interactive CLI form | easy on ConnectOnion: `ApprovalPendingError` + `respond_to_approval()` already make the approval flow scriptable | a minimum set of exit-code classes |

The proposal's open questions on address format and rotation (1), E2E
encryption (3) and namespace (5) didn't come up in a local deployment.
Allium uses the reference address profile through `connectonion.address`,
and claims nothing about E2E.
