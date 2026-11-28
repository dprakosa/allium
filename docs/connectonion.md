# ConnectOnion integration

Allium builds on [ConnectOnion](https://github.com/openonion/connectonion) (pinned to 1.9.6):

| ConnectOnion provides | Allium provides |
|---|---|
| the agent loop (`connectonion.Agent`) and model access (`co/` models through `co auth`) | the sandbox, credential and host isolation |
| agent identity (address keys) and authenticated, signed participant frames | network capability escalation through the egress proxy |
| the request/response, approval, interrupt and resume interaction model | staged changes that persist only through `apply` |
| hosted sessions (`host()`) and remote participation (`connect()`) | local grants enforced whatever a participant claims |
| | the journal of requests, decisions and persistent changes |

**Identity answers who a participant is; Allium's local policy answers what that participant is authorised to
cause.** ConnectOnion establishes identity. Allium decides authority, at the point where the effect happens.

## The interaction model

Allium's supervision interface follows the [OIP-0001](https://open-interaction-protocol.vercel.app/proposal)
interaction model, carried over ConnectOnion's own protocol (`oip/0.1`). Allium does not claim full OIP-0001
compliance: the wire format, transport and security profile are ConnectOnion's.

| Interaction | ConnectOnion | In Allium |
|---|---|---|
| request | `approval_needed` | a capability request (hosts for one command, the command as context, the agent's reason) |
| respond | `APPROVAL_RESPONSE` with `scope: once \| session` | the approver's decision, then checked against that approver's grant |
| event | trace events (`tool_call`, `tool_result`, …) | the worker's actions, shown live and journalled |
| interrupt | `INTERRUPT` | stop the turn; a running command's scope is killed |
| resume | a follow-up `INPUT` in the live session | continue in the same sandbox and staged workspace |
| output | `OUTPUT` | the agent's report and the staged change summary |

A local `allium run` uses this model in-process. The worker's tools emit `approval_needed` on the agent's IO
(ConnectOnion's `WebSocketIO`), and the terminal answers with the same reply shape a remote participant's
`APPROVAL_RESPONSE` has. Remote participants will use the same path through `host()` and `connect()`; see the
roadmap in [architecture.md](architecture.md#roadmap).

## Known ConnectOnion 1.9.6 limitations

These came up while integrating ConnectOnion with Allium. Each one is reported here with a suggestion rather than
worked around with an invented protocol.

- **Optional tool parameters written PEP 604 style become `"string"`.** `get_json_schema_type` handles
  `typing.Union` but not `types.UnionType`, so `network: list[str] | None` is advertised as a string, while
  `Optional[list[str]]` correctly becomes an array of strings (`core/tool_factory.py`). Allium uses `Optional`.
  *Suggestion:* treat `types.UnionType` like `typing.Union`.
- **Deny reasons don't reach the agent through the Python client.** The host accepts
  `{approved: false, mode, feedback}`, but `RemoteAgent` builds `APPROVAL_RESPONSE` from `approved` and `scope` only,
  so a supervisor's reason arrives as a bare "no". *Suggestion:* forward `feedback` from `on_approval`, and accept it
  in `respond_to_approval()`.
- **Approvals carry no approver signature of their own.** `APPROVAL_RESPONSE` is authenticated as a frame from the
  session owner, but carries nothing a third party could verify later, so Allium's journal records the identity the
  host authenticated. *Suggestion:* approver-signed responses, which would make journalled approvals
  non-repudiable.
- **Connecting to a local, relay-less host** requires setting `RemoteAgent`'s private `_resolved_endpoint`.
  *Suggestion:* `connect(address, url="ws://…")`.
- **Re-attaching to a session from another process** is possible only through private attributes (`_session_id`,
  `_pending_request`). *Suggestion:* a public `RemoteAgent.attach(session_id)`.
- **`host()` edits files in your home directory.** On startup it refreshes a command block in
  `~/.claude/CLAUDE.md` and `~/.codex/AGENTS.md` when those directories exist. *Suggestion:* make this opt-in; it
  belongs to `co init`, not to serving an agent.
- **No host-side approval timeout.** A request waits until it is answered or interrupted.
