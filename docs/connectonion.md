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
