"""Agent IO: ConnectOnion's WebSocketIO, observed.

We reuse ``connectonion.network.io.WebSocketIO`` as the agent's mailbox
because it already implements what interrupt needs: ``request_interrupt()``,
interruptible receive, and the ``take_interrupt`` protocol that lets
``Agent`` cancel a running tool (agent-aware tools get an
``InterruptibleIO`` lease whose ``is_cancelled()`` they poll).

ConnectOnion's host reads the outgoing log with an async forwarder; the
in-process runner needs a synchronous callback instead, so this overrides the
private ``_append_agent_message`` hook, which every message the agent emits
passes through.

WebSocketIO delivers at most one interrupt per instance ("per turn"), so the
session creates a fresh SessionIO for every turn.
"""

from __future__ import annotations

from collections.abc import Callable

from connectonion.network.io import WebSocketIO


class SessionIO(WebSocketIO):
    def __init__(self, on_event: Callable[[dict], None]):
        super().__init__()
        self._on_event = on_event

    def _append_agent_message(self, message):  # private hook, see module docstring
        super()._append_agent_message(message)
        self._on_event(dict(message))
