"""Agent IO: ConnectOnion's WebSocketIO, observed.

We reuse ``connectonion.network.io.WebSocketIO`` as the agent's mailbox
because it already implements what interrupt needs: ``request_interrupt()``,
interruptible receive, and the ``take_interrupt`` protocol that lets
``Agent`` cancel a running tool (agent-aware tools get an
``InterruptibleIO`` lease whose ``is_cancelled()`` they poll).

ConnectOnion's host reads the outgoing log with an async forwarder. We need a
synchronous callback instead, so we override the private
``_append_agent_message`` hook (verified in connectonion 1.9.6
``network/io/websocket.py``). Every message the agent emits (trace events and
our own request events) passes through it. This is a dependency on a private
method and is recorded as such.

WebSocketIO delivers at most one interrupt per instance ("per turn"), so the
session creates a fresh SessionIO for every turn.
"""

from __future__ import annotations

from typing import Callable

from connectonion.network.io import WebSocketIO


class SessionIO(WebSocketIO):
    def __init__(self, on_event: Callable[[dict], None]):
        super().__init__()
        self._on_event = on_event

    def _append_agent_message(self, message):  # private hook, see module docstring
        super()._append_agent_message(message)
        try:
            self._on_event(dict(message))
        except Exception:  # an observer must never break the agent
            pass
