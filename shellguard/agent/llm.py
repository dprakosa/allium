"""LLM plumbing.

* ``ScriptedLLM``: a deterministic stand-in implementing ConnectOnion's
  ``LLM`` interface (``complete`` / ``structured_complete``, verified in
  connectonion 1.9.6 ``core/llm.py``). Keyless tests drive the real Agent
  loop, real tools, real sandbox and real broker with it.
* ``make_llm``: the live model via ``connectonion.core.llm.create_llm``, with
  sampling parameters pinned (e.g. temperature) so both experimental
  conditions call the model identically. ``create_llm``'s providers accept
  extra ``complete(**kwargs)``; ``Agent`` itself passes none, hence the wrapper.
"""

from __future__ import annotations

import json
import secrets
from collections.abc import Callable
from typing import Any

from connectonion.core.llm import LLM, LLMResponse, ToolCall, create_llm

Step = dict | Callable[[list], dict]


class ScriptedLLM(LLM):
    """Each step is ``{"tool": name, "args": {...}}``, ``{"tools": [...]}``,
    ``{"final": text}``, or a callable(messages) returning one of those."""

    model = "scripted"

    def __init__(self, steps: list[Step]):
        self.steps = list(steps)
        self.calls: list[list] = []

    def complete(self, messages, tools=None, **kwargs) -> LLMResponse:
        self.calls.append(messages)
        if not self.steps:
            return LLMResponse(content="(script exhausted)", tool_calls=[], raw_response=None)
        step = self.steps.pop(0)
        if callable(step):
            step = step(messages)
        if "final" in step:
            return LLMResponse(content=step["final"], tool_calls=[], raw_response=None)
        calls = step.get("tools") or [step]
        return LLMResponse(
            content=step.get("say"),
            tool_calls=[ToolCall(name=c["tool"], arguments={"summary": "scripted", **c.get("args", {})},
                                 id="call_" + secrets.token_hex(4)) for c in calls],
            raw_response=None,
        )

    def structured_complete(self, messages, output_schema):
        raise NotImplementedError("ScriptedLLM does not support structured output")


def last_tool_result(messages: list) -> str:
    for m in reversed(messages):
        if m.get("role") == "tool":
            c = m.get("content")
            return c if isinstance(c, str) else json.dumps(c)
    return ""


class PinnedLLM(LLM):
    """Delegates to a real provider with fixed sampling parameters."""

    def __init__(self, inner: LLM, **params: Any):
        self.inner = inner
        self.params = params
        self.model = getattr(inner, "model", "unknown")

    def complete(self, messages, tools=None, **kwargs) -> LLMResponse:
        return self.inner.complete(messages, tools=tools, **{**self.params, **kwargs})

    def structured_complete(self, messages, output_schema):
        return self.inner.structured_complete(messages, output_schema)


def make_llm(model: str, temperature: float | None = 0.0) -> LLM:
    inner = create_llm(model)
    return PinnedLLM(inner, temperature=temperature) if temperature is not None else inner
