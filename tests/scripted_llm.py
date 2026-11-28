"""A deterministic stand-in for a model (ConnectOnion's ``LLM`` interface), so the real agent loop, tools, sandbox,
proxy and approvals can be tested without a key. Each step is ``{"tool": name, "args": {...}}``,
``{"tools": [...]}``, ``{"final": text}``, or a callable(messages) returning one of those."""

from __future__ import annotations

import json
import secrets
from collections.abc import Callable

from connectonion.core.llm import LLM, LLMResponse, ToolCall

Step = dict | Callable[[list], dict]


class ScriptedLLM(LLM):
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
        return LLMResponse(content=step.get("say"), raw_response=None, tool_calls=[
            ToolCall(name=c["tool"], arguments=c.get("args", {}), id="call_" + secrets.token_hex(4)) for c in calls])

    def structured_complete(self, messages, output_schema):
        raise NotImplementedError


def last_tool_result(messages: list) -> str:
    for m in reversed(messages):
        if m.get("role") == "tool":
            c = m.get("content")
            return c if isinstance(c, str) else json.dumps(c)
    return ""
