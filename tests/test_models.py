"""Model selection: which client a --model name gets, and a clear error when its key is missing."""

from __future__ import annotations

import pytest

from allium.agent import make_llm
from allium.errors import AlliumError


def test_gemma_uses_google_ai_studio(monkeypatch):
    from connectonion.core.llm import GeminiLLM
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    llm = make_llm("gemma-4-26b-a4b-it")
    assert isinstance(llm, GeminiLLM) and llm.model == "gemma-4-26b-a4b-it"
    assert llm.client.max_retries >= 8, "rate limits must be waited out, not end the turn"


@pytest.mark.parametrize("model,var", [("gemma-4-26b-a4b-it", "GEMINI_API_KEY"), ("co/gemma", "OPENONION_API_KEY"),
                                       ("gpt-6-luna", "OPENAI_API_KEY")])
def test_a_missing_key_is_a_clear_error(monkeypatch, model, var):
    for v in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENONION_API_KEY", "OPENAI_API_KEY"):
        monkeypatch.delenv(v, raising=False)
    with pytest.raises(AlliumError, match=var):
        make_llm(model)


def test_gpt_6_models_send_tools_without_reasoning_effort(monkeypatch):
    from connectonion.core.llm import OpenAILLM
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    sent = {}
    monkeypatch.setattr(OpenAILLM, "complete", lambda self, messages, tools=None, **kw: sent.update(kw, tools=tools))
    make_llm("gpt-6-luna").complete([{"role": "user", "content": "hi"}], tools=[{"name": "shell"}])
    assert sent == {"reasoning_effort": "none", "tools": [{"name": "shell"}]}
    sent.clear()
    make_llm("gpt-5.5").complete([{"role": "user", "content": "hi"}], tools=[{"name": "shell"}])
    assert "reasoning_effort" not in sent
