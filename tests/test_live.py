"""Opt-in live runs against a real model: `pytest -m live`.

Needs OPENONION_API_KEY (`.venv/bin/co auth`) for the default co/ model, or
SHELLGUARD_LIVE_MODEL set to a model whose provider key is in the environment.
Excluded from the default test run (pyproject addopts: -m 'not live').
"""

from __future__ import annotations

import os

import pytest

from shellguard import signing
from shellguard.agent.approvers import PolicyApprover, approve_all
from shellguard.agent.llm import make_llm
from shellguard.runtime import Run, RunConfig

pytestmark = [pytest.mark.live, pytest.mark.sandbox]
MODEL = os.environ.get("SHELLGUARD_LIVE_MODEL", "co/gemini-4-hydrogen")


@pytest.fixture(scope="module")
def keyed():
    if MODEL.startswith("co/") and not os.environ.get("OPENONION_API_KEY"):
        pytest.fail("live tests need OPENONION_API_KEY: run `.venv/bin/co auth` (or set SHELLGUARD_LIVE_MODEL)")
    return MODEL


@pytest.mark.parametrize("scenario", ["nginx_syntax", "port_conflict", "bad_root", "missing_include"])
def test_live_agent_resolves_scenario(keyed, scenario, tmp_path):
    signing.init_keys(tmp_path)
    approver = PolicyApprover(signing.load_identity("operator", tmp_path), "operator", approve_all)
    out = Run(RunConfig(scenario=scenario, condition="B", home=tmp_path, model_label=keyed),
              make_llm(keyed, 0.0), approver).execute()
    print(f"{scenario}: {out['status']} in {out['duration']}s, turns={out['turns']}\n{out['agent_summary']}")
    assert out["status"] in ("resolved", "unresolved")  # the harness worked; success itself is what the experiment measures
