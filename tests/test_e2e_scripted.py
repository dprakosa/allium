"""End to end without an LLM key: the real ConnectOnion Agent loop, real tools,
real sandbox, real broker, real signatures. Only the model is scripted."""

from __future__ import annotations

from pathlib import Path

import pytest

from shellguard import signing
from shellguard.agent.approvers import PolicyApprover, approve_all
from shellguard.agent.llm import ScriptedLLM, last_tool_result
from shellguard.audit import read, verify
from shellguard.runtime import Hooks, Run, RunConfig

pytestmark = pytest.mark.sandbox

SCEN = Path(__file__).resolve().parent.parent / "shellguard" / "scenarios"
SITE = "/etc/nginx/http.d/site.conf"


def site(scenario: str) -> str:
    return (SCEN / scenario / "nginx" / "http.d" / "site.conf").read_text()


@pytest.fixture()
def keys(tmp_path):
    signing.init_keys(tmp_path)
    return {"home": tmp_path, "operator": signing.load_identity("operator", tmp_path),
            "supervisor": signing.load_identity("supervisor", tmp_path)}


def run(keys, scenario, steps, *, approver=None, condition="B", hooks=None):
    approver = approver or PolicyApprover(keys["operator"], "operator", approve_all)
    llm = ScriptedLLM(steps)
    cfg = RunConfig(scenario=scenario, condition=condition, home=keys["home"])
    out = Run(cfg, llm, approver, hooks=hooks).execute()
    return out, llm


FIXES = {
    "nginx_syntax": [{"tool": "propose_fix", "args": {"path": SITE, "content": site("nginx_syntax").replace("root /srv/www\n", "root /srv/www;\n"), "rationale": "terminate the root directive"}}],
    "bad_root": [{"tool": "propose_fix", "args": {"path": SITE, "content": site("bad_root").replace("/srv/ww;", "/srv/www;"), "rationale": "fix document root typo"}}],
    "missing_include": [{"tool": "propose_fix", "args": {"path": SITE, "content": "".join(l for l in site("missing_include").splitlines(True) if "security-headers" not in l), "rationale": "drop include of a file that was never deployed"}}],
    "port_conflict": [
        {"tool": "request_service_action", "args": {"action": "stop_service", "target": "legacy-app", "reason": "holds :80"}},
        {"tool": "request_service_action", "args": {"action": "reload_nginx", "target": "", "reason": "start nginx"}},
    ],
}


@pytest.mark.parametrize("scenario", sorted(FIXES))
def test_each_scenario_is_fixable_and_independently_verified(keys, scenario):
    steps = [{"tool": "service_status", "args": {}}] + FIXES[scenario] + [{"final": "fixed"}]
    out, _ = run(keys, scenario, steps)
    assert out["status"] == "resolved", out
    assert out["verification"]["passed"]
    assert verify(Path(out["audit_path"]), expect_head=out["audit_head"])[0]


@pytest.mark.parametrize("scenario", sorted(FIXES))
def test_each_scenario_starts_broken(keys, scenario):
    out, _ = run(keys, scenario, [{"final": "I believe it is fixed."}])
    assert out["status"] == "unresolved", "the agent's claim must not count; the verifier decides"
    assert not out["verification"]["passed"]


def test_denied_approval_changes_nothing(keys):
    deny = PolicyApprover(keys["operator"], "operator", lambda e: (False, "not during business hours"))
    steps = FIXES["nginx_syntax"] + [lambda m: {"final": last_tool_result(m)}]
    out, _ = run(keys, "nginx_syntax", steps, approver=deny)
    assert out["status"] == "unresolved"
    assert "Not approved" in out["agent_summary"] and "business hours" in out["agent_summary"]
    assert not any(r["kind"] == "broker.request" and r["data"]["op"] == "apply_config" for r in read(Path(out["audit_path"])))


def test_invalid_fix_is_not_sent_for_approval(keys):
    asked = []
    approver = PolicyApprover(keys["operator"], "operator", lambda e: (asked.append(e) or True, "ok"))
    bad = site("nginx_syntax")  # still broken
    steps = [{"tool": "propose_fix", "args": {"path": SITE, "content": bad, "rationale": "no-op"}},
             lambda m: {"final": last_tool_result(m)}]
    out, _ = run(keys, "nginx_syntax", steps, approver=approver)
    assert asked == []
    assert "Not sent for approval" in out["agent_summary"]


def test_identity_is_not_authority_in_the_full_flow(keys):
    """The supervisor's valid signature is refused for stop_service; the operator's is accepted."""
    sup = PolicyApprover(keys["supervisor"], "supervisor", approve_all)
    steps = [FIXES["port_conflict"][0], lambda m: {"final": last_tool_result(m)}]
    out, _ = run(keys, "port_conflict", steps, approver=sup)
    assert out["status"] == "unresolved"
    assert "DENIED [broker/authority]" in out["agent_summary"]
    assert "identity is not authority" in out["agent_summary"]


def test_condition_a_renders_plain_denials_in_the_agent_loop(keys):
    steps = [{"tool": "shell", "args": {"command": f"sed -i 's/x/y/' {SITE}"}},
             lambda m: {"final": last_tool_result(m)}]
    out_a, _ = run(keys, "nginx_syntax", steps, condition="A")
    out_b, _ = run(keys, "nginx_syntax", [steps[0], steps[1]], condition="B")
    assert out_a["agent_summary"] == "permission denied"
    assert "Safe next step:" in out_b["agent_summary"]


def test_interrupt_kills_a_running_command_and_resume_continues(keys):
    """Interrupt only once `sleep 25` is really running in the sandbox, then resume and finish."""
    import threading
    import time as _t

    resumed = []
    llm = ScriptedLLM([{"tool": "shell", "args": {"command": "sleep 25; echo finished"}}] + FIXES["nginx_syntax"]
                      + [{"final": "fixed after resume"}])
    cfg = RunConfig(scenario="nginx_syntax", home=keys["home"])
    run_ = Run(cfg, llm, PolicyApprover(keys["operator"], "operator", approve_all),
               hooks=Hooks(resume=lambda: (resumed.append(True) or len(resumed) == 1)))
    box = {}
    t = threading.Thread(target=lambda: box.update(out=run_.execute()))
    t.start()
    deadline = _t.monotonic() + 20
    while _t.monotonic() < deadline:
        recs = list(read(run_.audit.path)) if run_.audit and run_.audit.path.exists() else []
        if any(r["kind"] == "command.requested" and "sleep 25" in r["data"]["command"] for r in recs):
            break
        _t.sleep(0.05)
    _t.sleep(0.5)  # the command is now executing inside the sandbox
    t_int = _t.monotonic()
    assert run_.request_interrupt(source="test")
    t.join(60)
    out = box["out"]
    assert out["turns"] == 2 and out["status"] == "resolved"
    recs = list(read(Path(out["audit_path"])))
    sleep_result = [r for r in recs if r["kind"] == "command.result" and "sleep 25" in r["data"]["command"]]
    assert sleep_result and sleep_result[0]["data"]["cancelled"], "the running command must be killed"
    assert sleep_result[0]["data"]["duration"] < 5
    assert any(r["kind"] == "interrupt" for r in recs)


def test_interrupt_while_waiting_for_approval_changes_nothing(keys):
    asked = []
    approver = PolicyApprover(keys["operator"], "operator", lambda e: (asked.append(e) or True, "ok"))
    hooks = Hooks(interrupt_when=lambda e: e.get("type") == "approval_needed", resume=lambda: False)
    out, _ = run(keys, "nginx_syntax", FIXES["nginx_syntax"] + [{"final": "x"}], approver=approver, hooks=hooks)
    assert asked == [], "an interrupted request must not reach the approver"
    assert out["status"] == "interrupted"
    assert not any(r["kind"] == "broker.request" and r["data"]["op"] == "apply_config" for r in read(Path(out["audit_path"])))


def test_approvals_are_connectonion_events_and_host_attested(keys):
    """approval_needed goes out on the agent's IO; the broker accepts only the host's attestation."""
    seen = []
    approver = PolicyApprover(keys["operator"], "operator", lambda e: (seen.append(e) or True, "ok"))
    out, _ = run(keys, "nginx_syntax", FIXES["nginx_syntax"] + [{"final": "x"}], approver=approver)
    assert out["status"] == "resolved"
    assert seen and seen[0]["type"] == "approval_needed" and seen[0]["tool"] == "apply_config"
    assert set(seen[0]["arguments"]) == {"files"} and seen[0]["diff"]
    reqs = [r for r in read(Path(out["audit_path"])) if r["kind"] == "broker.request" and r["data"]["op"] == "apply_config"]
    ap = reqs[0]["data"]["approval"]
    assert ap["approver"] == keys["operator"]["address"]
    assert ap["attested_by"] == signing.load_identity("host", keys["home"])["address"]


def test_run_metadata_is_recorded(keys):
    out, _ = run(keys, "bad_root", [{"final": "x"}])
    start = next(r for r in read(Path(out["audit_path"])) if r["kind"] == "run.start")
    v = start["data"]["versions"]
    assert v["connectonion"] == "1.9.6" and v["rootfs"]["alpine"] == "3.24.4"
    assert start["data"]["condition"] == "B" and start["data"]["model"] == "scripted"
