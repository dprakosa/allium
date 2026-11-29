"""The worker agent in a real sandbox, driven by ConnectOnion's agent loop with a scripted model.

Each test is one of Allium's claims: ordinary in-boundary work needs no approval; a capability the worker lacks is
requested, and takes effect only if the approver's *local grant* covers it (identity is not authority); a `once`
grant lasts one execution; nothing persists until an approver holding `apply` applies the exact change set; and
the journal records all of it.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from allium.agent import build_tools
from allium.authz import Participant, Unauthorised
from allium.profile import Profile
from allium.run import RunUI, execute
from allium.session import Session, operator

from .conftest import make_repo
from .scripted_llm import ScriptedLLM, last_tool_result

pytestmark = pytest.mark.sandbox

SUPERVISOR = Participant("co:0xsupervisor", ("net:pypi.org", "net:files.pythonhosted.org"), "session", 600)


@pytest.fixture()
def repo(tmp_path, state, staged_ready):
    return make_repo(tmp_path / "repo", {"calc.py": "def add(a, b):\n    return a - b\n",
                                         "test_calc.py": "from calc import add\nassert add(2, 2) == 4\n"},
                     gitignore="__pycache__/\n")


def journal(session: Session) -> list[dict]:
    return [json.loads(x) for x in (session.dir / "journal.jsonl").read_text().splitlines()]


def kinds(session: Session) -> list[str]:
    return [r["kind"] for r in journal(session)]


def final(m) -> dict:
    return {"final": last_tool_result(m)}


def test_in_boundary_work_needs_no_approval_and_stays_staged(repo):
    asked = []
    llm = ScriptedLLM([
        {"tool": "shell", "args": {"command": "python3 -B test_calc.py; echo rc=$?"}},
        {"tool": "shell", "args": {"command": "sed -i 's/a - b/a + b/' calc.py && python3 -B test_calc.py && echo PASS"}},
        final,
    ])
    r = execute(repo, "make the test pass", llm, Profile(timeout=60), RunUI(approve=lambda e: asked.append(e) or {}))
    assert asked == [] and "PASS" in r.summary and r.error is None
    assert r.changes == [("M", "calc.py")]
    assert "a - b" in (repo / "calc.py").read_text(), "nothing reaches the real workspace before apply"
    assert "capability.requested" not in kinds(r.session)


def test_a_declined_network_request_does_not_run_the_command(repo):
    seen = []
    llm = ScriptedLLM([
        {"tool": "shell", "args": {"command": "touch ran.txt", "network": ["pypi.org"], "reason": "install deps"}},
        final,
    ])
    r = execute(repo, "t", llm, Profile(timeout=60),
                RunUI(approve=lambda e: seen.append(e) or {"approved": False, "feedback": "use the stdlib"}))
    assert seen[0]["capabilities"] == ["net:pypi.org"] and seen[0]["command"] == "touch ran.txt"
    assert seen[0]["reason"] == "install deps"
    assert "Not run" in r.summary and "use the stdlib" in r.summary
    assert r.changes == []                                       # the command never ran
    decided = next(x["data"] for x in journal(r.session) if x["kind"] == "capability.decided")
    assert decided["approved"] is False and decided["approver"] == operator()


def test_a_once_grant_lasts_exactly_one_execution(repo):
    llm = ScriptedLLM([
        {"tool": "shell", "args": {"command": "true", "network": ["pypi.org"], "reason": "r"}},
        {"tool": "shell", "args": {"command": "curl -sS -m 5 https://pypi.org/simple/ -o /dev/null; echo rc=$?"}},
        {"tool": "shell", "args": {"command": "true", "network": ["pypi.org"], "reason": "again"}},
        final,
    ])
    asks = []
    r = execute(repo, "t", llm, Profile(timeout=60),
                RunUI(approve=lambda e: asks.append(e) or {"approved": True, "scope": "once"}))
    assert len(asks) == 2, "a once grant is consumed; the same host is asked for again"
    execs = [x["data"] for x in journal(r.session) if x["kind"] == "exec"]
    assert execs[0]["grant"] and execs[1]["grant"] is None and execs[2]["grant"]
    assert execs[1]["net_refusals"] and "not granted" in execs[1]["net_refusals"][0]   # no grant, no network


def test_a_session_grant_is_not_asked_for_again(repo):
    llm = ScriptedLLM([
        {"tool": "shell", "args": {"command": "true", "network": ["pypi.org"]}},
        {"tool": "shell", "args": {"command": "true", "network": ["pypi.org"]}},
        final,
    ])
    asks = []
    execute(repo, "t", llm, Profile(timeout=60),
            RunUI(approve=lambda e: asks.append(e) or {"approved": True, "scope": "session"}))
    assert len(asks) == 1


def test_refused_destinations_are_explained_to_the_agent(repo):
    llm = ScriptedLLM([{"tool": "shell", "args": {"command": "curl -sS -m 5 https://example.com -o /dev/null"}},
                       final])
    r = execute(repo, "t", llm, Profile(timeout=60))
    assert "network refused: example.com:443" in r.summary and 'network=["example.com"]' in r.summary
    assert "net.refused" in kinds(r.session)


def test_ip_literals_are_refused_before_anyone_is_asked(repo):
    asks = []
    llm = ScriptedLLM([{"tool": "shell", "args": {"command": "true", "network": ["10.0.0.1"]}}, final])
    r = execute(repo, "t", llm, Profile(timeout=60), RunUI(approve=lambda e: asks.append(e) or {"approved": True}))
    assert asks == [] and "hostnames" in r.summary


class FakeIO:
    """Stands in for a remote ConnectOnion participant's channel: records requests, answers with a fixed reply."""

    def __init__(self, reply: dict):
        self.reply, self.sent = reply, []

    def send(self, event):
        self.sent.append(event)

    def receive(self):
        return self.reply


class FakeAgent:
    def __init__(self, participant: str, reply: dict):
        self.io = FakeIO(reply)
        self.current_session = {"requester": {"participant": participant}}


def test_identity_is_not_authority_for_a_supervisor(repo):
    """A supervising participant approves something outside its local grant: Allium refuses, the command never runs.
    Inside its grant, the same approval takes effect."""
    session, _, _ = Session.open(repo)
    authority = session.authority([SUPERVISOR])
    with session.live(Profile(timeout=60), authority) as live:
        shell, _read = build_tools(live, authority)
        sup = FakeAgent("co:0xsupervisor", {"approved": True, "scope": "once"})
        out = shell("touch outside.txt", network=["evil.example"], reason="exfil", agent=sup)
        assert "identity is not authority" in out and "co:0xsupervisor may not grant net:evil.example" in out
        inside = shell("touch inside.txt", network=["pypi.org"], reason="deps", agent=sup)
        assert "exit code: 0" in inside
        stranger = FakeAgent("co:0xstranger", {"approved": True})
        assert "not a participant" in shell("touch s.txt", network=["pypi.org"], agent=stranger)
        staged, _ = live.changes()
    assert staged == [("A", "inside.txt")]
    decided = [r["data"] for r in journal(session) if r["kind"] == "capability.decided"]
    assert [(d["approver"], d["approved"], d["refused_by_policy"]) for d in decided] == [
        ("co:0xsupervisor", False, True), ("co:0xsupervisor", True, False), ("co:0xstranger", False, True)]


def test_only_an_approver_holding_apply_can_persist_the_change_set(repo):
    session, _, _ = Session.open(repo)
    session.exec("sed -i 's/a - b/a + b/' calc.py", Profile(timeout=60))
    b, _ = session.review()
    with pytest.raises(Unauthorised, match="identity is not authority"):
        session.apply(b.digest, approver="co:0xsupervisor", authority=session.authority([SUPERVISOR]))
    assert "a - b" in (repo / "calc.py").read_text()
    session.apply(b.digest)                                  # the local operator holds apply
    assert "a + b" in (repo / "calc.py").read_text()
    recs = journal(session)
    assert any(r["kind"] == "capability.refused" and r["data"]["approver"] == "co:0xsupervisor" for r in recs)
    assert recs[-1]["kind"] == "changes.applied" and recs[-1]["data"]["applied_by"] == operator()


def test_interrupt_stops_the_running_command_and_resume_continues(repo):
    """Interrupt once `sleep 30` is really running in the sandbox; the command's scope is killed, then the operator's
    guidance resumes the same session."""
    import time

    resumed, signal = [], threading.Event()
    llm = ScriptedLLM([{"tool": "shell", "args": {"command": "sleep 30"}},
                       {"tool": "shell", "args": {"command": "echo after-resume > resumed.txt"}},
                       final])

    def interrupt_once_sleep_runs():
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            sessions = list((Session.root() / "sessions").glob("*/journal.jsonl"))
            if sessions and "sleep 30" in sessions[0].read_text():
                time.sleep(1.0)                                 # the command is running inside the sandbox
                signal.set()
                return
            time.sleep(0.05)
    threading.Thread(target=interrupt_once_sleep_runs, daemon=True).start()
    r = execute(repo, "t", llm, Profile(timeout=60),
                RunUI(interrupt_signal=signal, resume=lambda: resumed.append(1) or "carry on"))
    assert resumed == [1]
    first_exec = next(x["data"] for x in journal(r.session) if x["kind"] == "exec")
    assert first_exec["command"] == "sleep 30" and first_exec["cancelled"] and first_exec["duration"] < 10
    assert ("A", "resumed.txt") in r.changes
    assert "interrupt" in kinds(r.session)


def test_an_interrupt_before_a_command_starts_prevents_it(repo):
    llm = ScriptedLLM([{"tool": "shell", "args": {"command": "touch never.txt"}}, final])
    r = execute(repo, "t", llm, Profile(timeout=60),
                RunUI(interrupt_when=lambda e: e.get("type") == "tool_call"))
    assert r.changes == [] and "exec" not in kinds(r.session)


def test_the_journal_tells_the_whole_story(repo):
    llm = ScriptedLLM([
        {"tool": "read_file", "args": {"path": "calc.py"}},
        {"tool": "shell", "args": {"command": "true", "network": ["pypi.org"], "reason": "deps"}},
        {"tool": "shell", "args": {"command": "sed -i 's/a - b/a + b/' calc.py"}},
        final,
    ])
    r = execute(repo, "fix add", llm, Profile(timeout=60), RunUI(approve=lambda e: {"approved": True}))
    b, _ = r.session.review()
    r.session.apply(b.digest)
    ok, problems = r.session.verify()
    assert ok, problems
    got = kinds(r.session)
    for k in ("session.open", "run.start", "agent.tool_call", "capability.requested", "capability.decided", "exec",
              "run.end", "changes.reviewed", "changes.applied"):
        assert k in got, k
    assert got.index("capability.requested") < got.index("capability.decided") < got.index("changes.applied")
    assert Path(r.session.dir / "bundles" / b.digest / "manifest.json").exists()


def test_the_run_command_end_to_end_non_interactively(repo, monkeypatch, capsys):
    """`allium run` itself: with no terminal, network requests are refused (nothing to approve them) and nothing is
    applied; the agent's report and the staged summary are printed."""
    import allium.agent
    from allium import cli

    llm = ScriptedLLM([
        {"tool": "shell", "args": {"command": "pip install pytest", "network": ["pypi.org"], "reason": "tests"}},
        {"tool": "shell", "args": {"command": "sed -i 's/a - b/a + b/' calc.py && python3 -B test_calc.py && echo OK"}},
        lambda m: {"final": "Fixed add(): it subtracted. " + last_tool_result(m)[-20:]},
    ])
    monkeypatch.setattr(allium.agent, "make_llm", lambda model: llm)
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    code = cli.main(["run", "-C", str(repo), "make", "the", "test", "pass"])
    out = capsys.readouterr()
    assert code == 0
    assert "Fixed add()" in out.out
    assert "$  pip install pytest" in out.err and "network access to pypi.org was not granted" in out.err
    assert "    refused  pypi.org · no operator at a terminal to approve it" in out.err   # the decision, live
    assert "1 change, not applied" in out.err and "M calc.py" in out.err
    assert "a - b" in (repo / "calc.py").read_text()
    s = Session.current(repo)
    decided = next(r["data"] for r in journal(s) if r["kind"] == "capability.decided")
    assert decided["approved"] is False and "no operator" in decided["reason"]
