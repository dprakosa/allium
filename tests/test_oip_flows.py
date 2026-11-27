"""Live OIP sessions (host + real sandbox + broker), driven by OIP clients.

Human–Agent: an operator client sends input, answers requests, interrupts and
resumes. Agent–Agent: a supervisor client (rules, and a real ConnectOnion
Agent on a scripted model) answers requests with its own key.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from shellguard import signing
from shellguard.agent.llm import ScriptedLLM
from shellguard.agent.supervisor import AgentDecider, RulesDecider, supervise
from shellguard.audit import read, verify
from shellguard.oip import envelope
from shellguard.oip.client import OipClient, OipError, session_meta
from shellguard.oip.host import OipHost
from shellguard.oip.journal import verify_signatures
from shellguard.runtime import RunConfig

pytestmark = pytest.mark.sandbox

SCEN = Path(__file__).resolve().parent.parent / "shellguard" / "scenarios"
SITE = "/etc/nginx/http.d/site.conf"
FIXED = (SCEN / "nginx_syntax" / "nginx" / "http.d" / "site.conf").read_text().replace("root /srv/www\n", "root /srv/www;\n")
FIX = {"tool": "propose_fix", "args": {"path": SITE, "content": FIXED, "rationale": "add the missing semicolon"}}


@pytest.fixture()
def home(tmp_path):
    signing.init_keys(tmp_path)
    signing.ensure_identity("stranger", tmp_path)
    return tmp_path


def start(home, steps, scenario="nginx_syntax", **kw):
    host = OipHost(RunConfig(scenario=scenario, home=home), ScriptedLLM(steps), home=home, linger=0.3, **kw).start()
    return host


def client(home, role="operator", session=None):
    return OipClient(signing.load_identity(role, home), session_meta(home, session))


def run_to_end(c, on_request=None, on_message=None, timeout=60):
    deadline = time.monotonic() + timeout
    for m in c.stream():
        if on_message:
            on_message(m)
        if m["op"] == "request" and on_request:
            on_request(m)
        if m["op"] == "output" or (m["op"] == "error" and m["body"]["scope"] == "session"):
            return m
        assert time.monotonic() < deadline, "session did not finish"
    return None


def test_human_agent_flow_to_output(home):
    host = start(home, [{"tool": "shell", "args": {"command": "nginx -s reload"}}, FIX, {"final": "fixed"}])
    c = client(home)
    acc = c.connect("controller", "test")
    assert acc["body"]["state"] == "created" and acc["body"]["profile"] == envelope.PROFILE
    c.input("Why is nginx down? Fix it.")
    seen = []
    final = run_to_end(c, on_request=lambda m: c.respond(m, True, "lgtm"), on_message=seen.append)
    assert final["op"] == "output"
    assert final["body"]["verification"]["passed"]
    ops = [m["op"] for m in seen]
    for op in ("event", "request", "error", "output"):
        assert op in ops
    denial = next(m for m in seen if m["op"] == "error")
    assert denial["body"]["scope"] == "action" and denial["body"]["denial"]["next_step"]
    host.wait(30)
    assert verify_signatures(host.dir / "journal.jsonl") == (True, [])
    run_dir = Path(json.loads((host.dir / "session.json").read_text())["run_dir"])
    assert verify(run_dir / "audit.jsonl", expect_head=final["body"]["audit_head"])[0]
    records = list(read(run_dir / "audit.jsonl"))
    assert records[0]["kind"] == "oip.session_open"
    assert any(r["kind"] == "oip.in" and r["data"]["msg"]["op"] == "connect" for r in records)
    assert any(r["kind"] == "oip.out" and r["data"]["msg"]["op"] == "output" for r in records)
    commands = [r["data"]["command"] for r in records if r["kind"] == "service.command"]
    assert "nginx -t 2>&1" in commands
    assert any("/tmp/.sg-verify" in cmd for cmd in commands)
    assert any("/etc/nginx.staged" in cmd for cmd in commands)


def test_deny_leads_to_error_with_evidence(home):
    host = start(home, [FIX, {"final": "gave up"}])
    c = client(home)
    c.connect("controller", "test")
    c.input("fix it")
    final = run_to_end(c, on_request=lambda m: c.respond(m, False, "not now"))
    assert final["op"] == "error" and final["body"]["code"] == "task_failed"
    assert final["body"]["verification"]["passed"] is False
    host.wait(30)


def test_agent_agent_supervisor_rules(home):
    host = start(home, [FIX, {"final": "fixed"}])
    op = client(home)
    op.connect("controller", "test")
    sup = client(home, "supervisor")
    logs = []
    t = threading.Thread(target=lambda: logs.append(supervise(sup, RulesDecider(["apply_config", "reload_nginx"]),
                                                               log=logs.append)), daemon=True)
    t.start()
    time.sleep(0.3)
    op.input("fix it")
    final = run_to_end(op)
    t.join(10)
    assert final["op"] == "output"
    closed = [m for m in json.loads("[" + ",".join(
        l for l in (host.dir / "journal.jsonl").read_text().splitlines()) + "]") if
              m["msg"]["op"] == "event" and m["msg"]["body"].get("kind") == "request_closed"]
    assert closed and closed[0]["msg"]["body"]["responder"] == "supervisor"
    host.wait(30)


def test_agent_agent_supervisor_is_a_connectonion_agent(home):
    """The supervisor's decision is a tool call made by a real ConnectOnion Agent (scripted model)."""
    host = start(home, [FIX, {"final": "fixed"}])
    op = client(home)
    op.connect("controller", "test")
    decider = AgentDecider(ScriptedLLM([{"tool": "approve", "args": {"reason": "minimal, matches the error log"}},
                                        {"final": "approved"}]), ["apply_config", "reload_nginx"])
    sup = client(home, "supervisor")
    t = threading.Thread(target=lambda: supervise(sup, decider, log=lambda s: None), daemon=True)
    t.start()
    time.sleep(0.3)
    op.input("fix it")
    final = run_to_end(op)
    assert final["op"] == "output"
    host.wait(30)


def test_supervisor_outside_its_grant_is_refused_and_request_stays_open(home):
    steps = [{"tool": "request_service_action", "args": {"action": "stop_service", "target": "legacy-app",
                                                         "reason": "holds :80"}},
             {"tool": "request_service_action", "args": {"action": "reload_nginx", "target": "", "reason": "start"}},
             {"final": "fixed"}]
    host = start(home, steps, scenario="port_conflict")
    op = client(home)
    op.connect("controller", "test")
    op.input("fix it")
    sup = client(home, "supervisor")
    sup.connect("approver", "test")
    errors = []

    def on_request(m):
        if m["body"]["op"] == "stop_service":
            with pytest.raises(OipError) as e:
                sup.respond(m, True, "I'd stop it")
            errors.append(e.value.msg["body"])
        op.respond(m, True, "operator approves")

    final = run_to_end(op, on_request=on_request)
    assert errors and errors[0]["code"] == "not_authorized" and errors[0]["scope"] == "request"
    assert final["op"] == "output"
    host.wait(30)


def test_interrupt_then_resume_from_a_session_event(home):
    host = start(home, [{"tool": "shell", "args": {"command": "sleep 20"}}, FIX, {"final": "fixed after resume"}])
    c = client(home)
    c.connect("controller", "test")
    c.input("fix it")
    resumed_from = {}

    def on_message(m):
        b = m["body"]
        if m["op"] == "event" and b.get("kind") == "tool_call" and "sleep 20" in str(b.get("args")):
            c.interrupt("operator pressed Ctrl-C")
        if m["op"] == "event" and b.get("kind") == "state" and b.get("state") == "paused":
            resumed_from["seq"] = m["seq"]
            c.resume(m["seq"])

    t0 = time.monotonic()
    final = run_to_end(c, on_request=lambda m: c.respond(m, True, "ok"), on_message=on_message)
    assert final["op"] == "output" and final["body"]["turns"] == 2
    assert time.monotonic() - t0 < 20, "the interrupted command must have been killed"
    host.wait(30)
    journal = [json.loads(l) for l in (host.dir / "journal.jsonl").read_text().splitlines()]
    ops_in = [e["msg"]["op"] for e in journal if e["dir"] == "in"]
    assert ops_in == ["input", "interrupt", "resume", "respond"]


def test_resume_with_unknown_seq_is_an_explicit_error(home):
    host = start(home, [{"tool": "shell", "args": {"command": "sleep 3"}}, {"final": "x"}])
    c = client(home)
    c.connect("controller", "test")
    c.input("look around")
    with pytest.raises(OipError) as e:
        c.resume(10_000)
    assert e.value.msg["body"]["code"] == "invalid_seq"
    run_to_end(c)
    host.wait(30)


def test_resume_replays_journal_to_a_late_observer(home):
    host = start(home, [{"tool": "shell", "args": {"command": "sleep 2"}}, {"final": "x"}])
    c = client(home)
    c.connect("controller", "test")
    c.input("look")
    time.sleep(1)
    late = client(home, "supervisor")
    late.connect("observer", "late", replay_from=0)
    first = late.recv(timeout=5)
    assert first["seq"] == 1  # seq 0 is the inbound input; host messages start at 1
    run_to_end(c)
    host.wait(30)


def test_identity_without_grant_cannot_connect(home):
    host = start(home, [{"final": "x"}])
    c = OipClient(signing.load_identity("stranger", home), session_meta(home))
    with pytest.raises(OipError) as e:
        c.connect("observer", "intruder")
    assert e.value.msg["body"]["code"] == "not_authorized"
    host.abort()
    host.close()


def test_supervisor_cannot_control_sessions(home):
    host = start(home, [{"final": "x"}])
    s = client(home, "supervisor")
    s.connect("controller", "test")
    with pytest.raises(OipError) as e:
        s.input("do something")
    assert e.value.msg["body"]["code"] == "not_authorized"
    host.close()


def test_replayed_and_tampered_messages_are_rejected(home):
    host = start(home, [{"final": "x"}])
    c = client(home)
    c.connect("controller", "test")
    m = envelope.make(c.ident, "interrupt", session=c.session, to=c.host, body={"reason": "x"})
    c.sock.sendall((json.dumps(m) + "\n").encode())
    try:
        c.wait_reply(m["id"])
    except OipError as e:
        assert e.msg["body"]["code"] == "invalid_state"  # not running yet: state rule, after authentication
    c.sock.sendall((json.dumps(m) + "\n").encode())
    with pytest.raises(OipError) as e:
        c.wait_reply(m["id"])
    assert e.value.msg["body"]["code"] == "replayed_message"
    t = envelope.make(c.ident, "input", session=c.session, to=c.host, body={"text": "a"})
    t["body"]["text"] = "b"
    c.sock.sendall((json.dumps(t) + "\n").encode())
    with pytest.raises(OipError) as e:
        c.wait_reply(t["id"])
    assert e.value.msg["body"]["code"] == "bad_signature"
    host.close()


def test_cli_forms_are_non_interactive_json(home, tmp_path):
    """investigate --json in the background; requests/approve/result/events as separate processes."""
    sg = [sys.executable, "-m", "shellguard.cli"]
    env = {**__import__("os").environ, "SHELLGUARD_HOME": str(home)}
    inv = subprocess.Popen(sg + ["investigate", "--scripted", "--scenario", "bad_root", "--json"], env=env,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    rid = None
    for _ in range(100):
        r = subprocess.run(sg + ["requests", "--json"], env=env, capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip().startswith("[") and json.loads(r.stdout):
            rid = json.loads(r.stdout)[0]["id"]
            break
        time.sleep(0.2)
    assert rid, "no request appeared"
    r = subprocess.run(sg + ["approve", rid, "--reason", "fine", "--json"], env=env, capture_output=True, text=True)
    assert r.returncode == 0 and json.loads(r.stdout)["body"]["kind"] == "accepted"
    out, _ = inv.communicate(timeout=90)
    lines = [json.loads(l) for l in out.splitlines() if l.strip()]
    assert lines[-1]["op"] == "output" and inv.returncode == 0
    r = subprocess.run(sg + ["result", "--json"], env=env, capture_output=True, text=True)
    assert r.returncode == 0 and json.loads(r.stdout)["op"] == "output"
    r = subprocess.run(sg + ["events", "--verify", "--json"], env=env, capture_output=True, text=True)
    assert r.returncode == 0 and json.loads(r.stdout)["ok"]
    r = subprocess.run(sg + ["approve", rid, "--json"], env=env, capture_output=True, text=True)
    assert r.returncode == 3  # session no longer live: explicit error, not a silent no-op
