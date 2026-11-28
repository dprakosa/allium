"""ShellGuard served by ConnectOnion's host(), driven through connectonion.connect().

Each test starts a real `shellguard serve` process (local-only, scripted model,
isolated HOME so ConnectOnion writes nothing into the real home directory) and
talks to it over ConnectOnion's signed WebSocket protocol.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from shellguard import signing
from shellguard.audit import read, verify
from shellguard.cli import wait_for_host
from shellguard.remote import parse_verification, remote_agent

pytestmark = pytest.mark.sandbox

SCEN = Path(__file__).resolve().parent.parent / "shellguard" / "scenarios"
SITE = "/etc/nginx/http.d/site.conf"
FIXED = (SCEN / "nginx_syntax" / "nginx" / "http.d" / "site.conf").read_text().replace("root /srv/www\n", "root /srv/www;\n")
FIX = {"tool": "propose_fix", "args": {"path": SITE, "content": FIXED, "rationale": "add the missing semicolon"}}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Served:
    def __init__(self, tmp: Path, scenario: str, steps: list):
        self.home = tmp / "sg"
        signing.init_keys(self.home)
        signing.ensure_identity("stranger", self.home)
        cache = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")  # the base rootfs lives here
        self.env = {**os.environ, "SHELLGUARD_HOME": str(self.home), "HOME": str(tmp / "home"),
                    "XDG_CACHE_HOME": cache}
        (tmp / "home" / ".claude").mkdir(parents=True, exist_ok=True)   # present, so ConnectOnion would write
        (tmp / "home" / ".codex").mkdir(parents=True, exist_ok=True)
        script = tmp / "script.json"
        script.write_text(json.dumps(steps))
        self.port = free_port()
        self.log = open(tmp / "serve.log", "wb")
        self.proc = subprocess.Popen([sys.executable, "-m", "shellguard.cli", "serve", "--scenario", scenario,
                                      "--port", str(self.port), "--script", str(script)],
                                     env=self.env, stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True)
        wait_for_host(self.port, self.proc, timeout=90)
        self.meta = json.loads((self.home / "served" / "latest.json").read_text())

    def ident(self, role: str) -> dict:
        return signing.load_identity(role, self.home)

    def remote(self, role: str = "operator"):
        return remote_agent(self.ident(role), self.meta)

    def cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-m", "shellguard.cli", *args], env=self.env,
                              capture_output=True, text=True, timeout=180)

    def stop(self) -> None:
        if self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGINT)
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait()
        self.log.close()


@pytest.fixture()
def serve(tmp_path, sandbox_ready):
    started = []

    def start(scenario: str, steps: list) -> Served:
        s = Served(tmp_path, scenario, steps)
        started.append(s)
        return s

    yield start
    for s in started:
        s.stop()


def test_human_agent_interactive_approval(serve):
    """Operator RemoteAgent: INPUT, approval_needed → on_approval → APPROVAL_RESPONSE, OUTPUT with verification."""
    s = serve("nginx_syntax", [{"tool": "shell", "args": {"command": "nginx -s reload"}}, FIX, {"final": "fixed"}])
    r = s.remote("operator")
    seen = []
    resp = r.input("Why is nginx down? Fix it.", timeout=120, on_approval=lambda ev: (seen.append(ev), True)[1])
    v = parse_verification(resp.text)
    assert v and v["passed"], resp.text
    assert seen[0]["type"] == "approval_needed" and seen[0]["tool"] == "apply_config" and seen[0]["diff"]
    audit = Path(s.meta["audit"])
    recs = list(read(audit))
    assert verify(audit, expect_head=v["audit_head"])[0]
    ap = next(rec["data"]["approval"] for rec in recs
              if rec["kind"] == "broker.request" and rec["data"]["op"] == "apply_config")
    assert ap["approver"] == s.ident("operator")["address"], "the broker must see the authenticated session owner"
    assert ap["attested_by"] == s.meta["address"], "attested by the ConnectOnion host key"
    assert any(rec["kind"] == "denial" and rec["data"]["layer"] == "policy" for rec in recs)


def test_cli_forms_non_interactive(serve):
    """ask → (pending) requests → approve → result, each a separate process with --json."""
    s = serve("bad_root", [{"tool": "propose_fix", "args": {
        "path": SITE, "content": (SCEN / "bad_root" / "nginx" / "http.d" / "site.conf").read_text()
        .replace("/srv/ww;", "/srv/www;"), "rationale": "typo"}}, {"final": "fixed the root"}])
    st = s.cli("status", "--json")
    assert st.returncode == 0 and json.loads(st.stdout)["kind"] == "status"
    ask = s.cli("ask", "web01's health check fails. Fix it.", "--json")
    assert ask.returncode == 10, ask.stderr
    pending = json.loads(ask.stdout)
    assert pending["kind"] == "request" and pending["frame"]["tool"] == "apply_config"
    rq = json.loads(s.cli("requests", "--json").stdout)
    assert rq[0]["frame"]["id"] == pending["frame"]["id"]
    ap = s.cli("approve", pending["frame"]["id"], "--json")
    assert ap.returncode == 0, ap.stdout + ap.stderr
    out = json.loads(ap.stdout)
    assert out["kind"] == "output" and out["verification"]["passed"]
    res = s.cli("result", "--json")
    assert res.returncode == 0 and json.loads(res.stdout)["verification"]["passed"]
    ev = [json.loads(line) for line in s.cli("events", "--json").stdout.splitlines()]
    assert {e["event"] for e in ev} >= {"agent.tool_call", "approval.requested", "approval.responded", "verification"}
    assert s.cli("log", "--verify", "--path", s.meta["audit"]).returncode == 0


def test_deny_via_cli_changes_nothing(serve):
    s = serve("nginx_syntax", [FIX, {"final": "could not fix"}])
    ask = s.cli("ask", "fix nginx", "--json")
    rid = json.loads(ask.stdout)["frame"]["id"]
    d = s.cli("deny", rid, "--json")
    assert d.returncode == 1
    assert json.loads(d.stdout)["verification"]["passed"] is False
    recs = list(read(Path(s.meta["audit"])))
    assert not any(r["kind"] == "broker.request" and r["data"]["op"] == "apply_config" for r in recs)


def test_serving_leaves_home_instruction_files_alone(serve, tmp_path):
    """host() startup would write ConnectOnion's command index into ~/.claude/CLAUDE.md and ~/.codex/AGENTS.md."""
    serve("nginx_syntax", [{"final": "x"}])
    assert not (tmp_path / "home" / ".claude" / "CLAUDE.md").exists()
    assert not (tmp_path / "home" / ".codex" / "AGENTS.md").exists()


def test_strangers_are_refused_at_connect(serve):
    """trust=strict + whitelist: a valid key with no grant cannot even CONNECT (ConnectOnion's fast rules)."""
    s = serve("nginx_syntax", [{"final": "x"}])
    with pytest.raises(Exception) as e:
        s.remote("stranger").input("hello", timeout=20)
    assert "forbidden" in str(e.value).lower() or "denied" in str(e.value).lower()


def test_agent_agent_supervisor(serve):
    """A supervisor ConnectOnion Agent delegates via connect() and reviews ShellGuard's approval requests."""
    from shellguard.agent.llm import ScriptedLLM
    from shellguard.agent.supervisor import RulesReviewer, make_supervisor

    s = serve("nginx_syntax", [FIX, {"final": "fixed"}])
    sup_ident = s.ident("supervisor")
    sup = make_supervisor(ScriptedLLM([{"tool": "delegate_to_shellguard", "args": {"task": "fix nginx on web01"}},
                                       {"final": "delegated"}]),
                          lambda: remote_agent(sup_ident, s.meta), RulesReviewer(), log=lambda m: None)
    sup.input("Get nginx on web01 working.")
    assert sup.reviewed and sup.reviewed[0]["reply"]["approved"]
    recs = list(read(Path(s.meta["audit"])))
    ap = next(r["data"]["approval"] for r in recs if r["kind"] == "broker.request" and r["data"]["op"] == "apply_config")
    assert ap["approver"] == sup_ident["address"]
    assert any(r["kind"] == "verification" and r["data"]["passed"] for r in recs)


def test_supervisor_identity_is_not_authority(serve):
    """The supervisor approves stop_service; the broker refuses (its grant excludes it) with an explanation."""
    from shellguard.agent.llm import ScriptedLLM
    from shellguard.agent.supervisor import RulesReviewer, make_supervisor

    s = serve("port_conflict", [{"tool": "request_service_action", "args": {
        "action": "stop_service", "target": "legacy-app", "reason": "holds :80"}}, {"final": "blocked"}])
    sup_ident = s.ident("supervisor")
    sup = make_supervisor(ScriptedLLM([{"tool": "delegate_to_shellguard", "args": {"task": "fix nginx"}},
                                       {"final": "delegated"}]),
                          lambda: remote_agent(sup_ident, s.meta), RulesReviewer(), log=lambda m: None)
    sup.input("Get nginx on web01 working.")
    recs = list(read(Path(s.meta["audit"])))
    den = [r["data"] for r in recs if r["kind"] == "denial" and r["data"]["layer"] == "broker"]
    assert den and den[0]["rule"] == "broker.not_authorized" and "identity is not authority" in den[0]["reason"]


def test_interrupt_and_resume_over_connectonion(serve):
    s = serve("nginx_syntax", [{"tool": "shell", "args": {"command": "sleep 20"}}, FIX, {"final": "fixed after resume"}])
    r = s.remote("operator")
    box = {}
    t = threading.Thread(target=lambda: box.update(resp=r.input("look, then fix", timeout=120,
                                                                  on_approval=lambda ev: True)))
    t0 = time.monotonic()
    t.start()
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if any(rec["kind"] == "command.requested" and "sleep 20" in rec["data"]["command"]
               for rec in read(Path(s.meta["audit"]))):
            break
        time.sleep(0.1)
    time.sleep(0.5)
    assert r.stop(timeout=30)
    t.join(60)
    assert time.monotonic() - t0 < 20, "the interrupted command must have been killed"
    recs = list(read(Path(s.meta["audit"])))
    assert next(rec for rec in recs if rec["kind"] == "command.result")["data"]["cancelled"]
    resp = r.input("Resume from where you stopped.", timeout=120, on_approval=lambda ev: True)
    assert parse_verification(resp.text)["passed"]
