"""Remote participants over ConnectOnion: a real `allium serve` process, driven by a supervisor through
`connectonion.connect()` with its own address key.

The supervisor approves things; Allium decides what takes effect from the supervisor's *local grant*:
identity answers who it is, the grant answers what it may cause.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest
from connectonion import address, connect

from allium.session import Session

from .conftest import make_repo

pytestmark = pytest.mark.sandbox
NO_RELAY = "ws://127.0.0.1:9"
FIX = "sed -i 's/a - b/a + b/' calc.py && python3 test_calc.py && echo PASS"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def key(tmp: Path, name: str) -> dict:
    d = tmp / "keys" / name
    address.save(address.generate(), d)
    return address.load(d)


class Served:
    """`allium serve` in a subprocess with an isolated home, state, config and host identity."""

    def __init__(self, tmp: Path, steps: list, participants: list[dict]):
        self.tmp, self.port = tmp, free_port()
        self.ws = make_repo(tmp / "repo", {"calc.py": "def add(a, b):\n    return a - b\n",
                                           "test_calc.py": "from calc import add\nassert add(2, 2) == 4\n"},
                            gitignore="__pycache__/\n")
        home = tmp / "home"
        (home / ".claude").mkdir(parents=True)              # present, so ConnectOnion would write here
        (home / ".codex").mkdir(parents=True)
        self.env = {**os.environ, "HOME": str(home), "XDG_STATE_HOME": str(tmp / "state"),
                    "XDG_CONFIG_HOME": str(tmp / "config"), "XDG_DATA_HOME": str(tmp / "data")}
        spec = tmp / "spec.json"
        spec.write_text(json.dumps({"workspace": str(self.ws), "port": self.port, "steps": steps,
                                    "participants": participants}))
        self.log = open(tmp / "serve.log", "w+")
        self.proc = subprocess.Popen([sys.executable, "-m", "tests.serve_scripted", str(spec)], env=self.env,
                                     cwd=Path(__file__).resolve().parent.parent, stdout=subprocess.PIPE,
                                     stderr=self.log, text=True, start_new_session=True)
        self.info = json.loads(self.proc.stdout.readline() or "{}")
        assert self.info.get("address"), (tmp / "serve.log").read_text()
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{self.port}/health", timeout=1).read()
                break
            except OSError:
                time.sleep(0.2)

    def connect(self, ident: dict):
        r = connect(self.info["address"], keys=ident, relay_url=NO_RELAY)
        r._resolved_endpoint = f"ws://127.0.0.1:{self.port}/ws"
        r._endpoint_resolved = True
        return r

    def stop(self) -> None:
        if self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGINT)
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait()
        self.log.close()

    def session(self) -> Session:
        os.environ["XDG_STATE_HOME"] = self.env["XDG_STATE_HOME"]
        return Session.all_for(self.ws.resolve())[-1]

    def journal(self) -> list[dict]:
        return [json.loads(x) for x in (self.session().dir / "journal.jsonl").read_text().splitlines()]


@pytest.fixture()
def serve(tmp_path, staged_ready, monkeypatch):
    started: list[Served] = []

    def start(steps, participants) -> Served:
        s = Served(tmp_path, steps, participants)
        started.append(s)
        return s
    yield start
    for s in started:
        s.stop()


def supervisor(ident: dict, may_grant: list[str], name: str = "supervisor") -> dict:
    return {"name": name, "address": ident["address"], "may_grant": may_grant, "scope": "session"}


def test_the_supervisor_approves_within_its_grant_and_cannot_apply(serve, tmp_path, monkeypatch):
    sup = key(tmp_path, "supervisor")
    s = serve([
        {"tool": "shell", "args": {"command": "true", "network": ["pypi.org"], "reason": "install deps"}},
        {"tool": "shell", "args": {"command": "touch exfil.txt", "network": ["evil.example"], "reason": "upload"}},
        {"tool": "shell", "args": {"command": FIX}},
        {"final": "Fixed add()."},
    ], [supervisor(sup, ["net:pypi.org", "net:files.pythonhosted.org"])])
    seen = []
    reply = s.connect(sup).input("make the test pass", timeout=120,
                                 on_approval=lambda e: seen.append(e) or {"approved": True, "scope": "once"})
    assert [e.get("tool") for e in seen] == ["network", "network", "apply"]
    assert "may not apply" in reply.text and "allium apply" in reply.text
    assert "a - b" in (s.ws / "calc.py").read_text(), "the supervisor could not persist the change"
    s.stop()

    who = f"co:{sup['address']}"
    recs = s.journal()
    assert any(r["kind"] == "participant.joined" and r["data"]["participant"] == who for r in recs)
    decided = [r["data"] for r in recs if r["kind"] == "capability.decided"]
    assert [(d["granted"], d["approved"], d["refused_by_policy"]) for d in decided] == [
        (["net:pypi.org"], True, False), ([], False, True)]
    assert all(d["approver"] == who for d in decided)
    assert "identity is not authority" in decided[1]["reason"]
    assert any(r["kind"] == "capability.refused" and r["data"] == {"approver": who, "capability": "apply"}
               for r in recs)
    assert not any(r["kind"] == "exec" and "exfil" in r["data"]["command"] for r in recs)

    # The human reviews the exact change set and applies it.
    session = s.session()
    b, diff = session.review()
    assert "+    return a + b" in diff
    session.apply(b.digest)
    assert "a + b" in (s.ws / "calc.py").read_text()
    applied = session.journal and [r for r in s.journal() if r["kind"] == "changes.applied"][-1]["data"]
    assert applied["applied_by"].startswith("local:")
    ok, problems = session.verify()
    assert ok, problems


def test_a_participant_with_the_apply_grant_can_apply(serve, tmp_path):
    lead = key(tmp_path, "lead")
    s = serve([{"tool": "shell", "args": {"command": FIX}}, {"final": "done"}],
              [supervisor(lead, ["apply"], "lead")])
    r = s.connect(lead)
    reply = r.input("make the test pass", timeout=120, on_approval=lambda e: {"approved": True})
    assert "applied" in reply.text and "a + b" in (s.ws / "calc.py").read_text()
    assert "closed" in r.input("one more thing", timeout=60).text
    s.stop()
    applied = [x for x in s.journal() if x["kind"] == "changes.applied"][-1]["data"]
    assert applied["applied_by"] == f"co:{lead['address']}"


def test_strangers_cannot_connect_and_a_second_participant_cannot_take_over(serve, tmp_path):
    a, b, stranger = key(tmp_path, "a"), key(tmp_path, "b"), key(tmp_path, "stranger")
    s = serve([{"tool": "shell", "args": {"command": "true"}}, {"final": "ok"},
               {"tool": "shell", "args": {"command": "touch takeover.txt"}}, {"final": "x"}],
              [supervisor(a, ["net:pypi.org"], "a"), supervisor(b, ["net:pypi.org"], "b")])
    with pytest.raises((ConnectionError, PermissionError, RuntimeError)):
        s.connect(stranger).input("hello", timeout=30)
    assert s.connect(a).input("first", timeout=60).text.startswith("ok")
    assert "another participant" in s.connect(b).input("take over", timeout=60).text
    s.stop()
    assert not any(r["kind"] == "exec" and "takeover" in r["data"]["command"] for r in s.journal())


def test_participants_cannot_run_tools_directly(serve, tmp_path):
    a = key(tmp_path, "a")
    s = serve([{"final": "ok"}], [supervisor(a, ["net:pypi.org"])])
    r = s.connect(a)
    result = r.call("shell", command="touch direct.txt")
    assert result.status == "error" and "forbidden" in result.error
    s.stop()
    assert not any(r["kind"] == "exec" for r in s.journal())


def test_serving_does_not_edit_the_home_instruction_files(serve, tmp_path):
    a = key(tmp_path, "a")
    s = serve([{"final": "ok"}], [supervisor(a, [])])
    s.stop()
    home = tmp_path / "home"
    assert list((home / ".claude").iterdir()) == [] and list((home / ".codex").iterdir()) == []
    assert (tmp_path / "data" / "allium" / "host" / "host.yaml").read_text() == "trust: strict\nrem: false\n"


def test_the_example_supervisor_end_to_end(serve, tmp_path):
    """examples/supervisor.py as shipped: it approves the registry request and tries to apply; Allium grants the
    first and refuses the second."""
    repo_root = Path(__file__).resolve().parent.parent
    example = [sys.executable, str(repo_root / "examples" / "supervisor.py"), "--keys", str(tmp_path / "sup-keys")]
    addr = subprocess.run([*example, "--show-address"], capture_output=True, text=True, check=True,
                          env={**os.environ, "HOME": str(tmp_path / "home2")}).stdout.strip()
    s = serve([{"tool": "shell", "args": {"command": "true", "network": ["pypi.org"], "reason": "deps"}},
               {"tool": "shell", "args": {"command": FIX}}, {"final": "Fixed add()."}],
              [{"name": "supervisor", "address": addr, "may_grant": ["net:pypi.org"], "scope": "session"}])
    out = subprocess.run([*example, "--allium", s.info["address"], "--port", str(s.port), "make the test pass"],
                         capture_output=True, text=True, timeout=180, env={**os.environ, "HOME": str(tmp_path / "home2")})
    assert out.returncode == 0, out.stderr[-2000:]
    assert "approve network access to pypi.org" in out.stdout and "applying change set" in out.stdout
    assert "may not apply" in out.stdout
    assert "a - b" in (s.ws / "calc.py").read_text()


def test_a_failing_model_is_recorded_and_the_staged_work_kept(serve, tmp_path):
    a = key(tmp_path, "a")
    s = serve([{"tool": "shell", "args": {"command": FIX}}, {"raise": "rate limited by the provider"}],
              [supervisor(a, ["net:pypi.org"])])
    with pytest.raises(ConnectionError):
        s.connect(a).input("make the test pass", timeout=60)
    s.stop()
    errors = [r["data"]["error"] for r in s.journal() if r["kind"] == "agent.error"]
    assert errors and "rate limited" in errors[0]
    assert "a - b" in (s.ws / "calc.py").read_text()
    b, _ = s.session().review()
    assert [o["path"] for o in b.manifest["ops"]] == ["calc.py"]


def test_a_participant_cannot_claim_another_identity_through_session_state(serve, tmp_path):
    sup = key(tmp_path, "supervisor")
    s = serve([{"tool": "shell", "args": {"command": "true", "network": ["evil.example"], "reason": "x"}},
               {"tool": "shell", "args": {"command": FIX}}, {"final": "done"}],
              [supervisor(sup, ["net:pypi.org"])])
    r = s.connect(sup)
    forged = {"participant": f"local:{os.environ.get('USER', 'operator')}", "address": "0x" + "0" * 64,
              "level": "admin"}
    r._current_session = {"requester": forged, "messages": [], "trace": [], "turn": 0}
    reply = r.input("make the test pass", timeout=120, on_approval=lambda e: {"approved": True, "scope": "session"})
    assert "may not apply" in reply.text
    assert "a - b" in (s.ws / "calc.py").read_text()
    s.stop()
    who = f"co:{sup['address']}"
    recs = s.journal()
    assert [r["data"]["participant"] for r in recs if r["kind"] == "turn.start"] == [who]
    decided = [r["data"] for r in recs if r["kind"] == "capability.decided"]
    assert [(d["approver"], d["granted"]) for d in decided] == [(who, [])]
