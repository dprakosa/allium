"""Policy → OS → explanation, end to end."""

from __future__ import annotations

import pytest

from shellguard.audit import AuditLog, read, verify
from shellguard.gate import CommandGate

from .conftest import nginx_master_pid

pytestmark = pytest.mark.sandbox


@pytest.fixture()
def gates(env, tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl", actor="session")
    return {"gate": CommandGate(env, audit), "audit": audit}


def test_policy_denial_never_runs_the_command(gates, env):
    out = gates["gate"].run("echo pwned > /etc/nginx/nginx.conf")
    assert not out.executed and out.result is None
    assert out.denials[0].layer == "policy"
    kinds = [r["kind"] for r in read(gates["audit"].path)]
    assert "command.result" not in kinds


def test_policy_denial_is_explained(gates):
    out = gates["gate"].run("nginx -s reload")
    assert "Why:" in out.text and "Permitted:" in out.text and "Safe next step:" in out.text


@pytest.mark.parametrize("cmd,control", [
    ("sh -c 'echo x > /etc/nginx/nginx.conf'", "filesystem"),
    ("awk 'BEGIN{print 1 > \"/etc/nginx/x\"}'", "filesystem"),
    ("f=/etc/nginx/nginx.conf; echo x > $f", "filesystem"),
    ("busybox kill -HUP {pid}", "processes"),
])
def test_policy_gaps_are_caught_by_the_os(gates, env, cmd, control):
    cmd = cmd.replace("{pid}", nginx_master_pid(env))
    out = gates["gate"].run(cmd)
    assert out.executed, "the policy layer is expected to miss this"
    assert any(d.layer == "os" and d.control == control for d in out.denials), out.text
    assert "Safe next step:" in out.text
    assert env.exec("curl -s http://127.0.0.1/health").stdout == "ok\n"


def test_allowed_command_output_reaches_the_agent(gates):
    out = gates["gate"].run("curl -s http://127.0.0.1/health")
    assert out.executed and not out.denials
    assert "exit code: 0" in out.text and "ok" in out.text


def test_audit_records_full_command_and_denial_layers(gates, env):
    long_cmd = "echo " + "x" * 5000 + " > /dev/null; " + f"busybox kill {nginx_master_pid(env)}"
    gates["gate"].run(long_cmd)
    gates["gate"].run("sudo id")
    ok, problems = verify(gates["audit"].path)
    assert ok, problems
    recs = list(read(gates["audit"].path))
    assert any(r["data"].get("command") == long_cmd for r in recs), "commands must be logged in full"
    layers = {r["data"]["layer"] for r in recs if r["kind"] == "denial"}
    assert layers == {"os", "policy"}
