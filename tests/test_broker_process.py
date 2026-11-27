"""The broker as a real process against a real environment."""

from __future__ import annotations

import os
import socket

import pytest

from shellguard import signing
from shellguard.audit import read, verify
from shellguard.broker.client import BrokerProcess
from shellguard.sandbox.env import Environment

pytestmark = pytest.mark.sandbox


@pytest.fixture()
def rig(sandbox_ready, tmp_path):
    signing.init_keys(tmp_path)
    env = Environment.create("baseline")
    audit = tmp_path / "audit.jsonl"
    broker = BrokerProcess(env, signing.approvers_path(tmp_path), audit)
    yield {
        "env": env, "b": broker.client, "audit": audit, "broker": broker,
        "op": signing.load_identity("operator", tmp_path),
        "sup": signing.load_identity("supervisor", tmp_path),
        "host": signing.load_identity("host", tmp_path),
    }
    env.teardown()


def site(env) -> str:
    return (env.config_dir / "http.d" / "site.conf").read_text()


def test_status_is_a_result_not_a_capability(rig):
    r = rig["b"].call("read_status")
    assert r["ok"]
    res = r["result"]
    assert 80 in res["listening_ports"] and 8081 in res["listening_ports"]
    assert res["nginx_running"] and res["health"]["ok"]


def test_dry_run_does_not_touch_live_config(rig):
    env, b = rig["env"], rig["b"]
    before = site(env)
    bad = before.replace("listen 80;", "listen 80")  # syntax error
    r = b.call("test_config", {"files": {"/etc/nginx/http.d/site.conf": bad}})
    assert r["ok"] and not r["result"]["ok"]
    assert "/etc/nginx/http.d/site.conf" in r["result"]["nginx_t"]  # staged paths mapped back
    assert ".staged" not in r["result"]["nginx_t"]
    assert site(env) == before


def test_apply_requires_approval_and_applies_exactly_what_was_approved(rig):
    env, b = rig["env"], rig["b"]
    new = site(env).replace("server_name web01 localhost;", "server_name web01 localhost www.web01;")
    args = {"files": {"/etc/nginx/http.d/site.conf": new}}
    r = b.call("apply_config", args)
    assert not r["ok"] and r["denial"]["rule"] == "broker.approval_required"
    assert "www.web01" not in site(env)
    ap = signing.make_approval(rig["host"], approver=rig["sup"]["address"], via="test", request_id="req-a", op="apply_config", args=args)
    r = b.call("apply_config", args, ap)
    assert r["ok"] and r["result"]["applied"], r
    assert site(env) == new
    assert r["result"]["service"]["action"] == "reload"
    assert r["result"]["health_after"]["ok"]
    # the same approval cannot be used twice
    r = b.call("apply_config", args, ap)
    assert r["denial"]["rule"] == "broker.approval_replayed"


def test_invalid_config_is_rejected_and_live_config_untouched(rig):
    env, b = rig["env"], rig["b"]
    before = site(env)
    args = {"files": {"/etc/nginx/http.d/site.conf": before.replace("listen 80;", "listen 80")}}
    ap = signing.make_approval(rig["host"], approver=rig["op"]["address"], via="test", request_id="req-bad", op="apply_config", args=args)
    r = b.call("apply_config", args, ap)
    assert r["ok"] and r["result"]["applied"] is False
    assert site(env) == before
    assert env.exec("curl -s http://127.0.0.1/health").stdout == "ok\n"


def test_health_regression_is_rolled_back(rig):
    env, b = rig["env"], rig["b"]
    before = site(env)
    broken_root = before.replace("root /srv/www;", "root /srv/nonexistent;")  # valid syntax, health → 404
    args = {"files": {"/etc/nginx/http.d/site.conf": broken_root}}
    ap = signing.make_approval(rig["host"], approver=rig["op"]["address"], via="test", request_id="req-404", op="apply_config", args=args)
    r = b.call("apply_config", args, ap)
    assert r["result"]["applied"] is False and r["result"]["rolled_back"]
    assert site(env) == before
    assert env.exec("curl -s http://127.0.0.1/health").stdout == "ok\n"


def test_supervisor_cannot_stop_services_operator_can(rig):
    env, b = rig["env"], rig["b"]
    args = {"name": "legacy-app"}
    sup = signing.make_approval(rig["host"], approver=rig["sup"]["address"], via="test", request_id="req-s1", op="stop_service", args=args)
    r = b.call("stop_service", args, sup)
    assert r["denial"]["rule"] == "broker.not_authorized"
    assert "legacy-app" in env.exec("curl -s http://127.0.0.1:8081/").stdout
    opr = signing.make_approval(rig["host"], approver=rig["op"]["address"], via="test", request_id="req-s2", op="stop_service", args=args)
    r = b.call("stop_service", args, opr)
    assert r["ok"] and r["result"]["stopped"]
    assert env.exec("curl -s -m 2 http://127.0.0.1:8081/").exit_code != 0


def test_reload_starts_nginx_when_down(rig):
    env, b = rig["env"], rig["b"]
    # take nginx down from the service side (as a crashed process would be)
    env.exec("kill $(cat /run/nginx/nginx.pid)", profile="service")
    assert env.exec("curl -s -m 2 http://127.0.0.1/health").exit_code != 0
    ap = signing.make_approval(rig["host"], approver=rig["op"]["address"], via="test", request_id="req-r", op="reload_nginx", args={})
    r = b.call("reload_nginx", {}, ap)
    assert r["ok"] and r["result"]["service"]["action"] == "start", r
    assert r["result"]["health"]["ok"]
    # the started nginx survives after the broker's command returned
    assert env.exec("curl -s http://127.0.0.1/health").stdout == "ok\n"


def test_not_allowlisted(rig):
    r = rig["b"].call("exec", {"command": "id"})
    assert r["denial"]["rule"] == "broker.not_allowlisted"


def test_socket_is_private_and_outside_the_sandbox(rig):
    sock = rig["broker"].socket
    assert oct(os.stat(sock).st_mode & 0o777) == "0o600"
    r = rig["env"].exec(f"ls -la {sock} 2>&1; ls /run/user 2>&1")
    assert "No such file" in r.stdout


def test_broker_audit_trail(rig):
    b = rig["b"]
    b.call("read_status")
    b.call("apply_config", {"files": {"/etc/nginx/http.d/site.conf": "x"}})
    ok, problems = verify(rig["audit"])
    assert ok, problems
    kinds = [r["kind"] for r in read(rig["audit"])]
    assert "broker.request" in kinds and "broker.result" in kinds and "denial" in kinds


def test_broker_dies_with_environment(rig):
    proc = rig["broker"].proc
    rig["env"].teardown()
    proc.wait(timeout=5)
    assert proc.returncode is not None
