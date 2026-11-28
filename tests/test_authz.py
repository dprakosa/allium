"""Authorisation: identity answers who; the local grant decides what that identity may cause."""

from __future__ import annotations

import time

import pytest

from allium.authz import Authority, Participant, Unauthorised, covers, parse_net
from allium.proxy import Refusal

OP = Participant("local:op", ("*",), "session", 3600)
SUP = Participant("co:0xsupervisor", ("net:pypi.org", "net:files.pythonhosted.org", "net:*.npmjs.org"), "session", 60)


def authority(record=None) -> Authority:
    return Authority([OP, SUP], record=record or (lambda kind, **d: None))


@pytest.mark.parametrize("pattern,cap,ok", [
    ("*", "net:pypi.org", True), ("*", "apply", True),
    ("apply", "apply", True), ("net:pypi.org", "apply", False), ("apply", "net:pypi.org", False),
    ("net:pypi.org", "net:pypi.org", True), ("net:pypi.org", "net:evil-pypi.org", False),
    ("net:pypi.org", "net:pypi.org:8443", False), ("net:pypi.org:8443", "net:pypi.org:8443", True),
    ("net:*.npmjs.org", "net:registry.npmjs.org", True), ("net:*.npmjs.org", "net:npmjs.org", False),
])
def test_covers(pattern, cap, ok):
    assert covers(pattern, cap) is ok


@pytest.mark.parametrize("bad", ["10.0.0.1", "pypi.org:0", "pypi.org:99999", "user@pypi.org", "*.pypi.org"])
def test_requests_must_name_specific_hosts(bad):
    with pytest.raises(Refusal):
        parse_net(bad)


def test_identity_is_not_authority():
    """An authenticated participant's approval of something outside its grant is refused."""
    a = authority()
    req = a.request(["net:pypi.org", "net:evil.example"], {"command": "pip install x"})
    d = a.decide(req, "co:0xsupervisor", approved=True, scope="once")
    assert not d.approved and d.refused_by_policy and "net:evil.example" in d.reason
    assert a.net_policy("pypi.org", 443, True) is None          # nothing took effect


def test_a_stranger_cannot_grant_anything():
    a = authority()
    d = a.decide(a.request(["net:pypi.org"], {}), "co:0xstranger", approved=True)
    assert not d.approved and d.refused_by_policy


def test_once_grants_last_exactly_one_execution():
    a = authority()
    d = a.decide(a.request(["net:pypi.org"], {}), "co:0xsupervisor", approved=True, scope="once")
    assert d.approved and a.net_policy("pypi.org", 443, True) is None
    a.activate_once(d)
    assert a.net_policy("pypi.org", 443, True) == d.id and a.net_policy("pypi.org", 80, False) == d.id
    assert a.net_policy("evil.example", 443, True) is None
    a.end_once(d)
    assert a.net_policy("pypi.org", 443, True) is None
    assert a.covered(["net:pypi.org"]) == []


def test_session_grants_last_until_they_expire_and_are_capped_by_the_grant():
    a = authority()
    d = a.decide(a.request(["net:registry.npmjs.org"], {}), "co:0xsupervisor", approved=True, scope="session")
    assert d.scope == "session" and a.covered(["net:registry.npmjs.org"]) == ["net:registry.npmjs.org"]
    assert a.net_policy("registry.npmjs.org", 443, True) == d.id
    d.expires_at = time.time() - 1
    assert a.net_policy("registry.npmjs.org", 443, True) is None
    narrow = Authority([Participant("co:0xonce", ("net:pypi.org",), "once")])
    d2 = narrow.decide(narrow.request(["net:pypi.org"], {}), "co:0xonce", approved=True, scope="session")
    assert d2.approved and d2.scope == "once"


def test_a_declined_request_grants_nothing():
    a = authority()
    d = a.decide(a.request(["net:pypi.org"], {}), "local:op", approved=False, reason="not now")
    assert not d.approved and not d.refused_by_policy and d.reason == "not now"


def test_apply_needs_the_apply_capability():
    a = authority()
    a.require("local:op", "apply")
    with pytest.raises(Unauthorised, match="identity is not authority"):
        a.require("co:0xsupervisor", "apply")


def test_every_request_and_decision_is_recorded():
    records = []
    a = authority(lambda kind, **d: records.append((kind, d)))
    req = a.request(["pypi.org"], {"command": "pip install x", "reason": "deps"})
    a.decide(req, "co:0xsupervisor", approved=True)
    with pytest.raises(Unauthorised):
        a.require("co:0xsupervisor", "apply")
    kinds = [k for k, _ in records]
    assert kinds == ["capability.requested", "capability.decided", "capability.refused"]
    assert records[0][1]["capabilities"] == ["net:pypi.org"] and records[1][1]["approver"] == "co:0xsupervisor"
