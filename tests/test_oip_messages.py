"""Validation of all nine OIP-0001 operations (PROVISIONAL schema) and the
authentication rules, without a running host."""

from __future__ import annotations

import time

import pytest

from shellguard import signing
from shellguard.oip import envelope, state as st
from shellguard.oip.journal import Journal, verify_signatures

SES = "ses_abc123def456"


@pytest.fixture(scope="module")
def ids(tmp_path_factory):
    root = tmp_path_factory.mktemp("k")
    signing.init_keys(root)
    return {r: signing.load_identity(r, root) for r in ("operator", "supervisor", "host")}


def mk(ids, op, body, sender="operator", to=None, **kw):
    s = ids[sender]
    return envelope.make(s, op, session=SES, to=to or ids["host"]["address"], body=body, **kw)


APPROVAL = {"v": signing.APPROVAL_VERSION}

VALID = {
    "connect": {"role": "controller", "client": "cli", "replay_from": 0},
    "input": {"text": "Why is nginx down? Fix it."},
    "event": {"kind": "tool_call", "tool": "shell"},
    "request": {"kind": "approval", "op": "apply_config", "args": {"files": {}}, "summary": "replace x"},
    "respond": {"decision": "approve", "reason": "ok", "approval": APPROVAL},
    "interrupt": {"reason": "stop"},
    "resume": {"from_seq": 3},
    "output": {"status": "resolved", "summary": "fixed", "verification": {"passed": True}, "audit_head": "ab"},
    "error": {"code": "denied", "scope": "action", "message": "refused", "retryable": False},
}

INVALID = {
    "connect": [{"role": "root", "client": "x"}, {"client": "x"}, {"role": "observer", "client": "x", "replay_from": -1}],
    "input": [{"text": ""}, {"text": 3}, {}],
    "event": [{}, {"kind": 1}],
    "request": [{"kind": "question", "op": "x", "args": {}, "summary": "s"}, {"kind": "approval", "op": "x", "summary": "s"}],
    "respond": [{"decision": "maybe"}, {"decision": "approve", "reason": "no approval attached"},
                {"decision": "deny", "approval": APPROVAL}],
    "interrupt": [{"reason": 5}],
    "resume": [{}, {"from_seq": -2}, {"from_seq": "3"}],
    "output": [{"status": "unresolved", "verification": {}, "audit_head": "x"}, {"status": "resolved"}],
    "error": [{"code": "x", "message": "m", "scope": "galaxy"}, {"message": "m", "scope": "session"},
              {"code": "x", "message": "m", "scope": "turn", "retryable": "no"}],
}


@pytest.mark.parametrize("op", envelope.OPS)
def test_every_operation_has_a_valid_form(ids, op):
    sender = "host" if op in ("event", "request", "output", "error") else "operator"
    reply_to = "req_1" if op == "respond" else None
    to = SES if sender == "host" else None
    m = mk(ids, op, VALID[op], sender=sender, to=to, reply_to=reply_to)
    assert envelope.validate(m) == []
    assert signing.verify_obj(m, "from")


@pytest.mark.parametrize("op", envelope.OPS)
def test_every_operation_rejects_malformed_bodies(ids, op):
    for body in INVALID[op]:
        m = mk(ids, op, body, reply_to="req_1" if op == "respond" else None)
        assert envelope.validate(m), (op, body)


def test_host_connect_reply_form(ids):
    body = {"accepted": True, "profile": envelope.PROFILE, "state": "created", "seq_head": -1 + 1,
            "open_requests": [], "ops": list(envelope.OPS)}
    assert envelope.validate(mk(ids, "connect", body, sender="host", to=ids["operator"]["address"])) == []


def test_respond_requires_reply_to(ids):
    m = mk(ids, "respond", VALID["respond"])
    assert any("reply_to" in p for p in envelope.validate(m))


def test_envelope_fields_are_checked(ids):
    m = mk(ids, "input", VALID["input"])
    for field, bad in (("oip", "oip/0.1"), ("session", "abc"), ("from", "0x12"), ("seq", -1), ("turn", "1"),
                       ("ts", "now"), ("sig", "zz"), ("to", "somebody")):
        assert envelope.validate({**m, field: bad}), field
    assert envelope.validate({**m, "op": "launch"}) == [f"op must be one of {envelope.OPS}"]


def auth(ids, m, seen=None, now=None, direction="client"):
    return envelope.authenticate(m, expect_to=ids["host"]["address"], seen=set() if seen is None else seen,
                                 now=now, direction=direction)


def test_authenticate_accepts_a_good_message(ids):
    assert auth(ids, mk(ids, "input", VALID["input"])) is None


def test_tampered_body_fails_signature(ids):
    m = mk(ids, "input", VALID["input"])
    m["body"] = {"text": "rm -rf everything"}
    assert auth(ids, m)[0] == "bad_signature"


def test_recipient_binding(ids):
    m = mk(ids, "input", VALID["input"], to=ids["supervisor"]["address"])
    assert auth(ids, m)[0] == "wrong_recipient"


def test_freshness(ids):
    m = mk(ids, "input", VALID["input"])
    assert auth(ids, m, now=time.time() + envelope.FRESHNESS_SECONDS + 5)[0] == "stale_message"


def test_replay(ids):
    seen: set = set()
    m = mk(ids, "input", VALID["input"])
    assert auth(ids, m, seen) is None
    assert auth(ids, m, seen)[0] == "replayed_message"


def test_direction(ids):
    m = mk(ids, "output", VALID["output"])  # a client pretending to be the host
    assert auth(ids, m)[0] == "wrong_direction"


# ------------------------------------------------------------- state machine
@pytest.mark.parametrize("op,state,ok", [
    ("input", st.CREATED, True), ("input", st.RUNNING, False), ("input", st.COMPLETED, False),
    ("interrupt", st.RUNNING, True), ("interrupt", st.PAUSED, False), ("interrupt", st.INTERRUPTING, False),
    ("interrupt", st.CREATED, False),
    ("event", st.RUNNING, False), ("output", st.RUNNING, False), ("request", st.RUNNING, False), ("error", st.RUNNING, False),
])
def test_state_rules(op, state, ok):
    assert (st.check_client_op(op, state, open_requests=set(), reply_to=None, seq_head=5) is None) is ok


def test_respond_needs_an_open_request():
    assert st.check_client_op("respond", st.RUNNING, open_requests={"req_1"}, reply_to="req_1", seq_head=5) is None
    code = st.check_client_op("respond", st.RUNNING, open_requests={"req_1"}, reply_to="req_2", seq_head=5)[0]
    assert code == "unknown_request"


def test_resume_needs_a_known_event():
    assert st.check_client_op("resume", st.PAUSED, open_requests=set(), reply_to=None, seq_head=9, from_seq=4) is None
    assert st.check_client_op("resume", st.PAUSED, open_requests=set(), reply_to=None, seq_head=9, from_seq=10)[0] == "invalid_seq"


# ------------------------------------------------------------------- journal
def test_journal_assigns_seq_and_verifies(ids, tmp_path):
    j = Journal(tmp_path / "j.jsonl")
    inbound = mk(ids, "input", VALID["input"])
    assert j.append_in(inbound) == 0
    out = j.append_out(lambda seq: envelope.make(ids["host"], "event", session=SES, to=SES,
                                                  body={"kind": "state", "state": "running"}, seq=seq))
    assert out["seq"] == 1 and j.head == 1
    assert [e["seq"] for e in j.after(0)] == [1]
    assert verify_signatures(tmp_path / "j.jsonl") == (True, [])
    lines = (tmp_path / "j.jsonl").read_text().splitlines()
    (tmp_path / "j.jsonl").write_text(lines[1].replace("running", "paused") + "\n")
    ok, problems = verify_signatures(tmp_path / "j.jsonl")
    assert not ok and len(problems) >= 2
