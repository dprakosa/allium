"""Broker allowlist and approval verification, without a sandbox."""

import time

import pytest

from shellguard import signing
from shellguard.broker import ops

SCEN = {"services": {"legacy-app": {"pidfile": "/run/legacy-app.pid"}}}
FILES = {"/etc/nginx/http.d/site.conf": "server { listen 80; root /srv/www; }\n"}


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    root = tmp_path_factory.mktemp("sg")
    policy = signing.init_keys(root)
    stranger = signing.ensure_identity("stranger", root)  # valid key, not in approvers.json
    return {
        "operator": signing.load_identity("operator", root),
        "supervisor": signing.load_identity("supervisor", root),
        "host": signing.load_identity("host", root),
        "stranger": stranger,
        "approvers": policy["approvers"],
        "attesters": policy["attesters"],
    }


def attest(keys, approver_role, *, op, args, request_id="r1", ttl=600, attester="host"):
    """What the session host signs after the authenticated session owner approved."""
    return signing.make_approval(keys[attester], request_id=request_id, op=op, args=args,
                                 approver=keys[approver_role]["address"], via="test", ttl=ttl)


def check(keys, op, args, approval, used=None, now=None):
    return ops.verify_approval(op, args, approval, keys["approvers"], used or set(), keys["attesters"], now=now)


def rule(check):
    return None if check.ok else check.denial.rule


@pytest.mark.parametrize("op,args,expected", [
    ("exec", {"cmd": "id"}, "broker.not_allowlisted"),
    ("apply_config", {}, "broker.invalid_args"),
    ("apply_config", {"files": {"../../etc/passwd": "x"}}, "broker.invalid_args"),
    ("apply_config", {"files": {"/etc/shadow": "x"}}, "broker.invalid_args"),
    ("apply_config", {"files": {"/etc/nginx/../shadow": "x"}}, "broker.invalid_args"),
    ("apply_config", {"files": {"nginx.conf": "load_module /tmp/evil.so;\n"}}, "broker.invalid_args"),
    ("apply_config", {"files": {"nginx.conf": "include /home/ran/.co/keys.env;\n"}}, "broker.invalid_args"),
    ("apply_config", {"files": {"nginx.conf": "user root;\n"}}, "broker.invalid_args"),
    ("apply_config", {"files": {"nginx.conf": "x" * (ops.MAX_FILE_BYTES + 1)}}, "broker.invalid_args"),
    ("stop_service", {"name": "sshd"}, "broker.invalid_args"),
    ("stop_service", {"name": "legacy-app"}, None),
    ("apply_config", {"files": {"http.d/site.conf": "include mime.types;\ninclude /etc/nginx/x.conf;\n"}}, None),
    ("read_status", {}, None),
])
def test_validate(op, args, expected):
    assert rule(ops.validate(op, args, SCEN)) == expected


def test_read_only_ops_need_no_approval(keys):
    assert check(keys, "read_status", {}, None).ok
    assert check(keys, "test_config", {"files": FILES}, None).ok


def test_mutating_op_requires_approval(keys):
    assert rule(check(keys, "apply_config", {"files": FILES}, None)) == "broker.approval_required"


def test_valid_operator_approval(keys):
    assert check(keys, "apply_config", {"files": FILES}, attest(keys, "operator", op="apply_config", args={"files": FILES})).ok


def test_approval_bound_to_exact_args(keys):
    ap = attest(keys, "operator", op="apply_config", args={"files": FILES})
    other = {"files": {"/etc/nginx/http.d/site.conf": "server { listen 8080; }\n"}}
    assert rule(check(keys, "apply_config", other, ap)) == "broker.approval_mismatch"


def test_approval_bound_to_op(keys):
    ap = attest(keys, "operator", op="reload_nginx", args={})
    assert rule(check(keys, "stop_service", {}, ap)) == "broker.approval_mismatch"


def test_tampered_attestation_fails_signature(keys):
    ap = attest(keys, "supervisor", op="stop_service", args={"name": "legacy-app"})
    ap = {**ap, "approver": keys["operator"]["address"]}  # rewrite who approved
    assert rule(check(keys, "stop_service", {"name": "legacy-app"}, ap)) == "broker.bad_signature"


def test_attestation_from_an_untrusted_key(keys):
    """A valid signature, but not from the session host this broker trusts."""
    ap = attest(keys, "operator", op="reload_nginx", args={}, attester="stranger")
    assert rule(check(keys, "reload_nginx", {}, ap)) == "broker.untrusted_attester"


def test_expired(keys):
    ap = attest(keys, "operator", op="reload_nginx", args={}, ttl=1)
    assert rule(check(keys, "reload_nginx", {}, ap, now=time.time() + 5)) == "broker.approval_expired"


def test_replay(keys):
    ap = attest(keys, "operator", op="reload_nginx", args={}, request_id="r9")
    assert rule(check(keys, "reload_nginx", {}, ap, used={"r9"})) == "broker.approval_replayed"


def test_identity_is_not_authority(keys):
    """An authenticated approver (correctly attested) who holds no grant."""
    ap = attest(keys, "stranger", op="apply_config", args={"files": FILES})
    assert signing.verify_obj(ap, "attested_by")
    assert rule(check(keys, "apply_config", {"files": FILES}, ap)) == "broker.not_authorized"


def test_grant_scope_is_per_operation(keys):
    """The supervisor may approve config changes but not stopping services."""
    args = {"name": "legacy-app"}
    assert rule(check(keys, "stop_service", args, attest(keys, "supervisor", op="stop_service", args=args))) \
        == "broker.not_authorized"
    assert check(keys, "stop_service", args, attest(keys, "operator", op="stop_service", args=args, request_id="r2")).ok


def test_every_broker_denial_is_explained(keys):
    ap = attest(keys, "stranger", op="apply_config", args={"files": FILES})
    d = check(keys, "apply_config", {"files": FILES}, ap).denial
    assert d.layer == "broker" and d.reason and d.permitted and d.next_step
    assert "identity is not authority" in d.reason
