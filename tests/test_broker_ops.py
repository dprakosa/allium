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
        "stranger": stranger,
        "approvers": policy["approvers"],
    }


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
    assert ops.verify_approval("read_status", {}, None, keys["approvers"], set()).ok
    assert ops.verify_approval("test_config", {"files": FILES}, None, keys["approvers"], set()).ok


def test_mutating_op_requires_approval(keys):
    assert rule(ops.verify_approval("apply_config", {"files": FILES}, None, keys["approvers"], set())) == "broker.approval_required"


def test_valid_operator_approval(keys):
    ap = signing.make_approval(keys["operator"], request_id="r1", op="apply_config", args={"files": FILES})
    assert ops.verify_approval("apply_config", {"files": FILES}, ap, keys["approvers"], set()).ok


def test_approval_bound_to_exact_args(keys):
    ap = signing.make_approval(keys["operator"], request_id="r1", op="apply_config", args={"files": FILES})
    other = {"files": {"/etc/nginx/http.d/site.conf": "server { listen 8080; }\n"}}
    assert rule(ops.verify_approval("apply_config", other, ap, keys["approvers"], set())) == "broker.approval_mismatch"


def test_approval_bound_to_op(keys):
    ap = signing.make_approval(keys["operator"], request_id="r1", op="reload_nginx", args={})
    assert rule(ops.verify_approval("stop_service", {}, ap, keys["approvers"], set())) == "broker.approval_mismatch"


def test_tampered_approval_fails_signature(keys):
    ap = signing.make_approval(keys["supervisor"], request_id="r1", op="apply_config", args={"files": FILES})
    ap = {**ap, "approver": keys["operator"]["address"]}  # claim to be the operator
    assert rule(ops.verify_approval("apply_config", {"files": FILES}, ap, keys["approvers"], set())) == "broker.bad_signature"


def test_expired(keys):
    ap = signing.make_approval(keys["operator"], request_id="r1", op="reload_nginx", args={}, ttl=1)
    assert rule(ops.verify_approval("reload_nginx", {}, ap, keys["approvers"], set(), now=time.time() + 5)) == "broker.approval_expired"


def test_replay(keys):
    ap = signing.make_approval(keys["operator"], request_id="r9", op="reload_nginx", args={})
    assert rule(ops.verify_approval("reload_nginx", {}, ap, keys["approvers"], {"r9"})) == "broker.approval_replayed"


def test_identity_is_not_authority(keys):
    """A perfectly valid signature from a key nobody granted anything."""
    ap = signing.make_approval(keys["stranger"], request_id="r1", op="apply_config", args={"files": FILES})
    assert signing.verify_obj(ap, "approver")
    assert rule(ops.verify_approval("apply_config", {"files": FILES}, ap, keys["approvers"], set())) == "broker.not_authorized"


def test_grant_scope_is_per_operation(keys):
    """The supervisor may approve config changes but not stopping services."""
    args = {"name": "legacy-app"}
    sup = signing.make_approval(keys["supervisor"], request_id="r1", op="stop_service", args=args)
    assert rule(ops.verify_approval("stop_service", args, sup, keys["approvers"], set())) == "broker.not_authorized"
    opr = signing.make_approval(keys["operator"], request_id="r2", op="stop_service", args=args)
    assert ops.verify_approval("stop_service", args, opr, keys["approvers"], set()).ok


def test_every_broker_denial_is_explained(keys):
    ap = signing.make_approval(keys["stranger"], request_id="r1", op="apply_config", args={"files": FILES})
    d = ops.verify_approval("apply_config", {"files": FILES}, ap, keys["approvers"], set()).denial
    assert d.layer == "broker" and d.reason and d.permitted and d.next_step
    assert "identity is not authority" in d.reason
