"""Broker allowlist, argument validation and approval verification (pure logic, no I/O).

Order of checks for every request (first failure wins, each with its own
explained denial):

1. the op is on the allowlist                       → broker.not_allowlisted
2. its arguments are valid                           → broker.invalid_args
3. mutating ops carry an approval                    → broker.approval_required
4. the approval names this op and these exact args   → broker.approval_mismatch
5. the attestation signature is valid               → broker.bad_signature
5b. the attester is a trusted session host           → broker.untrusted_attester
6. it is within its validity window                  → broker.approval_expired
7. it has not been used before                       → broker.approval_replayed
8. the signer is authorised for this op              → broker.not_authorized

Step 8 is "identity is not authority" (OIP-0001): an authenticated approver
(steps 5/5b: the trusted host attests who approved) is not yet an authorised one. Whether that signer may approve this op is a separate,
local decision taken here, at the point of the side effect.
"""

from __future__ import annotations

import posixpath
import re
import time
from dataclasses import dataclass
from typing import Optional

from .. import signing
from ..explain import Denial

MAX_FILE_BYTES = 64 * 1024
MAX_FILES = 8
CLOCK_SKEW = 30

OPS = {
    "read_status": {"mutating": False, "doc": "process list, listening ports, nginx error log and boot log tails"},
    "test_config": {"mutating": False, "doc": "dry-run `nginx -t` on proposed files without touching the live config"},
    "apply_config": {"mutating": True, "doc": "stage → nginx -t → atomic swap → reload/start → health; rollback on failure"},
    "reload_nginx": {"mutating": True, "doc": "nginx -t, then reload nginx (or start it if not running)"},
    "stop_service": {"mutating": True, "doc": "stop a service named in the scenario's stoppable list"},
}

FORBIDDEN_DIRECTIVES = [
    (re.compile(r"^\s*load_module\b", re.M), "load_module (loading native code)"),
    (re.compile(r"^\s*(perl|perl_modules|perl_require|js_import|lua_\w+|\w+_by_lua\w*)\b", re.M), "embedded interpreters"),
    (re.compile(r"^\s*user\s+root\b", re.M), "running workers as root"),
    (re.compile(r"^\s*include\s+(?!/etc/nginx/|[^/\s;])\S+", re.M), "including files from outside /etc/nginx"),
]


@dataclass
class Check:
    ok: bool
    denial: Optional[Denial] = None


def _deny(rule: str, control: str, refused: str, reason: str, permitted: str, next_step: str,
          op: str, evidence: str = "") -> Check:
    return Check(False, Denial(layer="broker", control=control, rule=f"broker.{rule}", refused=refused,
                               reason=reason, permitted=permitted, next_step=next_step, evidence=evidence, action=op))


def _ops_list() -> str:
    return ", ".join(f"{k}{' (needs approval)' if v['mutating'] else ''}" for k, v in OPS.items())


def normalize_relpath(path: str) -> Optional[str]:
    """Map an agent-supplied path to a path relative to /etc/nginx, or None if it escapes."""
    if not isinstance(path, str) or not path or "\0" in path:
        return None
    p = path.strip()
    if p.startswith("/etc/nginx/"):
        p = p[len("/etc/nginx/"):]
    if p.startswith("/"):
        return None
    norm = posixpath.normpath(p)
    if norm.startswith("..") or norm in (".", "") or "/../" in f"/{norm}/":
        return None
    return norm


def validate(op: str, args: dict, scenario: dict) -> Check:
    if op not in OPS:
        return _deny("not_allowlisted", "allowlist", f"broker operation {op!r}",
                     "The broker performs only a fixed list of operations; anything else is refused.",
                     f"Allowed operations: {_ops_list()}.",
                     "Use one of the allowed operations.", op)
    if not isinstance(args, dict):
        return _deny("invalid_args", "allowlist", "malformed arguments", "Arguments must be a JSON object.",
                     "See the operation's documented arguments.", "Resend with an object of arguments.", op)

    if op in ("test_config", "apply_config"):
        files = args.get("files")
        if not isinstance(files, dict) or not files:
            return _deny("invalid_args", "allowlist", "missing files",
                         "test_config/apply_config need {'files': {path: full_content}}.",
                         "Paths under /etc/nginx; full file contents as text.",
                         "Resend with the complete new content of each file you want to change.", op)
        if len(files) > MAX_FILES:
            return _deny("invalid_args", "allowlist", "too many files", f"At most {MAX_FILES} files per change.",
                         f"Up to {MAX_FILES} files.", "Split the change or reduce it.", op)
        for path, content in files.items():
            rel = normalize_relpath(path)
            if rel is None:
                return _deny("invalid_args", "filesystem", f"writing outside /etc/nginx ({path!r})",
                             "The broker only manages files inside /etc/nginx.",
                             "Relative paths or absolute paths under /etc/nginx/, without '..'.",
                             "Use a path like /etc/nginx/http.d/site.conf.", op, str(path))
            if not isinstance(content, str):
                return _deny("invalid_args", "allowlist", f"non-text content for {rel}",
                             "File contents must be text.", "UTF-8 text.", "Send the file as a string.", op)
            if len(content.encode()) > MAX_FILE_BYTES:
                return _deny("invalid_args", "compute", f"oversized file {rel}",
                             f"Config files are limited to {MAX_FILE_BYTES} bytes.", f"≤ {MAX_FILE_BYTES} bytes.",
                             "Send only the file that needs to change.", op)
            for rx, what in FORBIDDEN_DIRECTIVES:
                m = rx.search(content)
                if m:
                    return _deny("invalid_args", "allowlist", f"forbidden directive in {rel}: {what}",
                                 "This configuration feature is outside what the broker will apply.",
                                 "Ordinary server/location/listen/root/include-within-/etc/nginx directives.",
                                 "Remove that directive and fix the problem another way.", op, m.group(0).strip())

    if op == "stop_service":
        name = args.get("name")
        stoppable = sorted(scenario.get("services", {}).keys())
        if name not in stoppable:
            return _deny("invalid_args", "processes", f"stopping service {name!r}",
                         "Only services listed as stoppable for this machine can be stopped.",
                         f"Stoppable services: {', '.join(stoppable) or 'none'}.",
                         "Check service_status to identify the conflicting service.", op)
    return Check(True)


def verify_approval(op: str, args: dict, approval: Optional[dict], approvers: dict[str, dict],
                    used: set[str], attesters: Optional[dict[str, dict]] = None, now: Optional[float] = None) -> Check:
    if not OPS[op]["mutating"]:
        return Check(True)
    now = time.time() if now is None else now
    if not approval:
        return _deny("approval_required", "authority", f"{op} without approval",
                     "This operation changes the machine, so it needs an approval from an authorised approver "
                     "(the operator at the CLI or the supervisor agent), attested by the session host.",
                     "Read-only broker operations (read_status, test_config) need no approval.",
                     "Submit the change with propose_fix / request_service_action and wait for the approval.", op)
    if approval.get("v") != signing.APPROVAL_VERSION or approval.get("op") != op or \
            approval.get("args_sha256") != signing.args_digest(args):
        return _deny("approval_mismatch", "authority", f"{op} with an approval for something else",
                     "An approval covers exactly one operation with exactly the arguments that were approved.",
                     "The approved operation with byte-identical arguments.",
                     "Request approval for the change you actually want to make.", op,
                     f"approval op={approval.get('op')!r}")
    if not signing.verify_obj(approval, "attested_by"):
        return _deny("bad_signature", "authority", f"{op} with an invalid signature",
                     "The approval's signature does not verify against the attesting host's address.",
                     "Approvals attested by a trusted session host.", "Ask the approver to approve again.", op)
    if approval.get("attested_by") not in (attesters or {}):
        return _deny("untrusted_attester", "authority", f"{op} attested by an unknown host",
                     "The signature is valid, but this key is not a trusted session host on this machine.",
                     "Approvals attested by the session host listed in approvers.json.",
                     "Run the request through the ShellGuard session host.", op, str(approval.get("attested_by")))
    if not (approval.get("issued_at", 0) - CLOCK_SKEW <= now <= approval.get("expires_at", 0)):
        return _deny("approval_expired", "authority", f"{op} with an expired approval",
                     "Approvals are valid only for a limited time.", "Fresh approvals.",
                     "Request approval again.", op)
    if approval.get("request_id") in used:
        return _deny("approval_replayed", "authority", f"{op} reusing an approval",
                     "Each approval can be used once; repeating it would repeat the side effect.",
                     "One use per approval.", "Request a new approval if the action is needed again.", op,
                     f"request_id={approval.get('request_id')}")
    grant = approvers.get(approval["approver"])
    if not grant or op not in grant.get("may_approve", []):
        who = grant.get("label") if grant else "an unknown identity"
        return _deny("not_authorized", "authority", f"{op} approved by {who}",
                     "The approver's identity is authenticated, but identity is not authority: this identity is "
                     "not authorised to approve this operation on this machine.",
                     "Approvals from signers whose grant includes this operation (see approvers.json).",
                     "Route the request to an approver who holds this permission (e.g. the operator).", op,
                     approval["approver"])
    return Check(True)
