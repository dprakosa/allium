"""Identities and signatures, built on ConnectOnion's ``connectonion.address``.

Uses ``connectonion.address`` (``generate``, ``save``, ``load``, ``sign``,
``verify``). Addresses are ``0x`` + 64 hex chars (the Ed25519 public key);
signatures are hex-encoded on the wire.

Signed objects (approval attestations) are signed over canonical JSON of every
field except ``sig``: sorted keys, ``(",", ":")`` separators, UTF-8.

``address.load`` returns ``None`` for a missing key, a corrupt key and missing
PyNaCl alike; every ``None`` here becomes an explicit error.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any, Optional

from connectonion import address

from .audit import canonical
from .errors import ShellGuardError

APPROVAL_VERSION = "shellguard-approval/0"


class KeyError_(ShellGuardError):
    pass


def home() -> Path:
    return Path(os.environ.get("SHELLGUARD_HOME") or (Path.cwd() / ".shellguard"))


def identity_dir(role: str, root: Optional[Path] = None) -> Path:
    return (root or home()) / "identities" / role


def ensure_identity(role: str, root: Optional[Path] = None) -> dict:
    d = identity_dir(role, root)
    ident = address.load(d)
    if ident is not None:
        return ident
    if (d / "keys" / "agent.key").exists():
        raise KeyError_(f"key for {role!r} exists at {d} but could not be loaded (corrupt key or PyNaCl missing)")
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    address.save(address.generate(), d)
    ident = address.load(d)
    if ident is None:
        raise KeyError_(f"generated a key for {role!r} but could not load it back from {d}")
    return ident


def load_identity(role: str, root: Optional[Path] = None) -> dict:
    d = identity_dir(role, root)
    ident = address.load(d)
    if ident is None:
        raise KeyError_(f"no usable key for {role!r} at {d}; run `shellguard keys init`")
    return ident


def sign_obj(ident: dict, obj: dict) -> dict:
    body = {k: v for k, v in obj.items() if k != "sig"}
    return {**body, "sig": address.sign(ident, canonical(body)).hex()}


def verify_obj(obj: dict, signer_field: str) -> bool:
    sig = obj.get("sig")
    signer = obj.get(signer_field)
    if not isinstance(sig, str) or not isinstance(signer, str):
        return False
    try:
        raw = bytes.fromhex(sig.removeprefix("0x"))
    except ValueError:
        return False
    body = {k: v for k, v in obj.items() if k != "sig"}
    return address.verify(signer, canonical(body), raw)


def args_digest(args: Any) -> str:
    return hashlib.sha256(canonical(args)).hexdigest()


def make_approval(attester: dict, *, request_id: str, op: str, args: dict, approver: str, via: str,
                  ttl: int = 600, reason: str = "") -> dict:
    """The session host's signed attestation: "<approver> approved exactly this op with these args".

    ConnectOnion's approval reply (APPROVAL_RESPONSE) carries no approver
    signature of its own, so the approver's identity is the one the host
    authenticated: the session owner, whose CONNECT/INPUT/APPROVAL_RESPONSE
    frames the host verified. The host (attester) binds that identity to the
    operation and the exact arguments; the broker checks that the attester is
    trusted and, separately, that the approver is authorised.
    """
    now = int(time.time())
    return sign_obj(attester, {
        "v": APPROVAL_VERSION,
        "request_id": request_id,
        "op": op,
        "args_sha256": args_digest(args),
        "approver": approver,
        "attested_by": attester["address"],
        "via": via,
        "issued_at": now,
        "expires_at": now + ttl,
        "nonce": secrets.token_hex(8),
        "reason": reason,
    })


# ------------------------------------------------------------------ approvers
DEFAULT_GRANTS = {
    # may_approve: broker operations this identity may approve.
    # may_control: may start, interrupt and resume sessions (OIP input/interrupt/resume).
    "operator": {"may_approve": ["apply_config", "reload_nginx", "stop_service"], "may_control": True},
    "supervisor": {"may_approve": ["apply_config", "reload_nginx"], "may_control": False},
}


def approvers_path(root: Optional[Path] = None) -> Path:
    return (root or home()) / "approvers.json"


def init_keys(root: Optional[Path] = None) -> dict:
    """Create operator + supervisor identities and an approvers.json granting each a scope.

    Also creates the session host's own identity. It is the ConnectOnion host
    key and the only trusted *attester* of approvals; it is not an approver.
    An existing approvers.json is never overwritten."""
    root = root or home()
    host = ensure_identity("host", root)
    grants = {}
    for role, grant in DEFAULT_GRANTS.items():
        ident = ensure_identity(role, root)
        grants[ident["address"]] = {"label": role, **grant}
    path = approvers_path(root)
    if not path.exists():
        path.write_text(json.dumps({"approvers": grants,
                                    "attesters": {host["address"]: {"label": "session host"}}}, indent=2) + "\n")
        os.chmod(path, 0o600)
    return json.loads(path.read_text())


def load_attesters(path: Path) -> dict[str, dict]:
    data = json.loads(Path(path).read_text())
    attesters = data.get("attesters")
    if not isinstance(attesters, dict) or not attesters:
        raise KeyError_(f"{path}: no trusted 'attesters' (session host keys); re-run `shellguard keys init` "
                        "in a fresh SHELLGUARD_HOME")
    return attesters


def load_approvers(path: Path) -> dict[str, dict]:
    try:
        data = json.loads(Path(path).read_text())
    except FileNotFoundError:
        raise KeyError_(f"approver policy not found at {path}; run `shellguard keys init`")
    approvers = data.get("approvers")
    if not isinstance(approvers, dict):
        raise KeyError_(f"{path}: expected an object under 'approvers'")
    return approvers
