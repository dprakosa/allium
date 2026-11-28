"""Authorisation: what a participant may cause, decided locally, whatever any participant claims.

Identity answers *who* a participant is (the local operator at the terminal; later, a ConnectOnion address that
ConnectOnion authenticated). This module answers *what that identity is authorised to cause*.

Capabilities:

* ``net:HOST`` (HTTPS on 443 and HTTP on 80) or ``net:HOST:PORT``: outbound access through the proxy. Grants may
  use ``net:*.domain`` for subdomains.
* ``apply``: materialising a reviewed change bundle in the real workspace.

A participant's grant lists the capability patterns it may grant (``may_grant``), the widest scope it may give
(``once`` or ``session``) and how long a session-scope grant lasts. The local operator holds ``*``.

A *request* asks for capabilities for one execution; the command is shown to the approver as context only, because
the same command can behave differently as the workspace changes. A *decision* is checked here before anything takes
effect: an approval from a participant whose grant does not cover every requested capability is refused. ``once``
grants are consumed by their single execution; ``session`` grants last until the session ends or they expire.

Every request and decision is written to the session journal.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from .errors import AlliumError
from .proxy import Refusal, host_matches, normalize_host

SCOPES = ("once", "session")


class Unauthorised(AlliumError):
    pass


# ------------------------------------------------------------------ capabilities
@dataclass(frozen=True)
class Net:
    host: str                  # normalised hostname, or *.domain in grant patterns
    port: int | None = None    # None: 443 (CONNECT) and 80 (plain HTTP)

    def __str__(self) -> str:
        return f"net:{self.host}" + (f":{self.port}" if self.port else "")

    def allows(self, host: str, port: int, connect: bool) -> bool:
        want = self.port if self.port is not None else (443 if connect else 80)
        return host_matches(self.host, host) and port == want


def parse_net(spec: str, *, pattern: bool = False) -> Net:
    """``pypi.org``, ``net:pypi.org``, ``host:8443``; ``*.domain`` only in grant patterns. Raises Refusal."""
    s = spec.strip().removeprefix("net:")
    host, port = s, None
    if s.count(":") == 1:
        host, p = s.split(":")
        if not p.isdigit() or not 0 < int(p) < 65536:
            raise Refusal(f"{spec!r}: invalid port")
        port = int(p)
    wild = host.startswith("*.")
    if wild and not pattern:
        raise Refusal(f"{spec!r}: request a specific host, not a pattern")
    norm = normalize_host(host[2:] if wild else host)
    return Net(("*." if wild else "") + norm, port)


def covers(pattern: str, capability: str) -> bool:
    """Does a grant pattern (``*``, ``apply``, ``net:...``) cover a requested capability?"""
    if pattern == "*":
        return True
    if pattern == "apply" or capability == "apply":
        return pattern == capability
    try:
        p, c = parse_net(pattern, pattern=True), parse_net(capability)
    except Refusal:
        return False
    if p.port != c.port and p.port is not None:
        return False
    if p.port is None and c.port is not None:
        return False
    return host_matches(p.host, c.host)


# ------------------------------------------------------------------ participants, requests, decisions
@dataclass(frozen=True)
class Participant:
    id: str                                  # "local:<user>", later "co:<address>"
    may_grant: tuple[str, ...] = ()
    max_scope: str = "once"
    max_ttl: float = 1800.0
    name: str = ""                           # the operator's label for this participant


@dataclass
class Request:
    capabilities: list[str]
    context: dict                            # e.g. {"command": ..., "reason": ...}: shown, never relied on
    requested_by: str = "agent"
    id: str = field(default_factory=lambda: "req_" + secrets.token_hex(6))


@dataclass
class Decision:
    request_id: str
    approver: str
    approved: bool
    scope: str = "once"
    granted: list[str] = field(default_factory=list)
    reason: str = ""                         # the approver's stated reason, or why Allium refused
    refused_by_policy: bool = False
    expires_at: float | None = None
    id: str = field(default_factory=lambda: "grant_" + secrets.token_hex(6))


class Authority:
    """The session's grants: who may grant what, and which capabilities are active right now."""

    def __init__(self, participants: list[Participant], record: Callable[..., None] = lambda kind, **d: None):
        self.participants = {p.id: p for p in participants}
        self.record = record
        self._session: list[Decision] = []      # active session-scope grants
        self._once: dict[str, Decision] = {}    # once-grants for the execution currently running

    # requests and decisions ---------------------------------------------------
    def request(self, capabilities: list[str], context: dict, requested_by: str = "agent") -> Request:
        caps = [c if c == "apply" else str(parse_net(c)) for c in capabilities]
        req = Request(caps, context, requested_by)
        self.record("capability.requested", request=req.id, capabilities=caps, requested_by=requested_by,
                    context=context)
        return req

    def decide(self, req: Request, approver: str, approved: bool, scope: str = "once", reason: str = "") -> Decision:
        """Check an approver's answer against that approver's local grant, and record the outcome."""
        p = self.participants.get(approver)
        if not approved:
            d = Decision(req.id, approver, False, reason=reason or "not approved")
        elif p is None:
            d = Decision(req.id, approver, False, refused_by_policy=True,
                         reason=f"{approver} is not a participant of this session")
        else:
            outside = [c for c in req.capabilities if not any(covers(g, c) for g in p.may_grant)]
            if outside:
                d = Decision(req.id, approver, False, refused_by_policy=True,
                             reason=f"identity is not authority: {approver} may not grant {', '.join(outside)}")
            else:
                if scope not in SCOPES:
                    scope = "once"
                if scope == "session" and p.max_scope != "session":
                    scope = "once"                    # capped by the approver's grant
                d = Decision(req.id, approver, True, scope=scope, granted=list(req.capabilities), reason=reason,
                             expires_at=time.time() + p.max_ttl if scope == "session" else None)
                if scope == "session":
                    self._session.append(d)
        self.record("capability.decided", request=req.id, approver=approver, approved=d.approved, scope=d.scope,
                    capabilities=list(req.capabilities), granted=d.granted, reason=d.reason, refused_by_policy=d.refused_by_policy, grant=d.id,
                    expires_at=d.expires_at)
        return d

    def require(self, approver: str, capability: str) -> None:
        """For effects an approver performs directly (e.g. `apply`): raise unless its grant covers it."""
        p = self.participants.get(approver)
        if p is None or not any(covers(g, capability) for g in p.may_grant):
            self.record("capability.refused", approver=approver, capability=capability)
            raise Unauthorised(f"identity is not authority: {approver} may not {capability}")

    # active grants ---------------------------------------------------------------
    def covered(self, capabilities: list[str]) -> list[str]:
        """The requested capabilities already granted for the rest of the session."""
        now = time.time()
        return [c for c in capabilities
                if any(d.expires_at and d.expires_at > now and c in d.granted for d in self._session)]

    def activate_once(self, d: Decision) -> None:
        if d.approved and d.scope == "once":
            self._once[d.id] = d

    def end_once(self, d: Decision) -> None:
        self._once.pop(d.id, None)

    def net_policy(self, host: str, port: int, connect: bool) -> str | None:
        """The proxy's question: is host:port granted right now? Returns the grant id."""
        now = time.time()
        for d in [*self._once.values(), *(s for s in self._session if s.expires_at and s.expires_at > now)]:
            for cap in d.granted:
                if cap.startswith("net:") and parse_net(cap).allows(host, port, connect):
                    return d.id
        return None
