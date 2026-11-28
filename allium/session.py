"""Sessions: staged work on one Git workspace, from the first command to an applied (or discarded) change set.

A workspace has at most one open session. Every ``exec`` in it runs in a fresh sandbox over the same staged upper
directory, so changes accumulate. Nothing reaches the real workspace until ``apply`` materialises a reviewed change
bundle, identified by its digest.

State lives under ``$XDG_STATE_HOME/allium/`` (never in the workspace, never mounted into a sandbox)::

    sessions/<id>/session.json    workspace, state (open | applied | discarded), base manifest digest
    sessions/<id>/base.json       the session-start manifest: the "before" of every change
    sessions/<id>/upper, work     the overlay's staged writes
    sessions/<id>/bundles/<sha>   reviewed change sets
    sessions/<id>/journal.jsonl   hash-chained record of commands, reviews and the persistent change
    workspaces/<key>.json         which session is open for a workspace
"""

from __future__ import annotations

import fcntl
import getpass
import hashlib
import json
import os
import secrets
import shutil
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import __version__, audit, bundle, config
from .authz import Authority, Decision, Participant
from .errors import AlliumError
from .manifest import CaptureError, changes, manifest
from .profile import Profile
from .sandbox.result import ExecResult
from .sandbox.staged import StagedSandbox
from .workspace import GitWorkspace


class SessionError(AlliumError):
    pass


def operator() -> str:
    return f"local:{getpass.getuser()}"


def _key(ws: Path) -> str:
    return hashlib.sha256(str(ws).encode()).hexdigest()[:24]


def force_rmtree(root: Path) -> None:
    """Delete a staged tree. The agent may have left untraversable directories, and overlayfs creates its work
    directory with mode 000, so owner access is restored first; a plain rmtree would silently leave them."""
    if not root.exists():
        return
    for _ in range(2):
        for dirpath, dirs, _files in os.walk(root, onerror=lambda e: os.chmod(e.filename, 0o700)):
            for d in dirs:
                p = os.path.join(dirpath, d)
                if not os.path.islink(p):
                    os.chmod(p, 0o700)
    shutil.rmtree(root)


@dataclass
class ExecOutcome:
    result: ExecResult
    changes: list[tuple[str, str]]
    capture_error: str | None = None      # the summary could not be computed; review and apply will fail closed
    net_refusals: list[str] | None = None  # destinations the proxy refused during the command


class Live:
    """A session's running sandbox and egress proxy: commands run one after another in the same sandbox, so
    background processes (a dev server) persist between them until the run ends.

    Network access exists only through the proxy, and only for capabilities the session's Authority has granted:
    for the rest of the session, or (a `once` grant) for exactly one execution."""

    def __init__(self, session: Session, sb: StagedSandbox, authority: Authority, profile: Profile):
        from .proxy import Proxy, listen_in_netns

        self.session, self.sb, self.authority, self.profile = session, sb, authority, profile
        self._refusals: list[str] = []
        self.proxy = Proxy(authority.net_policy, self._on_net)
        sock, port = listen_in_netns(sb.pid)
        self.proxy.serve(sock)
        url = f"http://127.0.0.1:{port}"
        sb.env.update({"HTTP_PROXY": url, "HTTPS_PROXY": url, "http_proxy": url, "https_proxy": url,
                       "NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1"})

    def _on_net(self, rec) -> None:
        if rec.decision == "refused":
            self._refusals.append(f"{rec.host}:{rec.port}: {rec.reason}")
            self.session.journal.append("net.refused", host=rec.host, port=rec.port, reason=rec.reason)
        else:
            self.session.journal.append("net.connection", host=rec.host, port=rec.port, addr=rec.addr,
                                        grant=rec.grant, bytes_up=rec.bytes_up, bytes_down=rec.bytes_down)

    def run(self, command: str, *, grant: Decision | None = None, cancel=None) -> ExecOutcome:
        self._refusals = []
        if grant is not None:
            self.authority.activate_once(grant)
        try:
            res = self.sb.run(command, cancel=cancel)
        finally:
            if grant is not None:
                self.authority.end_once(grant)
                if grant.scope == "once":
                    self.proxy.close_grant(grant.id)
        refusals = list(dict.fromkeys(self._refusals))
        ch, err = self.changes()
        self.session.journal.append(
            "exec", command=command, profile=self.profile.to_dict(), grant=grant.id if grant else None,
            exit_code=res.exit_code, duration=res.duration, timed_out=res.timed_out, cancelled=res.cancelled,
            stdout=audit.cap(res.stdout), stderr=audit.cap(res.stderr), oom_kills=res.report.get("oom_kills", 0),
            net_refusals=refusals, staged=[list(c) for c in ch[:500]], staged_count=len(ch), capture_error=err)
        return ExecOutcome(res, ch, err, refusals)

    @property
    def closed(self) -> bool:
        return self.session.state != "open"

    def review(self) -> tuple[bundle.Bundle, str]:
        """The current change set, captured from the live sandbox."""
        b = self.session._capture_from(self.sb)
        self.session._record_review(b)
        return b, bundle.render_diff(b.dir, b.manifest)

    def apply(self, digest: str, approver: str) -> dict:
        """Apply exactly change set ``digest`` on behalf of ``approver``, who must hold ``apply``. Closes the session;
        its staged tree is removed when the sandbox ends."""
        self.authority.require(approver, "apply")
        result = self.session._apply_bundle(self.session._capture_from(self.sb), digest, approver)
        self.session._set_state("applied", remove_staged=False)
        return result

    def changes(self) -> tuple[list[tuple[str, str]], str | None]:
        """The staged changes so far, read from the frozen sandbox (or the capture error)."""
        ws = GitWorkspace.open(self.session.workspace)
        self.sb.freeze()
        try:
            final = manifest(self.sb.merged, in_scope=ws.in_scope, prune=ws.prune)
            return changes(self.session.base(), final), None
        except CaptureError as e:
            return [], str(e)
        finally:
            self.sb.thaw()


class Session:
    def __init__(self, dir: Path):
        self.dir = dir
        self.meta = json.loads((dir / "session.json").read_text())
        self.id = self.meta["id"]
        self.workspace = Path(self.meta["workspace"])
        self.journal = audit.AuditLog(dir / "journal.jsonl", actor=operator())

    # ------------------------------------------------------------------ lookup
    @staticmethod
    def root() -> Path:
        return config.state_dir()

    @classmethod
    def current(cls, workspace: Path) -> Session | None:
        idx = cls.root() / "workspaces" / f"{_key(workspace)}.json"
        if not idx.exists():
            return None
        sid = json.loads(idx.read_text()).get("open")
        d = cls.root() / "sessions" / str(sid)
        return cls(d) if sid and (d / "session.json").exists() else None

    @classmethod
    def get(cls, workspace: Path, session_id: str | None) -> Session:
        if session_id:
            matches = [d for d in (cls.root() / "sessions").glob(f"{session_id}*") if (d / "session.json").exists()]
            if len(matches) != 1:
                raise SessionError(f"no unique session matching {session_id!r}")
            return cls(matches[0])
        s = cls.current(workspace)
        if s is None:
            raise SessionError(f"no open session for {workspace}; start one with `allium exec -- COMMAND`")
        return s

    @classmethod
    def all_for(cls, workspace: Path) -> list[Session]:
        out = []
        for d in sorted((cls.root() / "sessions").glob("*/session.json")):
            s = cls(d.parent)
            if s.workspace == workspace:
                out.append(s)
        return sorted(out, key=lambda s: s.meta["created"])

    @classmethod
    def open(cls, start: Path) -> tuple[Session, GitWorkspace, list[str]]:
        """The open session for the workspace at ``start``, or a new one. Returns (session, workspace, warnings)."""
        ws = GitWorkspace.open(start)
        existing = cls.current(ws.root)
        if existing is not None:
            return existing, ws, []
        sid = time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)
        d = cls.root() / "sessions" / sid
        d.mkdir(parents=True, mode=0o700)
        base = manifest(ws.root, in_scope=ws.in_scope, prune=ws.prune)
        (d / "base.json").write_bytes(bundle.canonical(base))
        meta = {"id": sid, "workspace": str(ws.root), "created": time.time(), "state": "open",
                "base_sha256": hashlib.sha256(bundle.canonical(base)).hexdigest(), "git_head": _git_head(ws.root)}
        (d / "session.json").write_text(json.dumps(meta, indent=2) + "\n")
        idx = cls.root() / "workspaces" / f"{_key(ws.root)}.json"
        idx.parent.mkdir(parents=True, exist_ok=True)
        idx.write_text(json.dumps({"open": sid}) + "\n")
        s = cls(d)
        warnings = ws.likely_secrets()
        s.journal.append("session.open", workspace=str(ws.root), git_head=meta["git_head"],
                         base_sha256=meta["base_sha256"], files=len(base), allium=__version__,
                         likely_secrets=warnings)
        return s, ws, warnings

    # ------------------------------------------------------------------ helpers
    @property
    def state(self) -> str:
        return self.meta["state"]

    def base(self) -> dict[str, dict]:
        return json.loads((self.dir / "base.json").read_bytes())

    def _require_open(self) -> None:
        if self.state != "open":
            raise SessionError(f"session {self.id} is {self.state}")

    @contextmanager
    def _locked(self):
        fd = os.open(self.dir / "lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise SessionError(f"session {self.id} is busy (another Allium command is using it)") from None
            yield
        finally:
            os.close(fd)

    def _sandbox(self, profile: Profile) -> StagedSandbox:
        return StagedSandbox.start(self.workspace, self.dir / "upper", self.dir / "work", profile)

    def authority(self, participants: list[Participant] = ()) -> Authority:
        """The local operator holds every capability; other participants hold only what their grant lists."""
        me = Participant(operator(), ("*",), "session", 8 * 3600)
        return Authority([me, *participants], record=self.journal.append)

    @contextmanager
    def live(self, profile: Profile, authority: Authority):
        """Run commands in one sandbox with an egress proxy, holding the session lock throughout."""
        self._require_open()
        with self._locked():
            try:
                with self._sandbox(profile) as sb:
                    lv = Live(self, sb, authority, profile)
                    try:
                        yield lv
                    finally:
                        lv.proxy.close()
            finally:
                if self.state != "open":                 # applied or discarded while live
                    force_rmtree(self.dir / "upper")
                    force_rmtree(self.dir / "work")

    def _set_state(self, state: str, remove_staged: bool = True) -> None:
        self.meta["state"] = state
        (self.dir / "session.json").write_text(json.dumps(self.meta, indent=2) + "\n")
        idx = self.root() / "workspaces" / f"{_key(self.workspace)}.json"
        if idx.exists() and json.loads(idx.read_text()).get("open") == self.id:
            idx.unlink()
        if remove_staged:
            force_rmtree(self.dir / "upper")
            force_rmtree(self.dir / "work")

    # ------------------------------------------------------------------ operations
    def exec(self, command: str, profile: Profile, net: list[str] = (), cancel=None) -> ExecOutcome:
        """One command. ``net`` destinations are granted by the local operator for this execution only."""
        authority = self.authority()
        with self.live(profile, authority) as lv:
            grant = None
            if net:
                req = authority.request(list(net), {"command": command}, requested_by=operator())
                grant = authority.decide(req, operator(), True, "once", "granted on the command line")
            return lv.run(command, grant=grant, cancel=cancel)

    def _capture_from(self, sb: StagedSandbox) -> bundle.Bundle:
        """Build the change set from a running sandbox's frozen view; stored under bundles/<digest>."""
        ws = GitWorkspace.open(self.workspace)
        bundles = self.dir / "bundles"
        bundles.mkdir(exist_ok=True)
        tmp = bundles / f".building-{secrets.token_hex(4)}"
        sb.freeze()
        try:
            final = manifest(sb.merged, in_scope=ws.in_scope, prune=ws.prune)
            b = bundle.build(tmp, self.base(), final, workspace=self.workspace, final_root=sb.merged)
        except BaseException:
            force_rmtree(tmp)
            raise
        finally:
            sb.thaw()
        dest = bundles / b.digest
        if dest.exists():
            force_rmtree(tmp)
        else:
            tmp.rename(dest)
        return bundle.Bundle(dest, b.digest, b.manifest, b.dropped)

    def capture(self, profile: Profile | None = None) -> bundle.Bundle:
        """Build the change set for the current staged state, in a fresh sandbox."""
        self._require_open()
        with self._sandbox(profile or Profile()) as sb:
            return self._capture_from(sb)

    def _record_review(self, b: bundle.Bundle) -> None:
        last = next((r["data"]["digest"] for r in reversed(list(audit.read(self.journal.path)))
                     if r["kind"] == "changes.reviewed"), None)
        if last == b.digest:                     # the same change set, looked at again
            return
        self.journal.append("changes.reviewed", digest=b.digest, ops=[[o["op"], o["path"]] for o in b.manifest["ops"]],
                            dropped=b.dropped, risks=bundle.risks(b.manifest))

    def _apply_bundle(self, current: bundle.Bundle, digest: str, approver: str) -> dict:
        if not current.manifest["ops"]:
            raise SessionError("there are no staged changes to apply")
        if not current.digest.startswith(digest) or len(digest) < 12:
            raise SessionError(f"the staged changes are change set {current.digest[:16]}, not {digest[:16]}: "
                               "they changed after review; run `allium diff` again")
        try:
            result = bundle.apply(current.dir, self.workspace, current.digest)
        except bundle.BundleError as e:
            self.journal.append("changes.apply_refused", digest=current.digest, reason=str(e))
            raise
        self.journal.append("changes.applied", digest=current.digest, applied_by=approver,
                            ops=[[o["op"], o["path"]] for o in current.manifest["ops"]])
        return {**result, "digest": current.digest}

    def review(self) -> tuple[bundle.Bundle, str]:
        with self._locked():
            b = self.capture()
        self._record_review(b)
        return b, bundle.render_diff(b.dir, b.manifest)

    def apply(self, digest: str, approver: str | None = None, authority: Authority | None = None) -> dict:
        """Apply exactly the reviewed change set ``digest`` to the real workspace, then close the session.

        Applying is a persistent effect: the approver (by default the local operator) must hold ``apply``."""
        approver = approver or operator()
        (authority or self.authority()).require(approver, "apply")
        with self._locked():
            result = self._apply_bundle(self.capture(), digest, approver)
            self._set_state("applied")
        return result

    def discard(self) -> None:
        with self._locked():
            self._require_open()
            self.journal.append("session.discarded", by=operator())
            self._set_state("discarded")

    # ------------------------------------------------------------------ journal
    def verify(self, expect_head: str | None = None) -> tuple[bool, list[str]]:
        """The hash chain (optionally anchored to a head hash recorded elsewhere) and every stored change set."""
        ok, problems = audit.verify(self.journal.path, expect_head=expect_head)
        for rec in audit.read(self.journal.path):
            if rec["kind"] in ("changes.reviewed", "changes.applied"):
                d = rec["data"]["digest"]
                try:
                    bundle.load(self.dir / "bundles" / d, d)
                except (bundle.BundleError, OSError) as e:
                    problems.append(f"seq {rec['seq']}: change set {d[:16]}: {e}")
        return not problems, problems


def _git_head(root: Path) -> str | None:
    """HEAD's commit id, read as data (no git subprocess)."""
    try:
        from dulwich.repo import Repo
        with Repo(str(root)) as r:
            return r.head().decode()
    except Exception:
        return None
