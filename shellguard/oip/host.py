"""The OIP session host: one ShellGuard session, reachable over a Unix socket.

* Socket: ``$XDG_RUNTIME_DIR/shellguard/oip/<session>.sock`` (0600, peer uid
  checked). Session metadata: ``<home>/sessions/<session>/session.json``;
  journal: ``<home>/sessions/<session>/journal.jsonl``.
* Every inbound message is authenticated (envelope.authenticate: schema,
  signature, recipient = host address, freshness, replay) and then
  **authorised locally**: identity is not authority. The approver policy
  (approvers.json) says who may connect, who may control the session
  (input/interrupt/resume) and which operations each signer may approve.
* The run (``shellguard.runtime.Run``) starts when a controller sends
  ``input``. Its callbacks become OIP messages: tool activity → ``event``,
  approval needs → ``request``, every denial → ``error`` (scope ``action``,
  with the full explanation), the outcome → ``output`` or ``error``.
* The broker still re-verifies every approval on its own (defence in depth).
"""

from __future__ import annotations

import json
import os
import socket
import socketserver
import struct
import threading
import time
from pathlib import Path
from typing import Optional

from .. import config, signing
from ..audit import AuditLog
from ..runtime import Hooks, Run, RunAborted, RunConfig, UI
from . import envelope, state as st
from .journal import Journal

RESULT_CAP = 4000


def socket_dir() -> Path:
    return config.runtime_dir() / "oip"


def sessions_dir(home: Path) -> Path:
    return home / "sessions"


class _Conn:
    def __init__(self, wfile, peer: str):
        self.wfile = wfile
        self.peer = peer          # signer address after connect
        self.lock = threading.Lock()
        self.alive = True

    def send(self, msg: dict) -> None:
        if not self.alive:
            return
        try:
            with self.lock:
                self.wfile.write((json.dumps(msg, ensure_ascii=False) + "\n").encode())
                self.wfile.flush()
        except OSError:
            self.alive = False


class _HostUI(UI):
    """Run callbacks → OIP messages."""

    def __init__(self, host: "OipHost"):
        self.h = host

    def started(self, run: Run) -> None:
        self.h._meta_update(run_id=run.env.run_id)
        self.h.emit("event", {"kind": "run_started", "run_id": run.env.run_id, "scenario": run.cfg.scenario,
                              "condition": run.cfg.condition})

    def event(self, e: dict) -> None:
        t = e.get("type")
        if t == "tool_call":
            args = {k: v for k, v in (e.get("args") or {}).items() if k != "summary"}
            self.h.emit("event", {"kind": "tool_call", "tool": e.get("name"), "args": args, "tool_id": e.get("tool_id")})
        elif t == "tool_result":
            res = str(e.get("result") or "")
            self.h.emit("event", {"kind": "tool_result", "tool": e.get("name"), "status": e.get("status"),
                                  "tool_id": e.get("tool_id"), "result": res[:RESULT_CAP],
                                  "truncated": len(res) > RESULT_CAP})
        elif t == "approval_request":
            body = {"kind": "approval", **{k: e.get(k) for k in ("op", "args", "summary", "rationale", "diff")}}
            self.h.emit("request", body, msg_id=e["request_id"])
        elif t == "approval_cancelled":
            self.h._requests.pop(e.get("request_id"), None)
            self.h.emit("event", {"kind": "request_closed", "request_id": e.get("request_id"),
                                  "outcome": "cancelled", "reason": e.get("reason")})
        elif t == "turn_result":
            self.h.emit("event", {"kind": "turn_end", "reason": e.get("reason")})

    def denial(self, d: dict) -> None:
        self.h.emit("error", {"code": "denied", "scope": "action", "message": d.get("refused", "denied"),
                              "retryable": False, "denial": d})

    def state(self, state: str, **info) -> None:
        if "turn" in info:
            self.h.turn = info["turn"]
        self.h.set_state(state, **info)


class OipHost:
    def __init__(self, cfg: RunConfig, llm, *, home: Optional[Path] = None, paused_ttl: float = 600.0,
                 linger: float = 2.0):
        self.cfg = cfg
        self.llm = llm
        self.home = home or cfg.home or signing.home()
        self.cfg.home = self.home
        self.ident = signing.load_identity("host", self.home)
        self.address = self.ident["address"]
        self.approvers_path = signing.approvers_path(self.home)
        self.session = "ses_" + os.urandom(6).hex()
        self.dir = sessions_dir(self.home) / self.session
        self.dir.mkdir(parents=True)
        self.journal = Journal(self.dir / "journal.jsonl")
        self.audit = AuditLog(self.dir / "host-audit.jsonl", actor="oip-host")
        self.cfg.session_audit = self.audit.path.resolve()
        self.socket_path = socket_dir() / f"{self.session}.sock"
        self.state = st.CREATED
        self.turn: Optional[int] = None
        self.paused_ttl = paused_ttl
        self.linger = linger
        self.run: Optional[Run] = None
        self.run_thread: Optional[threading.Thread] = None
        self.outcome: Optional[dict] = None
        self.done = threading.Event()
        self._resume = threading.Event()
        self._conns: list[_Conn] = []
        self._conns_lock = threading.Lock()
        self._seen: set[str] = set()
        self._requests: dict[str, dict] = {}   # open request id → request message
        self._server: Optional[socketserver.ThreadingUnixStreamServer] = None
        self._state_lock = threading.Lock()

    # ---------------------------------------------------------------- helpers
    def _audit(self, kind: str, **data) -> None:
        self.audit.append(kind, **data)

    def _meta_update(self, **fields) -> None:
        p = self.dir / "session.json"
        meta = json.loads(p.read_text()) if p.exists() else {}
        meta.update(fields)
        p.write_text(json.dumps(meta, indent=2) + "\n")

    def grant(self, address: str) -> Optional[dict]:
        return signing.load_approvers(self.approvers_path).get(address)

    def emit(self, op: str, body: dict, *, msg_id: Optional[str] = None) -> dict:
        """Sign, journal, audit and broadcast one host message."""
        msg = self.journal.append_out(lambda seq: envelope.make(
            self.ident, op, session=self.session, to=self.session, body=body, turn=self.turn, seq=seq,
            msg_id=msg_id))
        if op == "request":
            self._requests[msg["id"]] = msg
        self._audit("oip.out", msg=msg)
        with self._conns_lock:
            conns = list(self._conns)
        for c in conns:
            c.send(msg)
        return msg

    def reply(self, conn: _Conn, op: str, body: dict, reply_to: Optional[str] = None) -> dict:
        """A message to one connection only (not journaled): connect accept, acks, message-level errors."""
        msg = envelope.make(self.ident, op, session=self.session, to=conn.peer or self.session, body=body,
                            reply_to=reply_to, turn=self.turn)
        self._audit("oip.reply", msg=msg)
        conn.send(msg)
        return msg

    def set_state(self, new: str, **info) -> None:
        with self._state_lock:
            self.state = new
        self._meta_update(state=new)
        self.emit("event", {"kind": "state", "state": new, **info})

    # ------------------------------------------------------------- lifecycle
    def start(self) -> "OipHost":
        socket_dir().mkdir(parents=True, exist_ok=True)
        os.chmod(socket_dir(), 0o700)
        if self.socket_path.exists():
            self.socket_path.unlink()
        host = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                host._handle(self)

        class Server(socketserver.ThreadingUnixStreamServer):
            daemon_threads = True

        old = os.umask(0o177)
        self._server = Server(str(self.socket_path), Handler)
        os.umask(old)
        threading.Thread(target=self._server.serve_forever, name="oip-host", daemon=True).start()
        self._meta_update(session=self.session, host=self.address, socket=str(self.socket_path), pid=os.getpid(),
                          state=self.state, created=time.time(), scenario=self.cfg.scenario,
                          condition=self.cfg.condition, profile=envelope.PROFILE)
        latest = sessions_dir(self.home) / "latest"
        if latest.is_symlink() or latest.exists():
            latest.unlink()
        latest.symlink_to(self.session)
        self._audit("oip.session_open", session=self.session, host=self.address, socket=str(self.socket_path))
        return self

    def wait(self, timeout: Optional[float] = None) -> Optional[dict]:
        self.done.wait(timeout)
        return self.outcome

    def abort(self) -> None:
        if self.run:
            self.run.abort()
        self._resume.set()

    def close(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        with self._conns_lock:
            for c in self._conns:
                c.alive = False
            self._conns.clear()
        self.socket_path.unlink(missing_ok=True)

    def _run_main(self, task: str) -> None:
        cfg = self.cfg
        cfg.task = task
        self.run = Run(cfg, self.llm, approver=lambda e: None, ui=_HostUI(self),
                       hooks=Hooks(resume=self._wait_resume))
        try:
            outcome = self.run.execute()
            self.outcome = outcome
            body = {"summary": outcome.get("agent_summary", ""), "verification": outcome["verification"],
                    "audit_head": outcome["audit_head"], "turns": outcome["turns"], "run_id": outcome["run_id"]}
            if outcome["status"] == "resolved":
                self.set_state(st.COMPLETED)
                self.emit("output", {"status": "resolved", **body})
            else:
                codes = {"unresolved": "task_failed", "interrupted": "abandoned_after_interrupt", "error": "agent_error"}
                self.set_state(st.FAILED)
                self.emit("error", {"code": codes.get(outcome["status"], outcome["status"]), "scope": "session",
                                    "message": f"task not resolved ({outcome['status']}); independent verification "
                                               f"{'passed' if outcome['verification']['passed'] else 'failed'}",
                                    "retryable": False, "error": outcome.get("error"), **body})
        except RunAborted:
            self.outcome = {"status": "aborted"}
            self.set_state(st.FAILED)
            self.emit("error", {"code": "aborted", "scope": "session", "message": "session aborted by the operator",
                                "retryable": False})
        except Exception as e:  # explicit, never silent
            self.outcome = {"status": "error", "error": f"{type(e).__name__}: {e}"}
            self.set_state(st.FAILED)
            self.emit("error", {"code": "host_failure", "scope": "session", "message": f"{type(e).__name__}: {e}",
                                "retryable": False})
        finally:
            self._meta_update(outcome=self.outcome.get("status") if self.outcome else None,
                              run_dir=str(self.run.run_dir) if self.run and self.run.run_dir else None)
            time.sleep(self.linger)  # let connected clients read the terminal message
            self.close()
            self.done.set()

    def _wait_resume(self) -> bool:
        self._resume.clear()
        got = self._resume.wait(self.paused_ttl)
        if self.run and self.run._abort.is_set():
            return False
        return got

    # ------------------------------------------------------------ connection
    def _handle(self, handler: socketserver.StreamRequestHandler) -> None:
        creds = handler.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        if struct.unpack("3i", creds)[1] != os.getuid():
            return
        conn = _Conn(handler.wfile, peer="")
        try:
            self._serve_conn(handler, conn)
        except OSError:  # client went away mid-read; nothing to report
            pass
        finally:
            conn.alive = False
            with self._conns_lock:
                if conn in self._conns:
                    self._conns.remove(conn)

    def _serve_conn(self, handler, conn: "_Conn") -> None:
        connected = False
        for line in handler.rfile:
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._audit("oip.invalid_frame", raw_hex=line.hex())
                self.reply(conn, "error", {"code": "invalid_message", "scope": "message",
                                           "message": "not JSON", "retryable": False})
                continue
            self._audit("oip.in", msg=msg)
            err = envelope.authenticate(msg, expect_to=self.address, seen=self._seen)
            if err:
                self._audit("oip.rejected", code=err[0], reason=err[1], msg=msg)
                self.reply(conn, "error", {"code": err[0], "scope": "message", "message": err[1],
                                           "retryable": False}, reply_to=msg.get("id") if isinstance(msg, dict) else None)
                continue
            if not connected:
                if msg["op"] != "connect":
                    self.reply(conn, "error", {"code": "not_connected", "scope": "message",
                                               "message": "send connect first", "retryable": True}, msg["id"])
                    continue
                connected = self._on_connect(conn, msg)
                if not connected:
                    return
                continue
            if msg["op"] == "connect":
                self.reply(conn, "error", {"code": "already_connected", "scope": "message",
                                           "message": "this connection is already connected", "retryable": False},
                           msg["id"])
                continue
            if msg["from"] != conn.peer:
                self.reply(conn, "error", {"code": "signer_mismatch", "scope": "message",
                                           "message": "all messages on a connection must come from its signer",
                                           "retryable": False}, msg["id"])
                continue
            self._dispatch(conn, msg)

    def _on_connect(self, conn: _Conn, msg: dict) -> bool:
        g = self.grant(msg["from"])
        if g is None:
            self._audit("oip.rejected", code="not_authorized", reason="unknown signer", msg=msg)
            conn.peer = msg["from"]
            self.reply(conn, "error", {"code": "not_authorized", "scope": "session", "retryable": False,
                                       "message": "valid signature, but this identity has no grant on this host "
                                                  "(identity is not authority)"}, msg["id"])
            return False
        conn.peer = msg["from"]
        replay_from = msg["body"].get("replay_from")
        with self._conns_lock:
            backlog = self.journal.after(replay_from - 1) if replay_from is not None else []
            self.reply(conn, "connect", {
                "accepted": True, "profile": envelope.PROFILE, "session": self.session, "host": self.address,
                "state": self.state, "seq_head": self.journal.head, "ops": list(envelope.OPS),
                "grant": {"label": g.get("label"), "may_approve": g.get("may_approve", []),
                          "may_control": bool(g.get("may_control"))},
                "open_requests": list(self._requests.values()),
                "provisional": ["envelope", "signing", "addressing", "seq", "error scopes", "resume semantics",
                                "Unix-socket transport", "JSON Lines framing"],
            }, msg["id"])
            for e in backlog:
                self._audit("oip.replay", msg=e["msg"], recipient=conn.peer)
                conn.send(e["msg"])
            self._conns.append(conn)
        return True

    def _dispatch(self, conn: _Conn, msg: dict) -> None:
        op, body = msg["op"], msg["body"]
        g = self.grant(msg["from"]) or {}
        problem = st.check_client_op(op, self.state, open_requests=set(self._requests),
                                     reply_to=msg.get("reply_to"), seq_head=self.journal.head,
                                     from_seq=body.get("from_seq") if op == "resume" else None)
        if problem:
            code, text, scope = problem
            self.reply(conn, "error", {"code": code, "scope": scope, "message": text, "retryable": False}, msg["id"])
            return
        needs_control = op in ("input", "interrupt") or (op == "resume" and self.state == st.PAUSED)
        if needs_control and not g.get("may_control"):
            self.reply(conn, "error", {"code": "not_authorized", "scope": "message", "retryable": False,
                                       "message": f"{g.get('label', 'this identity')} may not {op} sessions on this host"},
                       msg["id"])
            return
        if op == "respond":
            req = self._requests.get(msg["reply_to"])
            target_op = req["body"]["op"]
            if target_op not in g.get("may_approve", []):
                self.reply(conn, "error", {"code": "not_authorized", "scope": "request", "retryable": False,
                                           "message": f"{g.get('label')} is not authorised to approve {target_op}; "
                                                      "the request stays open for an authorised approver"},
                           msg["id"])
                return
            ap = body.get("approval")
            if body["decision"] == "approve" and (ap.get("approver") != msg["from"] or ap.get("request_id") != req["id"]
                                                  or ap.get("op") != target_op):
                self.reply(conn, "error", {"code": "approval_mismatch", "scope": "request", "retryable": False,
                                           "message": "the approval must be signed by the responder for this "
                                                      "request and operation"}, msg["id"])
                return
        # accepted: journal + audit, ack, act
        self.journal.append_in(msg)
        self.reply(conn, "event", {"kind": "accepted", "op": op}, msg["id"])
        if op == "input":
            with self._state_lock:
                self.state = st.RUNNING  # announced by the run itself (state event with the turn number)
            self.run_thread = threading.Thread(target=self._run_main, args=(body["text"],), name="oip-run", daemon=True)
            self.run_thread.start()
        elif op == "interrupt":
            if self.run and self.run.request_interrupt(source=f"oip:{g.get('label')}"):
                for rid in list(self._requests):
                    self._requests.pop(rid, None)
                    self.emit("event", {"kind": "request_closed", "request_id": rid, "outcome": "cancelled",
                                        "reason": "interrupted"})
        elif op == "respond":
            req = self._requests.pop(msg["reply_to"])
            resp = {"type": "approval_response", "request_id": req["id"], "decision": body["decision"],
                    "approval": body.get("approval"), "responder": msg["from"], "label": g.get("label"),
                    "reason": body.get("reason", "")}
            delivered = self.run.deliver_response(resp) if self.run else False
            self.emit("event", {"kind": "request_closed", "request_id": req["id"], "outcome": body["decision"],
                                "responder": g.get("label"), "delivered": delivered})
        elif op == "resume":
            for e in self.journal.after(body["from_seq"]):
                self._audit("oip.replay", msg=e["msg"], recipient=conn.peer)
                conn.send(e["msg"])
            if self.state == st.PAUSED:
                self._resume.set()
