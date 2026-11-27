"""An OIP client: what the CLI commands and the supervisor agent use.

Every message it receives from the host is authenticated (schema, host
signature, addressed to us or to the session, freshness, replay) before use.
Stream messages are de-duplicated by ``seq``.
"""

from __future__ import annotations

import json
import queue
import socket
import threading
import time
from pathlib import Path
from typing import Iterator, Optional

from .. import signing
from ..errors import ShellGuardError
from . import envelope
from .host import sessions_dir


class OipError(ShellGuardError):
    def __init__(self, msg: dict):
        self.msg = msg
        b = msg.get("body", {})
        super().__init__(f"{b.get('code')}: {b.get('message')}")


def session_meta(home: Path, session: Optional[str] = None) -> dict:
    d = sessions_dir(home) / (session or "latest")
    p = d / "session.json"
    if not p.exists():
        raise ShellGuardError(f"no session {'named ' + session if session else 'found'} under {sessions_dir(home)}")
    return json.loads(p.read_text())


class OipClient:
    def __init__(self, ident: dict, meta: dict):
        self.ident = ident
        self.meta = meta
        self.session = meta["session"]
        self.host = meta["host"]
        self.sock: Optional[socket.socket] = None
        self.inbox: "queue.Queue[dict]" = queue.Queue()
        self.last_seq = -1
        self._seen: set[str] = set()
        self._reader: Optional[threading.Thread] = None
        self.accept: Optional[dict] = None
        self.closed = threading.Event()

    # ------------------------------------------------------------- transport
    def _open(self) -> None:
        path = self.meta.get("socket")
        if not path or not Path(path).exists():
            raise ShellGuardError(f"session {self.session} is not live (socket missing); use offline commands "
                                  "(events/result read the journal)")
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(path)
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self) -> None:
        f = self.sock.makefile("rb")
        try:
            for line in f:
                if not line.strip():
                    continue
                msg = json.loads(line)
                err = envelope.authenticate(msg, expect_to=msg.get("to") if msg.get("to") in (self.ident["address"], self.session) else self.ident["address"],
                                            seen=self._seen, direction="host")
                if err or msg.get("from") != self.host:
                    continue  # never act on unauthenticated input
                seq = msg.get("seq")
                if seq is not None:
                    if seq <= self.last_seq:
                        continue
                    self.last_seq = seq
                self.inbox.put(msg)
        except OSError:
            pass
        finally:
            self.closed.set()

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.sock.close()

    def send(self, op: str, body: dict, reply_to: Optional[str] = None) -> dict:
        msg = envelope.make(self.ident, op, session=self.session, to=self.host, body=body, reply_to=reply_to)
        self.sock.sendall((json.dumps(msg, ensure_ascii=False) + "\n").encode())
        return msg

    def recv(self, timeout: Optional[float] = None) -> Optional[dict]:
        try:
            return self.inbox.get(timeout=timeout)
        except queue.Empty:
            return None

    def stream(self, idle_timeout: Optional[float] = None) -> Iterator[dict]:
        while True:
            msg = self.recv(timeout=idle_timeout if idle_timeout else 0.5)
            if msg is None:
                if self.closed.is_set() and self.inbox.empty():
                    return
                if idle_timeout:
                    return
                continue
            yield msg

    def wait_reply(self, msg_id: str, timeout: float = 15.0) -> dict:
        """Wait for the ack/error for one of our messages; stream messages seen meanwhile are kept."""
        deadline = time.monotonic() + timeout
        held = []
        try:
            while time.monotonic() < deadline:
                m = self.recv(timeout=0.2)
                if m is None:
                    if self.closed.is_set():
                        break
                    continue
                if m.get("reply_to") == msg_id and m.get("seq") is None:
                    if m["op"] == "error":
                        raise OipError(m)
                    return m
                held.append(m)
        finally:
            for m in held:
                self.inbox.put(m)
        raise ShellGuardError(f"no reply from host to {msg_id} within {timeout}s")

    # ------------------------------------------------------------ operations
    def connect(self, role: str, client: str, replay_from: Optional[int] = None) -> dict:
        self._open()
        body = {"role": role, "client": client}
        if replay_from is not None:
            body["replay_from"] = replay_from
        m = self.send("connect", body)
        self.accept = self.wait_reply(m["id"])
        return self.accept

    def input(self, text: str) -> dict:
        return self.wait_reply(self.send("input", {"text": text})["id"])

    def interrupt(self, reason: str = "") -> dict:
        return self.wait_reply(self.send("interrupt", {"reason": reason})["id"])

    def resume(self, from_seq: int, text: str = "") -> dict:
        body = {"from_seq": from_seq}
        if text:
            body["text"] = text
        return self.wait_reply(self.send("resume", body)["id"])

    def respond(self, request: dict, approve: bool, reason: str = "") -> dict:
        approval = signing.make_approval(self.ident, request_id=request["id"], op=request["body"]["op"],
                                         args=request["body"]["args"], reason=reason) if approve else None
        body = {"decision": "approve" if approve else "deny", "reason": reason, "approval": approval}
        return self.wait_reply(self.send("respond", body, reply_to=request["id"])["id"])

    def open_request(self, request_id: str) -> dict:
        for r in (self.accept or {}).get("body", {}).get("open_requests", []):
            if r["id"] == request_id:
                return r
        raise ShellGuardError(f"no open request {request_id} in session {self.session}")


def offline_journal(home: Path, session: Optional[str] = None) -> tuple[dict, Path]:
    meta = session_meta(home, session)
    return meta, sessions_dir(home) / meta["session"] / "journal.jsonl"
