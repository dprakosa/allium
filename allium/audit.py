"""Append-only, hash-chained JSON Lines audit log.

Every record: ``{"seq", "ts", "actor", "kind", "data", "prev", "hash"}`` where
``hash = sha256(canonical_json(record without "hash"))`` and ``prev`` is the
previous record's hash (``"0"*64`` for the first). Appends take an ``flock`` and
re-read the tail under the lock, so concurrent writers keep the chain linear.

What the chain proves: editing, deleting, inserting or reordering any record
breaks verification. What it cannot prove on its own: that the *tail* was not
cut off. For that, pass a head hash recorded somewhere else as an anchor
(``verify(path, expect_head=...)``): verification then also requires that
the record with that hash is still in the chain, so nothing up to the anchor
was truncated or replaced. A participant who keeps the head hash it was given
can later prove the history it saw is still intact.

Commands are stored in full. Command *output* is capped (OUTPUT_CAP) and the
cap is recorded, so the log stays readable.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

GENESIS = "0" * 64
OUTPUT_CAP = 16 * 1024


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _hash(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(canonical(body)).hexdigest()


def cap(text: str | None, limit: int = OUTPUT_CAP) -> dict:
    text = text or ""
    raw = text.encode()
    if len(raw) <= limit:
        return {"text": text, "truncated": False, "bytes": len(raw)}
    return {"text": raw[:limit].decode(errors="replace"), "truncated": True, "bytes": len(raw)}


def _last_line(f) -> bytes | None:
    f.seek(0, os.SEEK_END)
    end = f.tell()
    if end == 0:
        return None
    pos, buf = end, b""
    while pos > 0:
        step = min(65536, pos)
        pos -= step
        f.seek(pos)
        buf = f.read(step) + buf
        stripped = buf.rstrip(b"\n")
        idx = stripped.rfind(b"\n")
        if idx != -1:
            return stripped[idx + 1:]
    return buf.rstrip(b"\n") or None


class AuditLog:
    def __init__(self, path: Path, actor: str):
        self.path = Path(path)
        self.actor = actor
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._listeners: list = []

    def subscribe(self, fn) -> None:
        """Call ``fn(record)`` after every append in this process (e.g. a live view). A failing listener never
        affects the journal."""
        self._listeners.append(fn)

    def append(self, kind: str, **data: Any) -> dict:
        fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "r+b") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                last = _last_line(f)
                if last:
                    prev_rec = json.loads(last)
                    prev, seq = prev_rec["hash"], prev_rec["seq"] + 1
                else:
                    prev, seq = GENESIS, 0
                rec = {"seq": seq, "ts": round(time.time(), 6), "actor": self.actor, "kind": kind,
                       "data": data, "prev": prev}
                rec["hash"] = _hash(rec)
                f.seek(0, os.SEEK_END)
                f.write(canonical(rec) + b"\n")
                f.flush()
                os.fsync(f.fileno())
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
        for fn in self._listeners:
            try:
                fn(rec)
            except Exception:  # noqa: BLE001 - display must never break journalling
                pass
        return rec

    def head(self) -> str:
        if not self.path.exists():
            return GENESIS
        with open(self.path, "rb") as f:
            last = _last_line(f)
        return json.loads(last)["hash"] if last else GENESIS


def read(path: Path) -> Iterator[dict]:
    with open(path, "rb") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def verify(path: Path, expect_head: str | None = None) -> tuple[bool, list[str]]:
    problems: list[str] = []
    prev, expected_seq, count = GENESIS, 0, 0
    anchor_found = expect_head is None or expect_head == GENESIS
    try:
        with open(path, "rb") as f:
            for lineno, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    problems.append(f"line {lineno}: not valid JSON")
                    prev = None  # chain is broken from here
                    continue
                count += 1
                if rec.get("seq") != expected_seq:
                    problems.append(f"line {lineno}: seq {rec.get('seq')} (expected {expected_seq}): record missing or reordered")
                if prev is not None and rec.get("prev") != prev:
                    problems.append(f"line {lineno}: prev hash does not match previous record")
                if _hash(rec) != rec.get("hash"):
                    problems.append(f"line {lineno}: content hash mismatch (record edited)")
                prev = rec.get("hash")
                if prev == expect_head:
                    anchor_found = True
                expected_seq = (rec.get("seq") or 0) + 1
    except FileNotFoundError:
        return False, [f"{path}: no audit log"]
    if not anchor_found:
        problems.append("anchored head hash not found in the chain (log truncated or replaced)")
    return (not problems), problems
