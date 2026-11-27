"""The session journal: every accepted message, in host-assigned order.

``journal.jsonl`` lines: ``{"seq": n, "dir": "in"|"out", "msg": <envelope>}``.
Outgoing messages carry the same ``seq`` inside their signed envelope, so a
replayed message can be verified on its own. Incoming messages keep the
sender's signature and get a journal ``seq`` (their envelope ``seq`` stays
null, as sent). ``resume{from_seq}`` and ``connect{replay_from}`` replay from
here, and the journal outlives the host process for offline ``events``/``result``.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path
from typing import Callable, Iterator, Optional

from ..audit import canonical


class Journal:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._head = -1
        if self.path.exists():
            for entry in read(self.path):
                self._head = entry["seq"]

    @property
    def head(self) -> int:
        return self._head

    def append_out(self, build: Callable[[int], dict]) -> dict:
        """Assign the next seq, let the caller build+sign the message with it, persist."""
        with self._lock:
            seq = self._head + 1
            msg = build(seq)
            self._write(seq, "out", msg)
            return msg

    def append_in(self, msg: dict) -> int:
        with self._lock:
            seq = self._head + 1
            self._write(seq, "in", msg)
            return seq

    def _write(self, seq: int, direction: str, msg: dict) -> None:
        with open(self.path, "ab") as f:
            f.write(canonical({"seq": seq, "dir": direction, "msg": msg}) + b"\n")
            f.flush()
            os.fsync(f.fileno())
        self._head = seq

    def after(self, seq: int) -> list[dict]:
        return [e for e in read(self.path) if e["seq"] > seq] if self.path.exists() else []


def read(path: Path) -> Iterator[dict]:
    with open(path, "rb") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def verify_signatures(path: Path) -> tuple[bool, list[str]]:
    from .. import signing

    problems = []
    last = -1
    for e in read(path):
        if e["seq"] != last + 1:
            problems.append(f"seq {e['seq']} follows {last}: entry missing or reordered")
        last = e["seq"]
        if not signing.verify_obj(e["msg"], "from"):
            problems.append(f"seq {e['seq']}: signature does not verify")
        if e["dir"] == "out" and e["msg"].get("seq") != e["seq"]:
            problems.append(f"seq {e['seq']}: envelope seq {e['msg'].get('seq')} differs from journal seq")
    return not problems, problems
