"""Every OIP-0001 operation is realised by a ConnectOnion oip/0.1 frame (shapes from connectonion 1.9.6)."""

import pytest

from shellguard.oip import mapping

FRAMES = {
    "connect": {"type": "CONNECT", "timestamp": 1, "payload": {"to": "0x" + "a" * 64, "timestamp": 1},
                "from": "0x" + "b" * 64, "signature": "ab"},
    "input": {"type": "INPUT", "prompt": "fix nginx", "input_id": "x", "payload": {"prompt": "fix nginx"},
              "from": "0x" + "b" * 64, "signature": "ab"},
    "event": {"type": "tool_call", "id": "e1", "tool_id": "c1", "name": "shell", "args": {"command": "ls"}},
    "request": {"type": "approval_needed", "id": "req_1", "tool": "apply_config", "arguments": {"files": {}}},
    "respond": {"type": "APPROVAL_RESPONSE", "approved": True, "scope": "once", "request_id": "req_1"},
    "interrupt": {"type": "INTERRUPT"},
    "resume": {"type": "CONNECT", "session_id": "s1", "last_msg_id": "e1", "payload": {"to": "0x"},
               "from": "0x" + "b" * 64, "signature": "ab"},
    "output": {"type": "OUTPUT", "result": "done", "session_id": "s1", "duration_ms": 10},
    "error": {"type": "ERROR", "message": "interrupt requires an active turn"},
}


@pytest.mark.parametrize("op", mapping.OPS)
def test_each_operation_has_a_connectonion_frame(op):
    frame = FRAMES[op]
    assert mapping.classify(frame) == op
    assert mapping.check(frame) == []


@pytest.mark.parametrize("op,missing", [
    ("respond", "request_id"), ("output", "session_id"), ("error", "message"), ("request", "id"),
])
def test_missing_correlation_is_reported(op, missing):
    frame = {k: v for k, v in FRAMES[op].items() if k != missing}
    assert any(missing in p for p in mapping.check(frame))


def test_unknown_frame_types_are_explicit_errors():
    with pytest.raises(ValueError):
        mapping.classify({"type": "TELEPORT"})


def test_table_covers_all_nine_and_names_the_gaps():
    rows = mapping.table()
    assert [r["op"] for r in rows] == list(mapping.OPS)
    gaps = {r["op"]: r["gap"] for r in rows}
    assert "sequence" in gaps["event"] and "turn identity" in gaps["input"] and "scope" in gaps["error"]
