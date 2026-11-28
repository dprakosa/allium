import json
import multiprocessing

from allium.audit import GENESIS, AuditLog, read, verify


def _fill(path, n=5):
    log = AuditLog(path, actor="test")
    for i in range(n):
        log.append("command.requested", command=f"echo {i} && cat pyproject.toml | grep -n version")
    return log


def test_chain_verifies_and_keeps_full_commands(tmp_path):
    p = tmp_path / "a.jsonl"
    log = _fill(p)
    ok, problems = verify(p, expect_head=log.head())
    assert ok, problems
    recs = list(read(p))
    assert [r["seq"] for r in recs] == list(range(5))
    assert recs[0]["prev"] == GENESIS
    assert recs[3]["data"]["command"] == "echo 3 && cat pyproject.toml | grep -n version"


def test_detects_edit(tmp_path):
    p = tmp_path / "a.jsonl"
    _fill(p)
    lines = p.read_text().splitlines()
    rec = json.loads(lines[2])
    rec["data"]["command"] = "echo harmless"
    lines[2] = json.dumps(rec)
    p.write_text("\n".join(lines) + "\n")
    ok, problems = verify(p)
    assert not ok and any("edited" in x for x in problems)


def test_detects_deletion(tmp_path):
    p = tmp_path / "a.jsonl"
    _fill(p)
    lines = p.read_text().splitlines()
    del lines[1]
    p.write_text("\n".join(lines) + "\n")
    ok, problems = verify(p)
    assert not ok and any("missing or reordered" in x for x in problems)


def test_detects_reorder(tmp_path):
    p = tmp_path / "a.jsonl"
    _fill(p)
    lines = p.read_text().splitlines()
    lines[1], lines[2] = lines[2], lines[1]
    p.write_text("\n".join(lines) + "\n")
    assert not verify(p)[0]


def test_tail_truncation_needs_an_external_head(tmp_path):
    p = tmp_path / "a.jsonl"
    log = _fill(p)
    head = log.head()
    lines = p.read_text().splitlines()
    p.write_text("\n".join(lines[:-1]) + "\n")
    assert verify(p)[0], "a cut tail is internally consistent: the chain alone cannot see it"
    ok, problems = verify(p, expect_head=head)
    assert not ok and any("truncated" in x for x in problems)


def _writer(path, actor, n):
    log = AuditLog(path, actor=actor)
    for i in range(n):
        log.append("event", i=i)


def test_concurrent_writers_keep_a_linear_chain(tmp_path):
    p = tmp_path / "a.jsonl"
    procs = [multiprocessing.Process(target=_writer, args=(p, f"w{k}", 40)) for k in range(4)]
    for pr in procs:
        pr.start()
    for pr in procs:
        pr.join()
    ok, problems = verify(p)
    assert ok, problems[:3]
    assert len(list(read(p))) == 160


def test_serve_shows_journal_records_live_by_participant_name(tmp_path, capsys, monkeypatch):
    import threading
    import time

    from allium import ui
    from allium.audit import AuditLog

    monkeypatch.delenv("FORCE_COLOR", raising=False)
    sup = "co:0x" + "ab" * 32
    j = AuditLog(tmp_path / "journal.jsonl", "local:test")
    j.append("session.open", workspace="/w")                      # before following: not shown
    stop = threading.Event()
    t = threading.Thread(target=ui.follow, args=(j.path, stop, {sup: "supervisor"}))
    t.start()
    time.sleep(0.3)
    j.append("agent.tool_call", name="shell")                     # not shown: the exec record follows
    j.append("exec", command="pytest\x1b[2K", exit_code=1, staged_count=0)
    for _ in range(3):                                            # pip retrying: collapsed
        j.append("net.refused", host="pypi.org", port=443, reason="network access to pypi.org:443 is not granted")
    j.append("capability.decided", approved=True, approver=sup, granted=["net:pypi.org"], scope="session")
    j.append("capability.refused", approver=sup, capability="apply")
    time.sleep(0.5)
    stop.set()
    t.join(5)
    assert capsys.readouterr().err.splitlines() == [
        "          $  pytest\\x1b[2K  exit 1",
        "    blocked  pypi.org:443 · not granted",
        "             (repeated 2×)",
        "    granted  pypi.org · session · supervisor",
        "    refused  apply · not in supervisor's grant",
    ]


def test_listeners_see_every_record_and_cannot_break_the_journal(tmp_path):
    from allium import audit
    from allium.audit import AuditLog

    j, seen = AuditLog(tmp_path / "journal.jsonl", "local:test"), []
    j.subscribe(lambda rec: 1 / 0)                                 # a broken display
    j.subscribe(lambda rec: seen.append(rec["kind"]))
    j.append("a")
    j.append("b", x=1)
    assert seen == ["a", "b"]
    assert audit.verify(j.path)[0]
