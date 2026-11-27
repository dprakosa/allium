import json
import multiprocessing

from shellguard.audit import GENESIS, AuditLog, read, verify


def _fill(path, n=5):
    log = AuditLog(path, actor="test")
    for i in range(n):
        log.append("command.requested", command=f"echo {i} && cat /etc/nginx/nginx.conf | grep -n listen")
    return log


def test_chain_verifies_and_keeps_full_commands(tmp_path):
    p = tmp_path / "a.jsonl"
    log = _fill(p)
    ok, problems = verify(p, expect_head=log.head())
    assert ok, problems
    recs = list(read(p))
    assert [r["seq"] for r in recs] == list(range(5))
    assert recs[0]["prev"] == GENESIS
    assert recs[3]["data"]["command"] == "echo 3 && cat /etc/nginx/nginx.conf | grep -n listen"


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
