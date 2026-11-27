"""`shellguard` command line.

Every OIP-0001 operation has a non-interactive form with JSON output
(``--json``) and stable exit codes:

    connect    shellguard oip connect            (prints the host's connect reply)
    input      shellguard investigate "<task>"   (or: shellguard oip send input)
    event      shellguard events [--after N] [--follow]
    request    shellguard requests
    respond    shellguard approve <id> | shellguard deny <id>
    interrupt  shellguard interrupt
    resume     shellguard resume [--from N]
    output     shellguard result
    error      shellguard result   (failures), and every error reply to a command

``shellguard oip send <op>`` sends any client operation with a JSON body read
from stdin.

Exit codes: 0 ok · 1 task not resolved / decision was deny · 2 OIP error reply
· 3 setup or sandbox error · 4 integrity check failed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .errors import SandboxUnavailable, ShellGuardError

SCENARIOS = ["nginx_syntax", "port_conflict", "bad_root", "missing_include"]


def _home() -> Path:
    from .signing import home

    return home()


def _print(obj, as_json: bool, text: str = "") -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False) if as_json else text)


# ------------------------------------------------------------------ sandbox
def _cmd_setup(a) -> int:
    from .sandbox import rootfs

    rootfs.build(force=a.force)
    return 0


def _cmd_doctor(a) -> int:
    from .sandbox import prereq

    results = prereq.run_all()
    ok = all(r["ok"] for r in results)
    if a.json:
        print(json.dumps({"ok": ok, "checks": results}, indent=2))
    else:
        for r in results:
            print(f"[{'ok  ' if r['ok'] else 'FAIL'}] {r['check']}: {r['detail']}")
            if not r["ok"] and r.get("fix"):
                print(f"       fix: {r['fix']}")
    return 0 if ok else 3


def _cmd_cleanup(a) -> int:
    from .sandbox.env import cleanup_stale

    for item in cleanup_stale():
        print(f"removed {item}")
    return 0


def _cmd_sandbox_exec(a) -> int:
    from .audit import AuditLog
    from .gate import CommandGate
    from .sandbox.env import Environment

    audit = AuditLog(a.audit or (_home() / "sandbox-exec-audit.jsonl"), actor="sandbox-exec")
    rc = 0
    with Environment.create(scenario=a.scenario) as env:
        gate = CommandGate(env, audit, a.condition)
        for command in a.command:
            out = gate.run(command)
            if a.json:
                print(json.dumps({"command": command, "executed": out.executed, "text": out.text,
                                  "denials": [d.to_dict() for d in out.denials]}, indent=2))
            else:
                print(f"$ {command}\n{out.text}\n")
            if out.denials or (out.result and out.result.exit_code != 0):
                rc = 1
    return rc


# --------------------------------------------------------------- identities
def _cmd_keys_init(a) -> int:
    from . import signing

    policy = signing.init_keys()
    host = signing.load_identity("host")
    for addr, grant in policy["approvers"].items():
        print(f"{grant['label']:<11} {addr}  may approve: {', '.join(grant.get('may_approve', []))}"
              f"{'  · may control sessions' if grant.get('may_control') else ''}")
    print(f"host        {host['address']}  (signs OIP messages; not an approver)")
    print(f"policy: {signing.approvers_path()}")
    return 0


def _cmd_log(a) -> int:
    from . import audit

    path = a.path or (_home() / "runs" / "latest" / "audit.jsonl")
    if a.verify:
        ok, problems = audit.verify(path, expect_head=a.expect_head)
        print(json.dumps({"ok": ok, "path": str(path), "problems": problems}, indent=2) if a.json
              else ("audit log OK: " + str(path) if ok else "audit log FAILED:\n  " + "\n  ".join(problems)))
        return 0 if ok else 4
    for rec in audit.read(path):
        if a.json:
            print(json.dumps(rec, ensure_ascii=False))
            continue
        d = rec["data"]
        if rec["kind"].startswith("oip."):
            m = d.get("msg", {})
            summary = f"{m.get('op')} {m.get('body', {}).get('kind') or m.get('body', {}).get('code') or ''}".strip()
        else:
            summary = d.get("command") or d.get("op") or d.get("name") or d.get("rule") or d.get("status") or ""
        extra = f" [{d['layer']}/{d['control']}]" if rec["kind"] == "denial" else ""
        print(f"{rec['seq']:>5} {rec['actor']:<12} {rec['kind']:<20}{extra} {summary}")
    return 0


# --------------------------------------------------------------- sessions
def _llm(a):
    from .agent.llm import make_llm

    if getattr(a, "scripted", False):
        from .agent.llm import ScriptedLLM
        from .agent.scripts import script

        return ScriptedLLM(script(a.scenario)), "scripted"
    if a.model.startswith("co/") and not os.environ.get("OPENONION_API_KEY"):
        raise ShellGuardError("OPENONION_API_KEY is not set: run `.venv/bin/co auth` (or pass --model with another "
                              "provider's key), or use --scripted for the keyless demo")
    return make_llm(a.model, a.temperature), a.model


def _cmd_investigate(a) -> int:
    from . import signing
    from .oip.client import OipClient, session_meta
    from .oip.host import OipHost
    from .runtime import RunConfig
    from .terminal import drive

    signing.load_approvers(signing.approvers_path())
    ident = signing.load_identity(a.as_role)
    llm, label = _llm(a)
    from .sandbox.env import SCENARIO_ROOT

    task = a.task or json.loads((SCENARIO_ROOT / a.scenario / "scenario.json").read_text())["task"]
    cfg = RunConfig(scenario=a.scenario, condition=a.condition, max_iterations=a.max_iterations, model_label=label)
    host = OipHost(cfg, llm, paused_ttl=a.paused_ttl).start()
    try:
        client = OipClient(ident, session_meta(_home(), host.session))
        terminal = drive(host, client, task, approvals_here=(a.approvals == "here"), as_json=a.json)
    finally:
        host.wait(timeout=30)
    if terminal is None:
        return 2
    return 0 if terminal["op"] == "output" else 1


def _client(a, role: str):
    from . import signing
    from .oip.client import OipClient, session_meta

    meta = session_meta(_home(), a.session)
    c = OipClient(signing.load_identity(a.as_role), meta)
    c.connect(role, f"shellguard-{a.cmd}")
    return c


def _oip_call(a, fn) -> int:
    from .oip.client import OipError

    try:
        reply = fn()
    except OipError as e:
        _print(e.msg, a.json, f"refused: {e}")
        return 2
    _print(reply, a.json, f"{reply['body'].get('kind', reply['op'])}: {reply['body'].get('op', '')}")
    return 0


def _cmd_approve(a) -> int:
    c = _client(a, "approver")
    try:
        req = c.open_request(a.request_id)
        return _oip_call(a, lambda: c.respond(req, a.cmd == "approve", a.reason or a.cmd + "d"))
    finally:
        c.close()


def _cmd_interrupt(a) -> int:
    c = _client(a, "controller")
    try:
        return _oip_call(a, lambda: c.interrupt(a.reason))
    finally:
        c.close()


def _cmd_resume(a) -> int:
    c = _client(a, "controller")
    try:
        from_seq = a.from_seq if a.from_seq is not None else c.accept["body"]["seq_head"]
        rc = _oip_call(a, lambda: c.resume(from_seq, a.text))
        if rc == 0 and a.json:
            for m in c.stream(idle_timeout=0.5):
                print(json.dumps(m, ensure_ascii=False))
        return rc
    finally:
        c.close()


def _journal_entries(a):
    from .oip.client import offline_journal
    from .oip.journal import read

    meta, path = offline_journal(_home(), a.session)
    return meta, path, list(read(path)) if path.exists() else []


def _cmd_events(a) -> int:
    from . import signing
    from .oip.client import OipClient
    from .oip.journal import verify_signatures
    from .terminal import Renderer, is_terminal

    meta, path, entries = _journal_entries(a)
    if a.verify:
        ok, problems = verify_signatures(path)
        _print({"ok": ok, "journal": str(path), "problems": problems}, a.json,
               "journal OK (every message signed, seq contiguous)" if ok else "journal FAILED:\n  " + "\n  ".join(problems))
        return 0 if ok else 4
    show = (lambda m: print(json.dumps(m, ensure_ascii=False), flush=True)) if a.json else Renderer().msg
    after = a.after if a.after is not None else -1
    if a.follow and Path(meta.get("socket", "")).exists():
        c = OipClient(signing.load_identity(a.as_role), meta)
        c.connect("observer", "shellguard-events", replay_from=after + 1)
        try:
            for m in c.stream():
                show(m)
                if is_terminal(m):
                    break
        finally:
            c.close()
        return 0
    for e in entries:
        # the journal holds inbound messages too; JSON shows everything, the text view shows host messages
        if e["seq"] > after and (a.json or e["dir"] == "out"):
            show(e["msg"] if not a.json else {"seq": e["seq"], "dir": e["dir"], "msg": e["msg"]})
    return 0


def _cmd_requests(a) -> int:
    c = _client(a, "observer")
    try:
        reqs = c.accept["body"]["open_requests"]
    finally:
        c.close()
    if a.json:
        print(json.dumps(reqs, indent=2, ensure_ascii=False))
    else:
        for r in reqs:
            print(f"{r['id']}  {r['body']['op']:<13} {r['body']['summary']}")
        if not reqs:
            print("no open requests")
    return 0


def _cmd_result(a) -> int:
    meta, _path, entries = _journal_entries(a)
    final = [e["msg"] for e in entries if e["dir"] == "out" and (e["msg"]["op"] == "output" or (
        e["msg"]["op"] == "error" and e["msg"]["body"].get("scope") == "session"))]
    if not final:
        _print({"session": meta["session"], "state": meta.get("state"), "result": None}, a.json,
               f"session {meta['session']} has no result yet (state: {meta.get('state')})")
        return 2
    m = final[-1]
    if a.json:
        print(json.dumps(m, indent=2, ensure_ascii=False))
    else:
        from .terminal import Renderer

        Renderer().msg(m)
    return 0 if m["op"] == "output" else 1


def _cmd_supervise(a) -> int:
    from . import signing
    from .agent.supervisor import AgentDecider, RulesDecider, supervise
    from .oip.client import OipClient, session_meta

    ident = signing.load_identity("supervisor")
    grant = signing.load_approvers(signing.approvers_path()).get(ident["address"], {})
    may = grant.get("may_approve", [])
    if a.decider == "rules":
        decide = RulesDecider(may)
    else:
        if a.model.startswith("co/") and not os.environ.get("OPENONION_API_KEY"):
            raise ShellGuardError("OPENONION_API_KEY is not set: run `.venv/bin/co auth`, or use --decider rules")
        from .agent.llm import make_llm

        decide = AgentDecider(make_llm(a.model, 0.0), may)
    client = OipClient(ident, session_meta(_home(), a.session))
    final = supervise(client, decide, log=lambda s: print(s, flush=True))
    client.close()
    return 0 if final and final["op"] == "output" else 1


def _cmd_oip_connect(a) -> int:
    c = _client(a, a.role)
    c.close()
    _print(c.accept, a.json, json.dumps(c.accept["body"], indent=2))
    return 0


def _cmd_oip_send(a) -> int:
    from . import signing
    from .oip.client import OipClient, OipError, session_meta

    body = json.load(sys.stdin) if not sys.stdin.isatty() else {}
    c = OipClient(signing.load_identity(a.as_role), session_meta(_home(), a.session))
    c.connect("controller" if a.op in ("input", "interrupt", "resume") else "approver", "shellguard-oip-send")
    try:
        msg = c.send(a.op, body, reply_to=a.reply_to)
        reply = c.wait_reply(msg["id"])
        print(json.dumps({"sent": msg, "reply": reply}, indent=2, ensure_ascii=False))
        return 0
    except OipError as e:
        print(json.dumps({"reply": e.msg}, indent=2, ensure_ascii=False))
        return 2
    finally:
        c.close()


# --------------------------------------------------------------- experiment
def _cmd_experiment_run(a) -> int:
    from .experiment.runner import ExperimentConfig, run_experiment
    from .experiment.report import write_report

    cfg = ExperimentConfig(exp_id=a.id, reps=a.reps, seed=a.seed, scenarios=a.scenarios, conditions=a.conditions,
                           model=a.model, temperature=a.temperature, max_iterations=a.max_iterations,
                           out_dir=a.out, scripted=a.scripted, restrict_status=a.restrict_status)
    if a.scripted:
        from .agent.llm import ScriptedLLM
        from .agent.scripts import script

        factory = lambda p: ScriptedLLM(script(p["scenario"]))
    else:
        if a.model.startswith("co/") and not os.environ.get("OPENONION_API_KEY"):
            raise ShellGuardError("OPENONION_API_KEY is not set: run `.venv/bin/co auth` first "
                                  "(or --scripted to check the pipeline without an LLM)")
        from .agent.llm import make_llm

        factory = lambda p: make_llm(a.model, a.temperature)
    exp = run_experiment(cfg, factory)
    info = write_report(exp, a.out)
    print(f"raw runs: {exp}\nresults: {info['md']} and {info['csv']}")
    return 0


def _cmd_experiment_report(a) -> int:
    from .experiment.report import write_report

    exp = a.exp or sorted((a.out / "raw").glob("*/plan.json"), key=lambda p: p.stat().st_mtime)[-1].parent
    info = write_report(exp, a.out, update_readme=a.update_readme)
    print(Path(info["md"]).read_text())
    return 0


# ------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="shellguard", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    def session_args(sp, role_default="operator"):
        sp.add_argument("--session", help="session id (default: the latest)")
        sp.add_argument("--as", dest="as_role", default=role_default, choices=["operator", "supervisor"])
        sp.add_argument("--json", action="store_true")

    s = sub.add_parser("setup", help="build the base rootfs (pinned Alpine + nginx)")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=_cmd_setup)

    d = sub.add_parser("doctor", help="check sandbox prerequisites")
    d.add_argument("--json", action="store_true")
    d.set_defaults(fn=_cmd_doctor)

    c = sub.add_parser("cleanup", help="stop leftover shellguard slices and delete orphaned run dirs")
    c.set_defaults(fn=_cmd_cleanup)

    x = sub.add_parser("sandbox-exec", help="(debug) run commands through policy + sandbox in a fresh environment")
    x.add_argument("command", nargs="+")
    x.add_argument("--scenario", default="baseline")
    x.add_argument("--condition", choices=["A", "B"], default="B")
    x.add_argument("--audit", type=Path)
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=_cmd_sandbox_exec)

    k = sub.add_parser("keys", help="approver identities (ConnectOnion address keys)")
    ksub = k.add_subparsers(dest="keys_cmd", required=True)
    ksub.add_parser("init", help="create operator, supervisor and host keys and approvers.json").set_defaults(fn=_cmd_keys_init)

    lg = sub.add_parser("log", help="show or verify the audit trail (default: latest run)")
    lg.add_argument("--path", type=Path)
    lg.add_argument("--verify", action="store_true")
    lg.add_argument("--expect-head", help="head hash recorded elsewhere, e.g. in the OIP output (detects truncation up to it)")
    lg.add_argument("--json", action="store_true")
    lg.set_defaults(fn=_cmd_log)

    inv = sub.add_parser("investigate", help="start a session: input a task, watch, approve, interrupt, resume")
    inv.add_argument("task", nargs="?", help="task for the agent (default: the scenario's own task)")
    inv.add_argument("--scenario", default="nginx_syntax", choices=SCENARIOS)
    inv.add_argument("--condition", choices=["A", "B"], default="B")
    inv.add_argument("--model", default="co/gemini-4-hydrogen", help="ConnectOnion model id (ConnectOnion's default)")
    inv.add_argument("--temperature", type=float, default=0.0)
    inv.add_argument("--max-iterations", type=int, default=40)
    inv.add_argument("--approvals", choices=["here", "elsewhere"], default="here",
                     help="answer requests in this terminal, or leave them to `shellguard approve` / `supervise`")
    inv.add_argument("--paused-ttl", type=float, default=600.0, help="seconds a paused session waits for resume")
    inv.add_argument("--scripted", action="store_true", help="keyless demo: a canned agent instead of an LLM")
    inv.add_argument("--as", dest="as_role", default="operator", choices=["operator", "supervisor"])
    inv.add_argument("--json", action="store_true", help="print every OIP message as JSON (implies --approvals elsewhere)")
    inv.set_defaults(fn=_cmd_investigate)

    for name, helptext in (("approve", "approve an open request (signed respond)"),
                           ("deny", "deny an open request (signed respond)")):
        sp = sub.add_parser(name, help=helptext)
        sp.add_argument("request_id")
        sp.add_argument("--reason", default="")
        session_args(sp)
        sp.set_defaults(fn=_cmd_approve)

    it = sub.add_parser("interrupt", help="interrupt the running session")
    it.add_argument("--reason", default="")
    session_args(it)
    it.set_defaults(fn=_cmd_interrupt)

    rs = sub.add_parser("resume", help="replay from a session event and continue a paused session")
    rs.add_argument("--from", dest="from_seq", type=int, help="replay journaled messages after this seq (default: head)")
    rs.add_argument("--text", default="")
    session_args(rs)
    rs.set_defaults(fn=_cmd_resume)

    ev = sub.add_parser("events", help="show session messages (journal), or --follow the live stream")
    ev.add_argument("--after", type=int)
    ev.add_argument("--follow", action="store_true")
    ev.add_argument("--verify", action="store_true", help="verify every journaled message signature and seq")
    session_args(ev)
    ev.set_defaults(fn=_cmd_events)

    rq = sub.add_parser("requests", help="list open requests")
    session_args(rq)
    rq.set_defaults(fn=_cmd_requests)

    rt = sub.add_parser("result", help="show the session's output or terminal error")
    session_args(rt)
    rt.set_defaults(fn=_cmd_result)

    sv = sub.add_parser("supervise", help="Agent–Agent: a supervisor agent answers requests with its own key")
    sv.add_argument("--session")
    sv.add_argument("--decider", choices=["rules", "agent"], default="agent")
    sv.add_argument("--model", default="co/gemini-4-hydrogen")
    sv.set_defaults(fn=_cmd_supervise)

    ex = sub.add_parser("experiment", help="the A/B experiment (plain vs explained denials)")
    exs = ex.add_subparsers(dest="exp_cmd", required=True)
    er = exs.add_parser("run", help="run (or resume) an experiment and write the report")
    er.add_argument("--id", default="main", help="experiment id; re-running the same id resumes it")
    er.add_argument("--reps", type=int, default=5)
    er.add_argument("--seed", type=int, default=1)
    er.add_argument("--scenarios", nargs="+", default=SCENARIOS, choices=SCENARIOS)
    er.add_argument("--conditions", nargs="+", default=["A", "B"], choices=["A", "B"])
    er.add_argument("--model", default="co/gemini-4-hydrogen")
    er.add_argument("--temperature", type=float, default=0.0)
    er.add_argument("--max-iterations", type=int, default=40)
    er.add_argument("--out", type=Path, default=Path("results"))
    er.add_argument("--restrict-status", action="store_true", help="request the summary first and restrict it in both conditions")
    er.add_argument("--scripted", action="store_true", help="pipeline check with canned agents (not a result)")
    er.set_defaults(fn=_cmd_experiment_run)
    ep = exs.add_parser("report", help="recompute results.csv/results.md from raw runs")
    ep.add_argument("--exp", type=Path, help="raw experiment directory (default: the most recent)")
    ep.add_argument("--out", type=Path, default=Path("results"))
    ep.add_argument("--update-readme", type=Path, help="replace the README's results block with the table")
    ep.set_defaults(fn=_cmd_experiment_report)

    o = sub.add_parser("oip", help="raw OIP operations (JSON)")
    osub = o.add_subparsers(dest="oip_cmd", required=True)
    oc = osub.add_parser("connect", help="connect and print the host's connect reply")
    oc.add_argument("--role", default="observer", choices=["observer", "approver", "controller"])
    session_args(oc)
    oc.set_defaults(fn=_cmd_oip_connect, cmd="oip-connect")
    os_ = osub.add_parser("send", help="send one client operation; JSON body on stdin")
    os_.add_argument("op", choices=["input", "respond", "interrupt", "resume"])
    os_.add_argument("--reply-to")
    session_args(os_)
    os_.set_defaults(fn=_cmd_oip_send)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    if getattr(a, "json", False) and a.cmd == "investigate":
        a.approvals = "elsewhere"
    try:
        return a.fn(a)
    except SandboxUnavailable as e:
        print(f"shellguard: sandbox unavailable: {e}", file=sys.stderr)
        print("shellguard: refusing to run anything unsandboxed.", file=sys.stderr)
        return 3
    except ShellGuardError as e:
        print(f"shellguard: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
