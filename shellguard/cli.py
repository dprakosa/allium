"""`shellguard` command line.

ShellGuard is served with ConnectOnion's ``host()`` and reached with
``connectonion.connect()``. Every OIP-0001 operation has a non-interactive
form, realised by ConnectOnion's oip/0.1 frames (``--json`` labels each result
with its OIP operation):

    connect    shellguard status            CONNECT/CONNECTED (+ the host's /info)
    input      shellguard ask "<task>"      INPUT
    event      shellguard events            the session's audit trail (host side)
    request    shellguard requests          the pending approval_needed
    respond    shellguard approve | deny    APPROVAL_RESPONSE (respond_to_approval)
    interrupt  shellguard interrupt         INTERRUPT (RemoteAgent.stop)
    resume     shellguard resume            CONNECT{session_id,last_msg_id} + INPUT
    output     shellguard result            OUTPUT (+ ShellGuard's verification)
    error      shellguard result            ERROR / failed verification

``shellguard investigate`` does it interactively (Human–Agent);
``shellguard supervise`` runs the Agent–Agent flow.

Exit codes: 0 ok · 1 not resolved / denied · 2 protocol or host error ·
3 setup or sandbox error · 4 integrity check failed · 10 waiting for approval.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from .errors import SandboxUnavailable, ShellGuardError

SCENARIOS = ["nginx_syntax", "port_conflict", "bad_root", "missing_include"]
EXIT_PENDING = 10


def _home() -> Path:
    from .signing import home

    return home()


def _out(obj, as_json: bool, text: str = "") -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False) if as_json else text)


def _require_key(model: str) -> None:
    if model.startswith("co/") and not os.environ.get("OPENONION_API_KEY"):
        raise ShellGuardError("OPENONION_API_KEY is not set: run `.venv/bin/co auth` (or pass --model with another "
                              "provider's key), or use --scripted for the keyless demo")


def _llm(a):
    if getattr(a, "script", None):
        from .agent.llm import ScriptedLLM

        return ScriptedLLM(json.loads(Path(a.script).read_text())), "scripted"
    if getattr(a, "scripted", False):
        from .agent.llm import ScriptedLLM
        from .agent.scripts import script

        return ScriptedLLM(script(a.scenario)), "scripted"
    _require_key(a.model)
    from .agent.llm import make_llm

    return make_llm(a.model, a.temperature), a.model


def _scenario_task(scenario: str) -> str:
    return json.loads((Path(__file__).parent / "scenarios" / scenario / "scenario.json").read_text())["task"]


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
    for addr, grant in policy["approvers"].items():
        print(f"{grant['label']:<11} {addr}  may approve: {', '.join(grant.get('may_approve', []))}")
    for addr in policy.get("attesters", {}):
        print(f"host        {addr}  (ConnectOnion host key; attests approvals)")
    print(f"policy: {signing.approvers_path()}")
    return 0


def _default_audit() -> Path:
    from .hosting import served_dir

    latest = served_dir(_home()) / "latest.json"
    if latest.exists():
        return Path(json.loads(latest.read_text())["audit"])
    return _home() / "runs" / "latest" / "audit.jsonl"


def _cmd_log(a) -> int:
    from . import audit

    path = a.path or _default_audit()
    if a.verify:
        ok, problems = audit.verify(path, expect_head=a.expect_head)
        _out({"ok": ok, "path": str(path), "problems": problems}, a.json,
             "audit log OK: " + str(path) if ok else "audit log FAILED:\n  " + "\n  ".join(problems))
        return 0 if ok else 4
    for rec in audit.read(path):
        if a.json:
            print(json.dumps(rec, ensure_ascii=False))
            continue
        d = rec["data"]
        summary = d.get("command") or d.get("op") or d.get("name") or d.get("rule") or d.get("status") or ""
        extra = f" [{d['layer']}/{d['control']}]" if rec["kind"] == "denial" else ""
        print(f"{rec['seq']:>5} {rec['actor']:<12} {rec['kind']:<20}{extra} {summary}")
    return 0


# ------------------------------------------------------------ ConnectOnion
def _cmd_serve(a) -> int:
    from .hosting import serve
    from .runtime import WorkbenchConfig

    llm, label = _llm(a)
    if a.relay:
        print("serving through ConnectOnion's public relay: this announces the host's address", file=sys.stderr)
    serve(WorkbenchConfig(scenario=a.scenario, condition=a.condition, max_iterations=a.max_iterations,
                          model_label=label, restrict_status=a.restrict_status), llm, port=a.port, relay=a.relay)
    return 0


def wait_for_host(port: int, proc: subprocess.Popen | None = None, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise ShellGuardError(f"`shellguard serve` exited early (code {proc.returncode}); see serve.log")
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1).read()
            return
        except OSError:
            time.sleep(0.3)
    raise ShellGuardError(f"host did not come up on port {port} within {timeout}s")


def _spawn_serve(a) -> subprocess.Popen:
    argv = [sys.executable, "-m", "shellguard.cli", "serve", "--scenario", a.scenario, "--condition", a.condition,
            "--port", str(a.port), "--max-iterations", str(a.max_iterations), "--model", a.model,
            "--temperature", str(a.temperature)]
    if a.scripted:
        argv.append("--scripted")
    _home().mkdir(parents=True, exist_ok=True)
    log = open(_home() / "serve.log", "ab")
    proc = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    wait_for_host(a.port, proc)
    return proc


def _identity(role: str) -> dict:
    from . import signing

    return signing.load_identity(role)


def _cmd_investigate(a) -> int:
    from .hosting import served
    from .remote import remote_agent, save_state
    from .terminal import drive, summarize

    if not a.scripted:
        _require_key(a.model)
    proc = None if a.attach else _spawn_serve(a)
    try:
        meta = served(_home())
        remote = remote_agent(_identity("operator"), meta)
        print(f"ShellGuard host {meta['address'][:12]}… (ConnectOnion, {'relay' if meta['relay'] else 'local'}) · "
              f"scenario {meta['scenario']} · condition {meta['condition']}")
        result = drive(remote, a.task or _scenario_task(meta["scenario"]),
                       on_turn=lambda r, res: save_state(_home(), meta, r, result=res, done=True))
        return 0 if result is not None and summarize(result) else 1
    finally:
        if proc is not None:
            os.killpg(proc.pid, signal.SIGINT)
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)


def _finish(remote, meta, call, as_json: bool, role: str) -> int:
    """Run one ConnectOnion call; record the session; report output, pending request or error."""
    from connectonion.network.connect import ApprovalPendingError

    from .oip import mapping
    from .remote import parse_verification, save_state

    try:
        response = call()
    except ApprovalPendingError as e:
        req = e.request
        save_state(_home(), meta, remote, pending=req, role=role)
        _out(mapping.describe(req), as_json,
             f"waiting for approval {req.get('id')}: {req.get('summary') or req.get('tool')}\n"
             f"  answer with: shellguard approve {req.get('id')}  |  shellguard deny {req.get('id')}")
        return EXIT_PENDING
    except (ConnectionError, TimeoutError, RuntimeError, OSError) as e:
        _out({"oip_op": "error", "message": f"{type(e).__name__}: {e}"}, as_json, f"error: {e}")
        return 2
    state = save_state(_home(), meta, remote, result=response.text, done=response.done, role=role)
    v = parse_verification(response.text) or {}
    frame = {"type": "OUTPUT", "result": response.text, "session_id": state["session_id"]}
    _out({**mapping.describe(frame), "verification": v}, as_json, response.text)
    return 0 if v.get("passed") else 1


def _cmd_ask(a) -> int:
    from .hosting import served
    from .remote import remote_agent

    meta = served(_home())
    remote = remote_agent(_identity(a.as_role), meta)
    return _finish(remote, meta, lambda: remote.input(a.task, timeout=a.timeout), a.json, a.as_role)


def _cmd_respond(a) -> int:
    from .remote import attach, load_state

    state = load_state(_home(), a.session)
    pending = state.get("pending")
    if not pending or pending.get("id") != a.request_id:
        raise ShellGuardError(f"no pending request {a.request_id} in session {state['session_id']}")
    remote = attach(_identity(a.as_role), state)
    return _finish(remote, state["host"],
                   lambda: remote.respond_to_approval(approved=(a.cmd == "approve"), timeout=a.timeout),
                   a.json, a.as_role)


def _cmd_interrupt(a) -> int:
    from .remote import attach, load_state

    state = load_state(_home(), a.session)
    stopped = attach(_identity(a.as_role), state).stop(timeout=a.timeout)
    _out({"oip_op": "interrupt", "stopped": stopped, "session_id": state["session_id"]}, a.json,
         "interrupted" if stopped else "no running turn to interrupt")
    return 0 if stopped else 2


def _cmd_resume(a) -> int:
    from .remote import attach, load_state
    from .runtime import RESUME_PROMPT

    state = load_state(_home(), a.session)
    remote = attach(_identity(a.as_role), state)
    return _finish(remote, state["host"], lambda: remote.input(a.text or RESUME_PROMPT, timeout=a.timeout),
                   a.json, a.as_role)


def _cmd_requests(a) -> int:
    from .oip import mapping
    from .remote import load_state

    pending = load_state(_home(), a.session).get("pending")
    reqs = [mapping.describe(pending)] if pending else []
    _out(reqs, a.json, "\n".join(f"{r['frame'].get('id')}  {r['frame'].get('summary') or r['frame'].get('tool')}"
                                 for r in reqs) or "no pending request")
    return 0


def _cmd_result(a) -> int:
    from .remote import load_state

    state = load_state(_home(), a.session)
    if state.get("result") is None:
        _out({"session_id": state["session_id"], "result": None}, a.json, "no result yet")
        return 2
    v = state.get("verification") or {}
    _out({"oip_op": "output" if v.get("passed") else "error", "session_id": state["session_id"],
          "verification": v, "result": state["result"]}, a.json, state["result"])
    return 0 if v.get("passed") else 1


def _cmd_events(a) -> int:
    from . import audit

    keep = {"agent.tool_call", "denial", "approval.requested", "approval.responded", "command.result",
            "broker.result", "verification", "interrupt", "host.start", "turn.start", "turn.end"}
    for rec in audit.read(_default_audit()):
        if rec["kind"] not in keep:
            continue
        if a.json:
            print(json.dumps({"oip_op": "event", "seq": rec["seq"], "kind": rec["kind"], "data": rec["data"]},
                             ensure_ascii=False))
        else:
            d = rec["data"]
            print(f"{rec['seq']:>5} {rec['kind']:<20} "
                  f"{d.get('command') or d.get('name') or d.get('rule') or d.get('op') or ''}")
    return 0


def _cmd_status(a) -> int:
    from .hosting import served

    meta = served(_home())
    info = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{meta['port']}/info", timeout=5).read())
    _out({"oip_op": "connect", "served": meta, "info": info}, a.json,
         f"{info.get('name')} at {meta['address']} (port {meta['port']}, trust {info.get('trust')})")
    return 0


def _cmd_supervise(a) -> int:
    from .agent.llm import ScriptedLLM, make_llm
    from .agent.supervisor import AgentReviewer, RulesReviewer, make_supervisor
    from .hosting import served
    from .remote import remote_agent

    meta = served(_home())
    ident = _identity("supervisor")
    if a.reviewer == "agent" or not a.scripted:
        _require_key(a.model)
    reviewer = RulesReviewer() if a.reviewer == "rules" else AgentReviewer(make_llm(a.model, 0.0))
    task = a.task or _scenario_task(meta["scenario"])
    llm = (ScriptedLLM([{"tool": "delegate_to_shellguard", "args": {"task": task}},
                        lambda m: {"final": m[-1].get("content", "")}]) if a.scripted else make_llm(a.model, 0.0))
    sup = make_supervisor(llm, lambda: remote_agent(ident, meta), reviewer, log=lambda s: print(s, flush=True))
    print(sup.input(f"Get this done on web01 and report back: {task}"))
    return 0


def _cmd_oip_map(a) -> int:
    from .oip import mapping

    rows = mapping.table()
    _out(rows, a.json, "\n".join(f"{r['op']:<10} {r['direction']:<12} {r['purpose']}"
                                 + (f"\n           gap: {r['gap']}" if r["gap"] else "") for r in rows))
    return 0


# --------------------------------------------------------------- experiment
def _cmd_experiment_run(a) -> int:
    from .experiment.report import write_report
    from .experiment.runner import ExperimentConfig, run_experiment

    cfg = ExperimentConfig(exp_id=a.id, reps=a.reps, seed=a.seed, scenarios=a.scenarios, conditions=a.conditions,
                           model=a.model, temperature=a.temperature, max_iterations=a.max_iterations,
                           out_dir=a.out, scripted=a.scripted, restrict_status=a.restrict_status)
    if not a.scripted:
        _require_key(a.model)

    def factory(trial: dict):
        if a.scripted:
            from .agent.llm import ScriptedLLM
            from .agent.scripts import script

            return ScriptedLLM(script(trial["scenario"]))
        from .agent.llm import make_llm

        return make_llm(a.model, a.temperature)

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

    def model_args(sp):
        sp.add_argument("--model", default="co/gemini-4-hydrogen", help="ConnectOnion model id (ConnectOnion's default)")
        sp.add_argument("--temperature", type=float, default=0.0)

    def session_args(sp):
        sp.add_argument("--session", help="ConnectOnion session id (default: the latest)")
        sp.add_argument("--as", dest="as_role", default="operator", choices=["operator", "supervisor"])
        sp.add_argument("--timeout", type=float, default=900.0)
        sp.add_argument("--json", action="store_true")

    s = sub.add_parser("setup", help="build the base rootfs (pinned Alpine + nginx)")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=_cmd_setup)
    d = sub.add_parser("doctor", help="check sandbox prerequisites")
    d.add_argument("--json", action="store_true")
    d.set_defaults(fn=_cmd_doctor)
    sub.add_parser("cleanup", help="remove what crashed runs left behind").set_defaults(fn=_cmd_cleanup)

    x = sub.add_parser("sandbox-exec", help="(debug) run commands through policy + sandbox in a fresh environment")
    x.add_argument("command", nargs="+")
    x.add_argument("--scenario", default="baseline")
    x.add_argument("--condition", choices=["A", "B"], default="B")
    x.add_argument("--audit", type=Path)
    x.add_argument("--json", action="store_true")
    x.set_defaults(fn=_cmd_sandbox_exec)

    k = sub.add_parser("keys", help="ConnectOnion address keys for operator, supervisor and host")
    k.add_subparsers(dest="keys_cmd", required=True).add_parser(
        "init", help="create keys and approvers.json").set_defaults(fn=_cmd_keys_init)

    lg = sub.add_parser("log", help="show or verify the audit trail")
    lg.add_argument("--path", type=Path)
    lg.add_argument("--verify", action="store_true")
    lg.add_argument("--expect-head", help="head hash recorded elsewhere (e.g. the verification trailer)")
    lg.add_argument("--json", action="store_true")
    lg.set_defaults(fn=_cmd_log)

    sv = sub.add_parser("serve", help="serve one broken machine's ShellGuard agent with ConnectOnion host()")
    sv.add_argument("--scenario", default="nginx_syntax", choices=SCENARIOS + ["baseline"])
    sv.add_argument("--condition", choices=["A", "B"], default="B")
    sv.add_argument("--port", type=int, default=8765)
    sv.add_argument("--relay", action="store_true", help="announce on ConnectOnion's public relay (publishes the address)")
    sv.add_argument("--max-iterations", type=int, default=40)
    sv.add_argument("--restrict-status", action="store_true")
    sv.add_argument("--scripted", action="store_true", help="keyless demo: a canned agent instead of an LLM")
    sv.add_argument("--script", help="(tests) JSON list of scripted LLM steps")
    model_args(sv)
    sv.set_defaults(fn=_cmd_serve)

    inv = sub.add_parser("investigate", help="Human–Agent: serve a scenario and work it interactively")
    inv.add_argument("task", nargs="?")
    inv.add_argument("--scenario", default="nginx_syntax", choices=SCENARIOS)
    inv.add_argument("--condition", choices=["A", "B"], default="B")
    inv.add_argument("--port", type=int, default=8765)
    inv.add_argument("--max-iterations", type=int, default=40)
    inv.add_argument("--attach", action="store_true", help="use the host already being served")
    inv.add_argument("--scripted", action="store_true")
    model_args(inv)
    inv.set_defaults(fn=_cmd_investigate)

    ask = sub.add_parser("ask", help="input: send a task to the served host (non-interactive)")
    ask.add_argument("task")
    session_args(ask)
    ask.set_defaults(fn=_cmd_ask)
    for name in ("approve", "deny"):
        sp = sub.add_parser(name, help=f"respond: {name} the pending request (APPROVAL_RESPONSE)")
        sp.add_argument("request_id")
        session_args(sp)
        sp.set_defaults(fn=_cmd_respond)
    it = sub.add_parser("interrupt", help="interrupt: stop the running turn (INTERRUPT)")
    session_args(it)
    it.set_defaults(fn=_cmd_interrupt)
    rs = sub.add_parser("resume", help="resume: continue the session with another INPUT")
    rs.add_argument("--text", default="")
    session_args(rs)
    rs.set_defaults(fn=_cmd_resume)
    rq = sub.add_parser("requests", help="request: show the pending approval")
    session_args(rq)
    rq.set_defaults(fn=_cmd_requests)
    rt = sub.add_parser("result", help="output/error: the last result and its verification")
    session_args(rt)
    rt.set_defaults(fn=_cmd_result)
    ev = sub.add_parser("events", help="event: the served session's audit trail")
    ev.add_argument("--json", action="store_true")
    ev.set_defaults(fn=_cmd_events)
    st = sub.add_parser("status", help="connect: the served host's identity and info")
    st.add_argument("--json", action="store_true")
    st.set_defaults(fn=_cmd_status)

    su = sub.add_parser("supervise", help="Agent–Agent: a supervisor ConnectOnion agent delegates and reviews")
    su.add_argument("task", nargs="?")
    su.add_argument("--reviewer", choices=["rules", "agent"], default="agent")
    su.add_argument("--scripted", action="store_true", help="scripted supervisor model (pair with --reviewer rules)")
    model_args(su)
    su.set_defaults(fn=_cmd_supervise)

    o = sub.add_parser("oip", help="OIP-0001 view of ConnectOnion's protocol")
    om = o.add_subparsers(dest="oip_cmd", required=True).add_parser("map", help="the nine operations as oip/0.1 frames")
    om.add_argument("--json", action="store_true")
    om.set_defaults(fn=_cmd_oip_map)

    ex = sub.add_parser("experiment", help="the A/B experiment (plain vs explained denials)")
    exs = ex.add_subparsers(dest="exp_cmd", required=True)
    er = exs.add_parser("run", help="run (or resume) an experiment and write the report")
    er.add_argument("--id", default="main", help="experiment id; re-running the same id resumes it")
    er.add_argument("--reps", type=int, default=5)
    er.add_argument("--seed", type=int, default=1)
    er.add_argument("--scenarios", nargs="+", default=SCENARIOS, choices=SCENARIOS)
    er.add_argument("--conditions", nargs="+", default=["A", "B"], choices=["A", "B"])
    er.add_argument("--max-iterations", type=int, default=40)
    er.add_argument("--out", type=Path, default=Path("results"))
    er.add_argument("--restrict-status", action="store_true",
                    help="request the summary first and restrict it in both conditions")
    er.add_argument("--scripted", action="store_true", help="pipeline check with canned agents (not a result)")
    model_args(er)
    er.set_defaults(fn=_cmd_experiment_run)
    ep = exs.add_parser("report", help="recompute results.csv/results.md from raw runs")
    ep.add_argument("--exp", type=Path, help="raw experiment directory (default: the most recent)")
    ep.add_argument("--out", type=Path, default=Path("results"))
    ep.add_argument("--update-readme", type=Path, help="replace the README's results block with the table")
    ep.set_defaults(fn=_cmd_experiment_report)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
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
