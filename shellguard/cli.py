"""`shellguard` command line.

Staged workspace (v0.2):

    shellguard exec [-C DIR] [--ro PATH] [--path DIR] [--env K=V] [--timeout S] -- COMMAND...
    shellguard diff [-C DIR]                  review the staged change set (prints its digest)
    shellguard apply DIGEST [-C DIR]          apply exactly that reviewed change set to the workspace
    shellguard discard [-C DIR]               drop the staged changes
    shellguard log [SESSION] [--verify]       the session journal
    shellguard doctor [--fix]                 prerequisites (and clean up after crashed runs)

Legacy v0.1 nginx demo (replaced in the next phases):

ShellGuard is served with ConnectOnion's ``host()`` and reached with
``connectonion.connect()``. A served session can also be driven one step at a
time (``--json`` labels each result with its kind):

    shellguard status            the served host's identity and info
    shellguard ask "<task>"      send a task
    shellguard events            the session's audit trail (host side)
    shellguard requests          the pending approval request
    shellguard approve | deny    answer it
    shellguard interrupt         stop the running turn
    shellguard resume            continue the session
    shellguard result            the last output and its verification

``shellguard investigate`` does it interactively (Human–Agent);
``shellguard supervise`` runs the Agent–Agent flow.

Exit codes: 0 ok · 1 not resolved / denied · 2 protocol or host error ·
3 setup or sandbox error · 4 integrity check failed · 10 waiting for approval.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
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
                              "provider's key)")


def _llm(a):
    if getattr(a, "script", None):
        from .agent.llm import ScriptedLLM

        return ScriptedLLM(json.loads(Path(a.script).read_text())), "scripted"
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

    if a.fix:
        from .sandbox.env import cleanup_stale

        for item in cleanup_stale():
            print(f"removed {item}")
    results = prereq.run_all()
    ok = all(r["ok"] for r in results)
    suggestions = prereq.toolchain_suggestions()
    if a.json:
        print(json.dumps({"ok": ok, "checks": results, "toolchain_suggestions": suggestions}, indent=2))
    else:
        for r in results:
            print(f"[{'ok  ' if r['ok'] else 'FAIL'}] {r['check']}: {r['detail']}")
            if not r["ok"] and r.get("fix"):
                print(f"       fix: {r['fix']}")
        try:
            from .profile import load
            p = load()
            print(f"\nSession budget: memory {_size(p.memory_bytes())} (memory = {p.memory!r}), {p.tasks} tasks, "
                  f"{p.timeout:.0f}s per command; change it under [limits] in {_config_file()}")
        except ShellGuardError as e:
            print(f"\nSession budget: invalid configuration: {e}")
            ok = False
        if suggestions:
            print("\nThese PATH entries are not visible inside the sandbox. To use them, add to "
                  f"{_config_file()}:\n\n[sandbox]\nro = {json.dumps(suggestions['ro'])}\n"
                  f"path = {json.dumps(suggestions['path'])}")
    return 0 if ok else 3


def _size(n: int) -> str:
    return f"{n / 1024**3:.1f} GiB" if n >= 1024**3 else f"{n / 1024**2:.0f} MiB"


def _config_file() -> Path:
    from .config import config_file

    return config_file()


def _cmd_cleanup(a) -> int:
    from .sandbox.env import cleanup_stale

    for item in cleanup_stale():
        print(f"removed {item}")
    return 0


# ------------------------------------------------------------ staged workspace
def _workspace(a) -> Path:
    return Path(a.C or os.getcwd()).resolve()


def _profile(a):
    from .profile import load

    return load(ro=a.ro, path=a.path, env=a.env, timeout=a.timeout, memory=a.memory)


def _summary(ch: list[tuple[str, str]]) -> str:
    if not ch:
        return "no staged changes"
    shown = "\n".join(f"  {code} {path}" for code, path in ch[:20])
    more = f"\n  ... and {len(ch) - 20} more" if len(ch) > 20 else ""
    return f"{len(ch)} staged change(s), not applied:\n{shown}{more}\nreview with `shellguard diff`"


def _cmd_exec(a) -> int:
    from .session import Session

    if not a.command:
        raise ShellGuardError("usage: shellguard exec [options] -- COMMAND...")
    argv = a.command[1:] if a.command[0] == "--" else a.command
    command = argv[0] if len(argv) == 1 else " ".join(shlex.quote(x) for x in argv)
    profile = _profile(a)
    session, ws, warnings = Session.open(_workspace(a))
    for w in warnings:
        print(f"shellguard: note: {w} looks like a secret and is readable inside the sandbox", file=sys.stderr)
    out = session.exec(command, profile)
    r = out.result
    sys.stdout.write(r.stdout)
    if r.stdout_truncated:
        sys.stdout.write("\n[stdout truncated]\n")
    sys.stdout.flush()
    sys.stderr.write(r.stderr)
    if r.timed_out:
        sys.stderr.write(f"\nshellguard: stopped after {profile.timeout:.0f}s (--timeout)\n")
    if r.report.get("oom_kills"):
        sys.stderr.write(f"\nshellguard: the sandbox's memory limit ({_size(profile.memory_bytes())}, "
                         f"memory = {profile.memory!r}) killed {r.report['oom_kills']} process(es); raise it with "
                         f"--memory or [limits] memory in {_config_file()}\n")
    if a.json:
        print(json.dumps({"session": session.id, "exit_code": r.exit_code, "timed_out": r.timed_out,
                          "staged": [list(c) for c in out.changes]}), file=sys.stderr)
    elif out.capture_error:
        print(f"\nshellguard: changes are staged but cannot be summarised: {out.capture_error}", file=sys.stderr)
    else:
        print(f"\nshellguard: {_summary(out.changes)}", file=sys.stderr)
    return 124 if r.timed_out else (r.exit_code if r.exit_code >= 0 else 128 - r.exit_code)


def _cmd_diff(a) -> int:
    from .session import Session

    s = Session.get(_workspace(a), None)
    b, text = s.review()
    if a.json:
        print(json.dumps({"session": s.id, "digest": b.digest, "ops": b.manifest["ops"], "dropped": b.dropped},
                         indent=2))
        return 0
    if not b.manifest["ops"]:
        print("no staged changes")
        return 0
    sys.stdout.write(text)
    for d in b.dropped:
        print(f"(not included: {d} is a socket, FIFO or device)")
    print(f"\nchange set {b.digest}\napply exactly this with: shellguard apply {b.digest[:16]}")
    return 0


def _cmd_apply(a) -> int:
    from .session import Session

    s = Session.get(_workspace(a), None)
    r = s.apply(a.digest)
    print(f"applied change set {r['digest'][:16]} ({r['ops']} change(s)) to {s.workspace}")
    return 0


def _cmd_discard(a) -> int:
    from .session import Session

    s = Session.get(_workspace(a), None)
    s.discard()
    print(f"discarded the staged changes of session {s.id}")
    return 0


def _cmd_log(a) -> int:
    from . import audit
    from .session import Session

    if a.path:                                   # any journal file (e.g. a legacy v0.1 run)
        return _show_journal(a.path, a, verify=lambda: audit.verify(a.path, expect_head=a.expect_head))
    ws = _workspace(a)
    if not a.session and not a.verify and Session.current(ws) is None:
        sessions = Session.all_for(ws)
        if not sessions:
            print(f"no sessions for {ws}")
        for s in sessions:
            print(f"{s.id}  {s.state:<9}  {time.strftime('%Y-%m-%d %H:%M', time.localtime(s.meta['created']))}")
        return 0
    if a.session:
        s = Session.get(ws, a.session)
    else:
        s = Session.current(ws) or (Session.all_for(ws) or [None])[-1]
        if s is None:
            raise ShellGuardError(f"no sessions for {ws}")
    return _show_journal(s.journal.path, a, verify=s.verify)


def _show_journal(path: Path, a, verify) -> int:
    from . import audit

    if a.verify:
        ok, problems = verify()
        _out({"ok": ok, "path": str(path), "problems": problems}, a.json,
             "journal OK: " + str(path) if ok else "journal FAILED:\n  " + "\n  ".join(problems))
        return 0 if ok else 4
    for rec in audit.read(path):
        if a.json:
            print(json.dumps(rec, ensure_ascii=False))
            continue
        d = rec["data"]
        when = time.strftime("%H:%M:%S", time.localtime(rec["ts"]))
        summary = (d.get("command") or (d.get("digest") or "")[:16] or d.get("workspace") or d.get("op")
                   or d.get("name") or d.get("rule") or d.get("status") or "")
        if rec["kind"] == "exec":
            summary += f"  -> exit {d['exit_code']}, {d.get('staged_count', 0)} staged"
        print(f"{rec['seq']:>4} {when} {rec['actor']:<16} {rec['kind']:<22} {summary}")
    return 0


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


# ------------------------------------------------------------ ConnectOnion
def _cmd_serve(a) -> int:
    from .hosting import serve
    from .runtime import WorkbenchConfig

    llm, label = _llm(a)
    if a.relay:
        print("serving through ConnectOnion's public relay: this announces the host's address", file=sys.stderr)
    serve(WorkbenchConfig(scenario=a.scenario, max_iterations=a.max_iterations, model_label=label), llm,
          port=a.port, relay=a.relay)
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
    argv = [sys.executable, "-m", "shellguard.cli", "serve", "--scenario", a.scenario,
            "--port", str(a.port), "--max-iterations", str(a.max_iterations), "--model", a.model,
            "--temperature", str(a.temperature)]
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

    _require_key(a.model)
    proc = None if a.attach else _spawn_serve(a)
    try:
        meta = served(_home())
        remote = remote_agent(_identity("operator"), meta)
        print(f"ShellGuard host {meta['address'][:12]}… (ConnectOnion, {'relay' if meta['relay'] else 'local'}) · "
              f"scenario {meta['scenario']}")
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


def _describe(kind: str, frame: dict) -> dict:
    return {"kind": kind, "frame": frame}


def _finish(remote, meta, call, as_json: bool, role: str) -> int:
    """Run one ConnectOnion call; record the session; report output, pending request or error."""
    from connectonion.network.connect import ApprovalPendingError

    from .remote import parse_verification, save_state

    try:
        response = call()
    except ApprovalPendingError as e:
        req = e.request
        save_state(_home(), meta, remote, pending=req, role=role)
        _out(_describe("request", req), as_json,
             f"waiting for approval {req.get('id')}: {req.get('summary') or req.get('tool')}\n"
             f"  answer with: shellguard approve {req.get('id')}  |  shellguard deny {req.get('id')}")
        return EXIT_PENDING
    except (ConnectionError, TimeoutError, RuntimeError, OSError) as e:
        _out({"kind": "error", "message": f"{type(e).__name__}: {e}"}, as_json, f"error: {e}")
        return 2
    state = save_state(_home(), meta, remote, result=response.text, done=response.done, role=role)
    v = parse_verification(response.text) or {}
    frame = {"type": "OUTPUT", "result": response.text, "session_id": state["session_id"]}
    _out({**_describe("output", frame), "verification": v}, as_json, response.text)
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
    _out({"kind": "interrupt", "stopped": stopped, "session_id": state["session_id"]}, a.json,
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
    from .remote import load_state

    pending = load_state(_home(), a.session).get("pending")
    reqs = [_describe("request", pending)] if pending else []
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
    _out({"kind": "output" if v.get("passed") else "error", "session_id": state["session_id"],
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
            print(json.dumps({"kind": "event", "seq": rec["seq"], "event": rec["kind"], "data": rec["data"]},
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
    _out({"kind": "status", "served": meta, "info": info}, a.json,
         f"{info.get('name')} at {meta['address']} (port {meta['port']}, trust {info.get('trust')})")
    return 0


def _cmd_supervise(a) -> int:
    from .agent.llm import make_llm
    from .agent.supervisor import AgentReviewer, RulesReviewer, make_supervisor
    from .hosting import served
    from .remote import remote_agent

    meta = served(_home())
    ident = _identity("supervisor")
    _require_key(a.model)
    reviewer = RulesReviewer() if a.reviewer == "rules" else AgentReviewer(make_llm(a.model, 0.0))
    task = a.task or _scenario_task(meta["scenario"])
    sup = make_supervisor(make_llm(a.model, 0.0), lambda: remote_agent(ident, meta), reviewer, log=lambda s: print(s, flush=True))
    print(sup.input(f"Get this done on web01 and report back: {task}"))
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
    d.add_argument("--fix", action="store_true", help="also clean up what crashed runs left behind")
    d.add_argument("--json", action="store_true")
    d.set_defaults(fn=_cmd_doctor)
    sub.add_parser("cleanup", help="(legacy) remove what crashed runs left behind").set_defaults(fn=_cmd_cleanup)

    def ws_arg(sp):
        sp.add_argument("-C", metavar="DIR", help="the Git workspace (default: the current directory)")

    x = sub.add_parser("exec", help="run a command in the staged sandbox; changes stay staged")
    ws_arg(x)
    x.add_argument("--ro", action="append", default=[], metavar="PATH", help="share PATH read-only (e.g. a toolchain)")
    x.add_argument("--path", action="append", default=[], metavar="DIR", help="prepend DIR to PATH inside")
    x.add_argument("--env", action="append", default=[], metavar="NAME=VALUE", help="set a variable inside")
    x.add_argument("--timeout", type=float, help="seconds before the command is stopped (default 600)")
    x.add_argument("--memory", help='memory budget for the session: "50%%" of RAM (default) or e.g. "6G"')
    x.add_argument("--json", action="store_true", help="a JSON summary on stderr")
    x.add_argument("command", nargs=argparse.REMAINDER)
    x.set_defaults(fn=_cmd_exec)
    df = sub.add_parser("diff", help="review the staged change set and print its digest")
    ws_arg(df)
    df.add_argument("--json", action="store_true")
    df.set_defaults(fn=_cmd_diff)
    ap = sub.add_parser("apply", help="apply exactly the reviewed change set DIGEST to the workspace")
    ws_arg(ap)
    ap.add_argument("digest", help="the change set digest printed by `shellguard diff` (at least 12 characters)")
    ap.set_defaults(fn=_cmd_apply)
    dc = sub.add_parser("discard", help="drop the staged changes and close the session")
    ws_arg(dc)
    dc.set_defaults(fn=_cmd_discard)

    k = sub.add_parser("keys", help="ConnectOnion address keys for operator, supervisor and host")
    k.add_subparsers(dest="keys_cmd", required=True).add_parser(
        "init", help="create keys and approvers.json").set_defaults(fn=_cmd_keys_init)

    lg = sub.add_parser("log", help="list sessions, or show or verify a session's journal")
    ws_arg(lg)
    lg.add_argument("session", nargs="?", help="session id (or a unique prefix)")
    lg.add_argument("--path", type=Path, help="show or verify a journal file directly (e.g. a legacy run)")
    lg.add_argument("--verify", action="store_true", help="check the hash chain and the stored change sets")
    lg.add_argument("--expect-head", help="with --path: a head hash recorded elsewhere")
    lg.add_argument("--json", action="store_true")
    lg.set_defaults(fn=_cmd_log)

    sv = sub.add_parser("serve", help="serve one broken machine's ShellGuard agent with ConnectOnion host()")
    sv.add_argument("--scenario", default="nginx_syntax", choices=SCENARIOS + ["baseline"])
    sv.add_argument("--port", type=int, default=8765)
    sv.add_argument("--relay", action="store_true", help="announce on ConnectOnion's public relay (publishes the address)")
    sv.add_argument("--max-iterations", type=int, default=40)
    # Test hook (scripted model for the hosted tests); goes away with the CLI rewrite.
    sv.add_argument("--script", help=argparse.SUPPRESS)
    model_args(sv)
    sv.set_defaults(fn=_cmd_serve)

    inv = sub.add_parser("investigate", help="Human–Agent: serve a scenario and work it interactively")
    inv.add_argument("task", nargs="?")
    inv.add_argument("--scenario", default="nginx_syntax", choices=SCENARIOS)
    inv.add_argument("--port", type=int, default=8765)
    inv.add_argument("--max-iterations", type=int, default=40)
    inv.add_argument("--attach", action="store_true", help="use the host already being served")
    model_args(inv)
    inv.set_defaults(fn=_cmd_investigate)

    ask = sub.add_parser("ask", help="send a task to the served host (non-interactive)")
    ask.add_argument("task")
    session_args(ask)
    ask.set_defaults(fn=_cmd_ask)
    for name in ("approve", "deny"):
        sp = sub.add_parser(name, help=f"{name} the pending request")
        sp.add_argument("request_id")
        session_args(sp)
        sp.set_defaults(fn=_cmd_respond)
    it = sub.add_parser("interrupt", help="stop the running turn")
    session_args(it)
    it.set_defaults(fn=_cmd_interrupt)
    rs = sub.add_parser("resume", help="continue the session")
    rs.add_argument("--text", default="")
    session_args(rs)
    rs.set_defaults(fn=_cmd_resume)
    rq = sub.add_parser("requests", help="show the pending approval request")
    session_args(rq)
    rq.set_defaults(fn=_cmd_requests)
    rt = sub.add_parser("result", help="the last result and its verification")
    session_args(rt)
    rt.set_defaults(fn=_cmd_result)
    ev = sub.add_parser("events", help="the served session's audit trail")
    ev.add_argument("--json", action="store_true")
    ev.set_defaults(fn=_cmd_events)
    st = sub.add_parser("status", help="the served host's identity and info")
    st.add_argument("--json", action="store_true")
    st.set_defaults(fn=_cmd_status)

    su = sub.add_parser("supervise", help="Agent–Agent: a supervisor ConnectOnion agent delegates and reviews")
    su.add_argument("task", nargs="?")
    su.add_argument("--reviewer", choices=["rules", "agent"], default="agent")
    model_args(su)
    su.set_defaults(fn=_cmd_supervise)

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
