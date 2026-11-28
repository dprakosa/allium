"""`allium` command line.

    allium run [-C DIR] [--model M] [--net HOST] TASK     the worker agent does TASK; changes stay staged
    allium serve [-C DIR] [--port N] [--relay]           remote ConnectOnion participants drive the worker
    allium exec [-C DIR] [--net HOST] [--ro PATH] [--path DIR] [--env K=V] [--timeout S] [--memory M] -- CMD...
    allium diff [-C DIR]                  review the staged change set (prints its digest)
    allium apply DIGEST [-C DIR]          apply exactly that reviewed change set to the workspace
    allium discard [-C DIR]               drop the staged changes
    allium log [SESSION] [--verify]       list sessions, or show or verify a session's journal
    allium doctor [--fix]                 prerequisites (and clean up after crashed runs)

Exit codes: a command's own exit code for `exec` (124 if stopped by the timeout); otherwise 0 ok, 3 refused or
unavailable, 4 journal verification failed.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
import time
from pathlib import Path

from .errors import AlliumError, SandboxUnavailable


def _out(obj, as_json: bool, text: str = "") -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False) if as_json else text)


def _cmd_doctor(a) -> int:
    from .sandbox import prereq

    if a.fix:
        from .sandbox.base import cleanup_stale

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
        except AlliumError as e:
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


# ------------------------------------------------------------ staged workspace
def _workspace(a) -> Path:
    return Path(a.C or os.getcwd()).resolve()


def _profile(a):
    from .profile import load

    return load(ro=a.ro, path=a.path, env=a.env, timeout=a.timeout, memory=a.memory)


def _summary(ch: list[tuple[str, str]]) -> str:
    if not ch:
        return "no staged changes"
    from .text import visible
    shown = "\n".join(f"  {code} {visible(path)}" for code, path in ch[:20])
    more = f"\n  ... and {len(ch) - 20} more" if len(ch) > 20 else ""
    return f"{len(ch)} staged change(s), not applied:\n{shown}{more}\nreview with `allium diff`"


def _cmd_exec(a) -> int:
    from .session import Session

    if not a.command:
        raise AlliumError("usage: allium exec [options] -- COMMAND...")
    argv = a.command[1:] if a.command[0] == "--" else a.command
    command = argv[0] if len(argv) == 1 else " ".join(shlex.quote(x) for x in argv)
    profile = _profile(a)
    session, ws, warnings = Session.open(_workspace(a))
    for w in warnings:
        print(f"allium: note: {w} looks like a secret and is readable inside the sandbox", file=sys.stderr)
    out = session.exec(command, profile, net=a.net)
    r = out.result
    sys.stdout.write(r.stdout)
    if r.stdout_truncated:
        sys.stdout.write("\n[stdout truncated]\n")
    sys.stdout.flush()
    sys.stderr.write(r.stderr)
    if r.timed_out:
        sys.stderr.write(f"\nallium: stopped after {profile.timeout:.0f}s (--timeout)\n")
    for refusal in out.net_refusals or []:
        sys.stderr.write(f"\nallium: network refused: {refusal} (allow a host for one command with --net HOST)\n")
    if r.report.get("oom_kills"):
        sys.stderr.write(f"\nallium: the sandbox's memory limit ({_size(profile.memory_bytes())}, "
                         f"memory = {profile.memory!r}) killed {r.report['oom_kills']} process(es); raise it with "
                         f"--memory or [limits] memory in {_config_file()}\n")
    if a.json:
        print(json.dumps({"session": session.id, "exit_code": r.exit_code, "timed_out": r.timed_out,
                          "staged": [list(c) for c in out.changes]}), file=sys.stderr)
    elif out.capture_error:
        print(f"\nallium: changes are staged but cannot be summarised: {out.capture_error}", file=sys.stderr)
    else:
        print(f"\nallium: {_summary(out.changes)}", file=sys.stderr)
    return 124 if r.timed_out else (r.exit_code if r.exit_code >= 0 else 128 - r.exit_code)


def _caps_text(caps: list[str]) -> str:
    return ", ".join(c.removeprefix("net:") + ("" if ":" in c.removeprefix("net:") else " (HTTPS/HTTP)")
                     for c in caps)


def _terminal_approver(tty: bool):
    from .text import sanitize

    def approve(event: dict) -> dict:
        if not tty:
            return {"approved": False, "feedback": "no operator at a terminal to approve it"}
        print("\n" + "-" * 72, file=sys.stderr)
        print(f"The agent asks for network access, for one command:\n  {_caps_text(event['capabilities'])}",
              file=sys.stderr)
        command = sanitize(event["command"]).replace("\n", " ⏎ ")[:500]
        print(f"Command (context only; what it does depends on the workspace):\n  {command}", file=sys.stderr)
        if event.get("reason"):
            print(f"The agent's reason (unverified): {sanitize(event['reason'])[:500]!r}", file=sys.stderr)
        print("Anything sent there can include workspace contents.", file=sys.stderr)
        answer = input("Allow? [o]nce / [s]ession / [N]o: ").strip().lower()
        if answer in ("o", "once", "s", "session", "y", "yes"):
            return {"approved": True, "scope": "session" if answer.startswith("s") else "once", "feedback": ""}
        return {"approved": False, "feedback": input("Reason (optional, shown to the agent): ").strip() or "declined"}
    return approve


def _render(e: dict) -> None:
    from .text import sanitize

    if e.get("type") == "tool_call":
        args = e.get("args") or {}
        shown = args.get("command") or args.get("path") or ""
        net = f"  [network: {', '.join(args['network'])}]" if args.get("network") else ""
        print(f"→ {e.get('name')} {sanitize(str(shown))[:200]}{net}", file=sys.stderr, flush=True)
    elif e.get("type") == "tool_result":
        lines = sanitize(str(e.get("result") or "")).strip().splitlines()
        print("  " + " | ".join(lines[:3])[:200], file=sys.stderr, flush=True)


def _cmd_run(a) -> int:
    from .agent import make_llm
    from .run import RunUI, execute
    from .text import sanitize

    task = " ".join(a.task).strip() or (input("Task: ").strip() if sys.stdin.isatty() else "")
    if not task:
        raise AlliumError("usage: allium run TASK")
    profile = _profile(a)
    llm = make_llm(a.model)
    tty = sys.stdin.isatty()

    def resume() -> str | None:
        if not tty:
            return None
        g = input("\ninterrupted. Guidance to continue with (empty line to stop): ").strip()
        return g or None

    ui = RunUI(approve=_terminal_approver(tty), event=_render, resume=resume,
               note=lambda text: print(f"allium: note: {text}", file=sys.stderr))
    r = execute(_workspace(a), task, llm, profile, ui, net=a.net, model_label=a.model)
    print("\n" + sanitize(r.summary).strip())
    if r.error:
        print(f"\nallium: the agent stopped with an error: {r.error}", file=sys.stderr)
    if r.capture_error:
        print(f"\nallium: changes are staged but cannot be summarised: {r.capture_error}", file=sys.stderr)
        return 1
    print(f"\nallium: {_summary(r.changes)}", file=sys.stderr)
    if r.changes and tty:
        return _review_and_apply(r.session)
    return 1 if r.error else 0


def _cmd_serve(a) -> int:
    from .agent import make_llm
    from .hosting import serve
    from .profile import load_participants

    participants = load_participants()
    profile = _profile(a)
    llm = make_llm(a.model)

    def ready(info: dict) -> None:
        print(f"Allium host {info['address']} on port {info['port']} (session {info['session']})", file=sys.stderr)
        for p in participants:
            grants = ", ".join(p.may_grant) or "nothing"
            print(f"  participant {p.name or p.id}: {p.id.removeprefix('co:')[:18]}…  may grant: {grants}"
                  f"{'' if 'apply' in p.may_grant else '  (cannot apply)'}", file=sys.stderr)
        for w in info["warnings"]:
            print(f"allium: note: {w} looks like a secret and is readable inside the sandbox", file=sys.stderr)
        print("Ctrl-C stops serving; staged changes are then yours to review.", file=sys.stderr)

    session = serve(_workspace(a), llm, profile, participants, port=a.port, relay=a.relay, on_ready=ready)
    if session.state != "open":
        print(f"allium: session {session.id} is {session.state}", file=sys.stderr)
        return 0
    try:
        b, _ = session.review()
    except AlliumError as e:
        print(f"allium: the staged changes cannot be captured: {e}", file=sys.stderr)
        return 1
    if not b.manifest["ops"]:
        print("allium: no staged changes", file=sys.stderr)
        return 0
    print(f"allium: {len(b.manifest['ops'])} staged change(s), change set {b.digest[:16]}", file=sys.stderr)
    return _review_and_apply(session) if sys.stdin.isatty() else 0


def _review_and_apply(session) -> int:
    while True:
        choice = input("[d]iff  [a]pply  [k]eep staged  [x] discard? ").strip().lower()[:1]
        if choice == "d":
            b, text = session.review()
            sys.stdout.write(text)
            print(f"\nchange set {b.digest}")
        elif choice == "a":
            b, text = session.review()
            sys.stdout.write(text)
            if input(f"\nApply change set {b.digest[:16]} to {session.workspace}? [y/N] ").strip().lower() == "y":
                r = session.apply(b.digest)
                print(f"applied change set {r['digest'][:16]} ({r['ops']} change(s))")
                return 0
        elif choice == "x":
            session.discard()
            print("discarded")
            return 0
        elif choice in ("k", ""):
            print("kept staged: review later with `allium diff`, then `allium apply DIGEST`")
            return 0


def _cmd_diff(a) -> int:
    from . import bundle
    from .session import Session

    s = Session.get(_workspace(a), None)
    b, text = s.review()
    if a.json:
        print(json.dumps({"session": s.id, "digest": b.digest, "ops": b.manifest["ops"], "dropped": b.dropped},
                         indent=2))
        return 0
    from .text import visible
    for d in b.dropped:
        print(f"(not included: {visible(d)}: {bundle.drop_reason(d)})")
    if not b.manifest["ops"]:
        print("no staged changes")
        return 0
    sys.stdout.write(text)
    print(f"\nchange set {b.digest}\napply exactly this with: allium apply {b.digest[:16]}")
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
    from .session import Session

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
            raise AlliumError(f"no sessions for {ws}")
    return _show_journal(s.journal.path, a, verify=lambda: s.verify(expect_head=a.expect_head))


def _show_journal(path: Path, a, verify) -> int:
    from . import audit

    if a.verify:
        ok, problems = verify()
        _out({"ok": ok, "path": str(path), "problems": problems}, a.json,
             "journal OK: " + str(path) if ok else "journal FAILED:\n  " + "\n  ".join(problems))
        return 0 if ok else 4
    for rec in audit.read(path):
        if a.json:
            print(json.dumps(rec))           # ASCII escapes: records hold agent and sandbox text
            continue
        d = rec["data"]
        when = time.strftime("%H:%M:%S", time.localtime(rec["ts"]))
        summary = (d.get("command") or (d.get("digest") or "")[:16] or d.get("workspace") or d.get("task")
                   or " ".join(d.get("capabilities") or d.get("granted") or [])
                   or (f"{d['host']}:{d['port']}" if "host" in d else "") or d.get("name") or d.get("status") or "")
        if rec["kind"] == "capability.decided":
            summary = (f"{'granted' if d['approved'] else 'refused'} by {d['approver']}"
                       + (f" ({d['scope']})" if d["approved"] else f": {d['reason']}"))
        elif rec["kind"] == "net.refused":
            summary += f"  {d['reason']}"
        if rec["kind"] == "exec":
            summary += f"  -> exit {d['exit_code']}, {d.get('staged_count', 0)} staged"
        from .text import visible
        summary = visible(" ".join(str(summary).split()))
        print(f"{rec['seq']:>4} {when} {rec['actor']:<16} {rec['kind']:<22} {summary[:160]}")
    return 0


# ------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="allium", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    def ws_arg(sp):
        sp.add_argument("-C", metavar="DIR", help="the Git workspace (default: the current directory)")

    rn = sub.add_parser("run", help="the worker agent does TASK in the staged sandbox; changes stay staged")
    ws_arg(rn)
    rn.add_argument("task", nargs="*", help="what to do, e.g. \"make the failing tests pass\"")
    rn.add_argument("--model", default="co/gemini-4-hydrogen", help="ConnectOnion model id")
    rn.add_argument("--net", action="append", default=[], metavar="HOST",
                    help="allow outbound HTTP/HTTPS to HOST for the whole run, without asking")
    for flag, kw in (("--ro", dict(action="append", default=[], metavar="PATH")),
                     ("--path", dict(action="append", default=[], metavar="DIR")),
                     ("--env", dict(action="append", default=[], metavar="NAME=VALUE")),
                     ("--timeout", dict(type=float)), ("--memory", dict())):
        rn.add_argument(flag, **kw)
    rn.set_defaults(fn=_cmd_run)

    sv = sub.add_parser("serve", help="serve the worker to remote ConnectOnion participants")
    ws_arg(sv)
    sv.add_argument("--port", type=int, default=8765)
    sv.add_argument("--relay", action="store_true", help="announce on ConnectOnion's public relay (publishes the address)")
    sv.add_argument("--model", default="co/gemini-4-hydrogen", help="ConnectOnion model id for the worker")
    for flag, kw in (("--ro", dict(action="append", default=[], metavar="PATH")),
                     ("--path", dict(action="append", default=[], metavar="DIR")),
                     ("--env", dict(action="append", default=[], metavar="NAME=VALUE")),
                     ("--timeout", dict(type=float)), ("--memory", dict())):
        sv.add_argument(flag, **kw)
    sv.set_defaults(fn=_cmd_serve)

    x = sub.add_parser("exec", help="run a command in the staged sandbox; changes stay staged")
    ws_arg(x)
    x.add_argument("--ro", action="append", default=[], metavar="PATH", help="share PATH read-only (e.g. a toolchain)")
    x.add_argument("--path", action="append", default=[], metavar="DIR", help="prepend DIR to PATH inside")
    x.add_argument("--env", action="append", default=[], metavar="NAME=VALUE", help="set a variable inside")
    x.add_argument("--timeout", type=float, help="seconds before the command is stopped (default 600)")
    x.add_argument("--memory", help='memory budget for the session: "50%%" of RAM (default) or e.g. "6G"')
    x.add_argument("--net", action="append", default=[], metavar="HOST",
                   help="allow outbound HTTP/HTTPS to HOST for this command (e.g. pypi.org)")
    x.add_argument("--json", action="store_true", help="a JSON summary on stderr")
    x.add_argument("command", nargs=argparse.REMAINDER)
    x.set_defaults(fn=_cmd_exec)
    df = sub.add_parser("diff", help="review the staged change set and print its digest")
    ws_arg(df)
    df.add_argument("--json", action="store_true")
    df.set_defaults(fn=_cmd_diff)
    ap = sub.add_parser("apply", help="apply exactly the reviewed change set DIGEST to the workspace")
    ws_arg(ap)
    ap.add_argument("digest", help="the change set digest printed by `allium diff` (at least 12 characters)")
    ap.set_defaults(fn=_cmd_apply)
    dc = sub.add_parser("discard", help="drop the staged changes and close the session")
    ws_arg(dc)
    dc.set_defaults(fn=_cmd_discard)
    lg = sub.add_parser("log", help="list sessions, or show or verify a session's journal")
    ws_arg(lg)
    lg.add_argument("session", nargs="?", help="session id (or a unique prefix)")
    lg.add_argument("--verify", action="store_true", help="check the hash chain and the stored change sets")
    lg.add_argument("--expect-head", help="with --verify: a head hash recorded elsewhere, which must be in the chain")
    lg.add_argument("--json", action="store_true")
    lg.set_defaults(fn=_cmd_log)
    d = sub.add_parser("doctor", help="check the prerequisites end to end")
    d.add_argument("--fix", action="store_true", help="also clean up what crashed runs left behind")
    d.add_argument("--json", action="store_true")
    d.set_defaults(fn=_cmd_doctor)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return a.fn(a)
    except SandboxUnavailable as e:
        print(f"allium: sandbox unavailable: {e}", file=sys.stderr)
        print("allium: refusing to run anything unsandboxed.", file=sys.stderr)
        return 3
    except AlliumError as e:
        print(f"allium: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
