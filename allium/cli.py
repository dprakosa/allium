"""Run agents and shell commands in a staged, kernel-enforced workspace sandbox."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
import time
from pathlib import Path

from . import __version__
from .errors import AlliumError, SandboxUnavailable

_EPILOG = """start here:
  allium doctor
  allium exec -- COMMAND...
  allium run "TASK"

Changes stay staged until `allium apply DIGEST`. Documentation: https://github.com/dprakosa/allium

Exit codes: `exec` returns the command's exit code (124 on timeout); otherwise 0 is success, 3 is refused or
unavailable, and 4 is a journal verification failure.
"""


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


def _secret_notes(warnings) -> None:
    from . import ui

    for w in warnings:
        ui.say("note", f"{w} looks like a secret and is readable inside the sandbox", "yellow")


def _where(ws: Path) -> str:
    rel = os.path.relpath(ws, os.getcwd())
    return "" if rel == "." else f" to {rel if not rel.startswith('..') else ws}"


def _cmd_exec(a) -> int:
    from . import ui
    from .session import Session

    if not a.command:
        raise AlliumError("usage: allium exec [options] -- COMMAND...")
    argv = a.command[1:] if a.command[0] == "--" else a.command
    command = argv[0] if len(argv) == 1 else " ".join(shlex.quote(x) for x in argv)
    profile = _profile(a)
    session, ws, warnings = Session.open(_workspace(a))
    _secret_notes(warnings)
    out = session.exec(command, profile, net=a.net)
    r = out.result
    sys.stdout.write(r.stdout)
    if r.stdout_truncated:
        sys.stdout.write("\n[stdout truncated]\n")
    sys.stdout.flush()
    sys.stderr.write(r.stderr)
    if not a.json:
        print(file=sys.stderr)
    if r.timed_out:
        ui.say("stopped", f"after {profile.timeout:.0f}s (--timeout)", "red")
    for refusal in dict.fromkeys(r.split(": ", 1)[0] for r in out.net_refusals or []):
        ui.say("blocked", ui.style(refusal.split(": ", 1)[0], "red") + ui.style(" · not granted", "dim"), "red")
    if r.report.get("oom_kills"):
        ui.say("killed", f"{ui.plural(r.report['oom_kills'], 'process')} by the memory limit "
               f"({_size(profile.memory_bytes())}, memory = {profile.memory!r})", "red")
        ui.more(f"raise it with --memory or [limits] memory in {_config_file()}")
    if a.json:
        print(json.dumps({"session": session.id, "exit_code": r.exit_code, "timed_out": r.timed_out,
                          "staged": [list(c) for c in out.changes]}), file=sys.stderr)
    elif out.capture_error:
        ui.say("staged", f"changes are staged but cannot be summarised: {out.capture_error}", "red")
    else:
        ui.changes(out.changes)
    return 124 if r.timed_out else (r.exit_code if r.exit_code >= 0 else 128 - r.exit_code)


def _caps_text(caps: list[str]) -> str:
    from . import ui

    plain = all(":" not in c.removeprefix("net:") for c in caps)
    return ui.hosts(caps, "cyan") + (ui.style(" · HTTPS and HTTP", "dim") if plain else "")


def _terminal_approver(tty: bool):
    from . import ui
    from .text import sanitize

    def approve(event: dict) -> dict:
        if not tty:
            return {"approved": False, "feedback": "no operator at a terminal to approve it"}
        print(file=sys.stderr)
        ui.say("request", "network access for one command", "yellow")
        ui.say("hosts", _caps_text(event["capabilities"]))
        ui.wrapped("command", sanitize(event["command"]).replace("\n", " ⏎ ")[:500])
        if event.get("reason"):
            reason = sanitize(event["reason"]).replace("\n", " ")[:300]
            ui.wrapped("reason", f"{reason}  (unverified)")
        prompt = f"{ui.style('allow?'.rjust(ui.LABEL), 'bold', 'yellow')}  [o]nce  [s]ession  [N]o › "
        answer = input(prompt).strip().lower()
        if answer in ("o", "once", "s", "session", "y", "yes"):
            return {"approved": True, "scope": "session" if answer.startswith("s") else "once", "feedback": ""}
        reason = input(f"{'why?'.rjust(ui.LABEL)}  (optional, shown to the agent) › ").strip()
        return {"approved": False, "feedback": reason or "declined"}
    return approve


def _render(e: dict) -> None:
    from . import ui
    from .text import sanitize

    if e.get("type") == "tool_call":
        args = e.get("args") or {}
        if e.get("name") == "read_file":
            ui.say("read", sanitize(str(args.get("path") or ""))[:200], "dim")
        else:
            ui.say("$", ui.command(sanitize(str(args.get("command") or ""))), "dim")
    elif e.get("type") == "tool_result":
        lines = [x for x in sanitize(str(e.get("result") or "")).strip().splitlines() if x.strip()]
        if not lines:
            return
        if lines[0].startswith("exit code:"):
            output = [x for x in lines[1:] if x not in ("stdout:", "stderr:") and not x.startswith("note: ")]
            preview = " ".join(output[-1].split()) if output else ""      # results and errors come last
            code = int(lines[0].split(":", 1)[1].strip())
            prefix = f"exit {code} · "
            ui.more(ui.status(code) + (ui.style(" · " + ui.fit(preview, ui.room(len(prefix))), "dim") if preview else ""))
        else:
            ui.more(ui.style(ui.fit(lines[0], ui.room()), "dim"))


def _cmd_run(a) -> int:
    from . import ui
    from .agent import make_llm
    from .run import RunUI, execute
    from .session import operator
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

    names = {operator(): "you"}

    last: list[str] = [""]

    def record(rec: dict) -> None:               # decisions and refusals, as they happen; repeats shown once
        if rec["kind"] in ("capability.decided", "net.refused") and (shown := ui.event(rec, names)):
            if shown != last[0]:
                print(shown, file=sys.stderr, flush=True)
            last[0] = shown
        elif rec["kind"] == "exec":
            last[0] = ""

    run_ui = RunUI(approve=_terminal_approver(tty), event=_render, resume=resume, record=record,
                   note=lambda text: ui.say("note", text, "yellow"))
    r = execute(_workspace(a), task, llm, profile, run_ui, net=a.net, model_label=a.model)
    print()
    ui.markdown(sanitize(r.summary).strip())
    print()
    if r.error:
        ui.say("error", f"the agent stopped: {r.error}", "red")
    if r.capture_error:
        ui.say("staged", f"changes are staged but cannot be summarised: {r.capture_error}", "red")
        return 1
    ui.changes(r.changes, hint=False)
    if r.changes and tty:
        return _review_and_apply(r.session)
    return 1 if r.error else 0


def _cmd_serve(a) -> int:
    import threading

    from . import ui
    from .agent import make_llm
    from .hosting import serve
    from .profile import load_participants

    participants = load_participants()
    profile = _profile(a)
    llm = make_llm(a.model)
    stop, follower = threading.Event(), []

    names = {p.id: p.name or ui.short(p.id) for p in participants}

    def ready(info: dict) -> None:
        ui.say("serving", f"{_workspace(a).name} on port {info['port']} · session {info['session']}", "green")
        ui.say("address", info["address"])
        for p in participants:
            grants = ", ".join(p.may_grant) or "nothing"
            ui.say("participant", f"{names[p.id]} {ui.style(ui.short(p.id).removeprefix('co:'), 'dim')}"
                   f" · may grant {grants}{'' if 'apply' in p.may_grant else ' · cannot apply'}")
        _secret_notes(info["warnings"])
        print(file=sys.stderr)
        t = threading.Thread(target=ui.follow, args=(Path(info["journal"]), stop, names, sys.stderr), daemon=True)
        t.start()
        follower.append(t)

    try:
        session = serve(_workspace(a), llm, profile, participants, port=a.port, relay=a.relay, on_ready=ready)
    finally:
        stop.set()
        for t in follower:
            t.join(timeout=2)
    print(file=sys.stderr)
    if session.state != "open":
        ui.say("stopped", f"session {session.id} is {session.state}")
        return 0
    try:
        b, _ = session.review()
    except AlliumError as e:
        ui.say("staged", f"the staged changes cannot be captured: {e}", "red")
        return 1
    if not b.manifest["ops"]:
        ui.say("stopped", "no staged changes")
        return 0
    ui.say("staged", f"{ui.plural(len(b.manifest['ops']), 'change')}, not applied · change set {ui.digest(b.digest)}",
           "yellow")
    if not sys.stdin.isatty():
        return 0
    return _review_and_apply(session)


def _review_and_apply(session) -> int:
    from . import ui

    while True:
        choice = input(f"{ui.style('review?'.rjust(ui.LABEL), 'bold')}  [d]iff  [a]pply  [k]eep staged  "
                       "[x] discard › ").strip().lower()[:1]
        if choice == "d":
            b, text = session.review()
            print()
            sys.stdout.write(ui.diff(text))
            print()
            ui.say("change set", ui.style(b.digest, "yellow", stream=sys.stdout), stream=sys.stdout)
        elif choice == "a":
            b, text = session.review()
            print()
            sys.stdout.write(ui.diff(text))
            print()
            question = (f"{ui.style('apply?'.rjust(ui.LABEL), 'bold', 'yellow')}  change set "
                        f"{ui.digest(b.digest, sys.stdout)} [y/N] › ")
            if input(question).strip().lower() == "y":
                r = session.apply(b.digest)
                ui.say("applied", f"{ui.plural(r['ops'], 'change')} · change set {ui.digest(r['digest'], sys.stdout)}",
                       "green", stream=sys.stdout)
                return 0
        elif choice == "x":
            session.discard()
            ui.say("discarded", "the staged changes", stream=sys.stdout)
            return 0
        elif choice in ("k", ""):
            b, _ = session.review()
            ui.say("kept", f"staged · change set {ui.digest(b.digest, sys.stdout)}", stream=sys.stdout)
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
    from . import ui
    from .text import visible
    for d in b.dropped:
        ui.say("excluded", f"{visible(d)}: {bundle.drop_reason(d)}", "yellow", stream=sys.stdout)
    if not b.manifest["ops"]:
        print("no staged changes")
        return 0
    sys.stdout.write(ui.diff(text))
    print()
    ui.say("change set", ui.style(b.digest, "yellow", stream=sys.stdout), stream=sys.stdout)
    ui.say("apply", ui.style(f"allium apply {b.digest[:16]}", "dim", stream=sys.stdout), stream=sys.stdout)
    return 0


def _cmd_apply(a) -> int:
    from . import ui
    from .session import Session

    s = Session.get(_workspace(a), None)
    r = s.apply(a.digest)
    ui.say("applied", f"{ui.plural(r['ops'], 'change')} · change set {ui.digest(r['digest'], sys.stdout)}"
           f"{_where(s.workspace)}", "green", stream=sys.stdout)
    return 0


def _cmd_discard(a) -> int:
    from . import ui
    from .session import Session

    s = Session.get(_workspace(a), None)
    s.discard()
    ui.say("discarded", f"the staged changes of session {s.id}", stream=sys.stdout)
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
    from . import audit, ui

    if a.verify:
        ok, problems = verify()
        records = list(audit.read(path)) if path.exists() else []
        head = records[-1]["hash"] if records else ""
        if a.json:
            _out({"ok": ok, "path": str(path), "records": len(records), "head": head, "problems": problems}, True)
        elif ok:
            ui.say("verified", f"{ui.plural(len(records), 'record')} · head {ui.digest(head, sys.stdout)}", "green",
                   stream=sys.stdout)
        else:
            ui.say("FAILED", "the journal does not verify", "red", stream=sys.stdout)
            for problem in problems:
                ui.more(problem, sys.stdout)
        return 0 if ok else 4
    names: dict[str, str] = {}
    for rec in audit.read(path):
        if a.json:
            print(json.dumps(rec))           # ASCII escapes: records hold agent and sandbox text
            continue
        if rec["kind"] == "host.start":      # participants by their configured names from here on
            names.update({p["id"]: p["name"] for p in rec["data"].get("participants", []) if p.get("name")})
        print(_log_line(rec, names))
    return 0


def _log_line(rec: dict, names: dict[str, str] | None = None) -> str:
    from .text import visible
    from .ui import short

    d = rec["data"]
    when = time.strftime("%H:%M:%S", time.localtime(rec["ts"]))
    summary = (d.get("command") or (d.get("digest") or "")[:16] or d.get("workspace") or d.get("task")
               or d.get("prompt") or d.get("participant") or d.get("error")
               or " ".join(d.get("capabilities") or d.get("granted") or [])
               or (f"{d['host']}:{d['port']}" if "host" in d else "") or d.get("name") or d.get("status") or "")
    if rec["kind"] == "capability.decided":
        summary = (f"{'granted' if d['approved'] else 'refused'} by {d['approver']}"
                   + (f" ({d['scope']})" if d["approved"] else f": {d['reason']}"))
    elif rec["kind"] == "capability.refused":
        summary = f"{d.get('capability')} refused for {d.get('approver')}: not in its grant"
    elif rec["kind"] == "changes.applied":
        summary = f"{d['digest'][:16]} by {d.get('applied_by')}"
    elif rec["kind"] == "net.refused":
        summary = d.get("reason") or summary
    if rec["kind"] == "exec":
        summary += f"  -> exit {d['exit_code']}, {d.get('staged_count', 0)} staged"
    summary = short(visible(" ".join(str(summary).split())), names)      # addresses shortened; --json keeps them whole
    return f"{rec['seq']:>4} {when} {rec['actor']:<16} {rec['kind']:<22} {summary[:160]}"


# ------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="allium", description=__doc__, epilog=_EPILOG,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def ws_arg(sp):
        sp.add_argument("-C", metavar="DIR", help="the Git workspace (default: the current directory)")

    rn = sub.add_parser("run", help="the worker agent does TASK in the staged sandbox; changes stay staged")
    ws_arg(rn)
    rn.add_argument("task", nargs="*", metavar="TASK", help="what to do, e.g. \"make the failing tests pass\"")
    rn.add_argument("--model", default="co/gemini-4-hydrogen",
                    help="model id; co/... uses `co auth`, gemini/gemma uses GEMINI_API_KEY")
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
    sv.add_argument("--model", default="co/gemini-4-hydrogen", help="model id for the worker")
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
    x.add_argument("command", nargs=argparse.REMAINDER, metavar="COMMAND")
    x.set_defaults(fn=_cmd_exec)
    df = sub.add_parser("diff", help="review the staged change set and print its digest")
    ws_arg(df)
    df.add_argument("--json", action="store_true", help="emit the digest and operations as JSON")
    df.set_defaults(fn=_cmd_diff)
    ap = sub.add_parser("apply", help="apply exactly the reviewed change set DIGEST to the workspace")
    ws_arg(ap)
    ap.add_argument("digest", metavar="DIGEST",
                    help="the change set digest printed by `allium diff` (at least 12 characters)")
    ap.set_defaults(fn=_cmd_apply)
    dc = sub.add_parser("discard", help="drop the staged changes and close the session")
    ws_arg(dc)
    dc.set_defaults(fn=_cmd_discard)
    lg = sub.add_parser("log", help="list sessions, or show or verify a session's journal")
    ws_arg(lg)
    lg.add_argument("session", nargs="?", help="session id (or a unique prefix)")
    lg.add_argument("--verify", action="store_true", help="check the hash chain and the stored change sets")
    lg.add_argument("--expect-head", help="with --verify: a head hash recorded elsewhere, which must be in the chain")
    lg.add_argument("--json", action="store_true", help="emit newline-delimited JSON (or one object with --verify)")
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
    except KeyboardInterrupt:
        print("\nallium: interrupted", file=sys.stderr)
        return 130
    except SandboxUnavailable as e:
        print(f"allium: sandbox unavailable: {e}", file=sys.stderr)
        print("allium: refusing to run anything unsandboxed.", file=sys.stderr)
        return 3
    except AlliumError as e:
        print(f"allium: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
