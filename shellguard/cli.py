"""Manage the ShellGuard sandbox and inspect its audit trail."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .errors import SandboxUnavailable, ShellGuardError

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


# ------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="shellguard", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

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
