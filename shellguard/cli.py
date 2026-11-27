"""Manage the ShellGuard sandbox."""

from __future__ import annotations

import argparse
import json
import sys

from .errors import SandboxUnavailable, ShellGuardError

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
