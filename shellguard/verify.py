"""Independent verification: the agent's claim of success is never trusted.

After the agent finishes, ShellGuard itself checks the machine (not the
agent, not the broker's own report):

* ``nginx -t``  configuration is valid
* nginx master process is running
* the scenario's health check (URL, expected status, expected body)

Runs inside the environment with the ``service`` profile, and the result is
recorded as audit evidence and returned in the final output.
"""

from __future__ import annotations

from .audit import AuditLog
from .sandbox.env import Environment


def verify(env: Environment, audit: AuditLog) -> dict:
    spec = env.scenario_spec().get("health", {"url": "http://127.0.0.1/health", "expect_status": 200, "expect_body": "ok\n"})
    t = env.service_command("nginx -t 2>&1", audit)
    running = env.service_command(
        "p=$(cat /run/nginx/nginx.pid 2>/dev/null) && [ -n \"$p\" ] && kill -0 \"$p\" 2>/dev/null && "
        "grep -q nginx /proc/$p/cmdline && echo yes || echo no", audit)
    h = env.service_command(f"curl -s -m 3 -o /tmp/.sg-verify -w '%{{http_code}}' '{spec['url']}'; echo; "
                 "cat /tmp/.sg-verify 2>/dev/null; rm -f /tmp/.sg-verify", audit)
    status, _, body = h.stdout.partition("\n")
    health_ok = status.strip() == str(spec["expect_status"]) and (spec.get("expect_body") is None or body == spec["expect_body"])
    checks = {
        "nginx_t": {"ok": t.exit_code == 0, "output": t.stdout.strip()},
        "nginx_running": {"ok": running.stdout.strip() == "yes"},
        "health": {"ok": health_ok, "url": spec["url"], "status": status.strip(), "body": body[:200],
                   "expected_status": spec["expect_status"], "expected_body": spec.get("expect_body")},
    }
    return {"passed": all(c["ok"] for c in checks.values()), "checks": checks}
