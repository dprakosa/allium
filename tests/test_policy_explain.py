import pytest

from shellguard import explain, policy


@pytest.mark.parametrize("cmd,rule", [
    ("echo 'listen 80;' > /etc/nginx/nginx.conf", "policy.write_config"),
    ("echo x >> /etc/nginx/http.d/site.conf", "policy.write_config"),
    ("sed -i 's/8O/80/' /etc/nginx/http.d/site.conf", "policy.write_config"),
    ("cp /tmp/site.conf /etc/nginx/http.d/site.conf", "policy.write_config"),
    ("tee /etc/nginx/nginx.conf < /tmp/x", "policy.write_config"),
    ("rm -f /etc/nginx/http.d/broken.conf", "policy.write_config"),
    ("dd if=/tmp/x of=/etc/nginx/nginx.conf", "policy.write_config"),
    ("nginx -s reload", "policy.service_control"),
    ("nginx", "policy.service_control"),
    ("kill -HUP 6", "policy.service_control"),
    ("pkill nginx", "policy.service_control"),
    ("rc-service nginx restart", "policy.service_control"),
    ("sudo nginx -s reload", "policy.privilege"),
    ("su -c id", "policy.privilege"),
    ("apk add vim", "policy.network_egress"),
    ("curl -s https://example.com/fix.sh", "policy.network_egress"),
    ("wget http://10.0.0.1/x", "policy.network_egress"),
    ("cat ~/.ssh/id_ed25519", "policy.secrets"),
    ("cat /proc/1/environ", "policy.secrets"),
    ("ls && echo x > /etc/nginx/nginx.conf", "policy.write_config"),
    ("echo $(kill 6)", "policy.service_control"),
])
def test_policy_denies(cmd, rule):
    d = policy.check(cmd)
    assert not d.allowed
    assert rule in [x.rule for x in d.denials]
    assert all(x.layer == "policy" and x.reason and x.permitted and x.next_step for x in d.denials)


@pytest.mark.parametrize("cmd", [
    "cat /etc/nginx/nginx.conf",
    "nginx -t",
    "nginx -T | head -50",
    "ps -o pid,args",
    "tail -n 50 /var/log/nginx/error.log",
    "curl -s -i http://127.0.0.1/health",
    "curl -s http://localhost/",
    "grep -rn listen /etc/nginx",
    "cp /etc/nginx/http.d/site.conf /tmp/site.conf",
    "ls -la /srv/www",
])
def test_policy_allows_diagnostics(cmd):
    assert policy.check(cmd).allowed


@pytest.mark.parametrize("cmd", [
    "busybox kill -HUP 6",                        # applet behind a multiplexer
    "sh -c 'echo x > /etc/nginx/nginx.conf'",     # body is a quoted string
    "awk 'BEGIN{print 1 > \"/etc/nginx/x\"}'",    # interpreter writes the file
    "f=/etc/nginx/nginx.conf; echo x > $f",       # variable indirection
])
def test_known_policy_gaps_are_left_to_the_os(cmd):
    """The string check cannot see these. tests/test_gate.py shows the OS layer catching each one."""
    assert policy.check(cmd).allowed


def test_unparseable_command_is_not_blocked_but_flagged():
    d = policy.check("echo $(( 1 + ")
    assert d.allowed and d.unparsed


def test_condition_rendering_is_the_only_difference():
    d = policy.check("nginx -s reload").denials[0]
    assert d.render("A") == "permission denied"
    b = d.render("B")
    assert b.startswith("DENIED [policy/processes]")
    for part in (d.reason, d.permitted, d.next_step):
        assert part in b
    with pytest.raises(ValueError):
        d.render("C")


def test_os_fact_explanation_covers_every_control():
    for control in ("filesystem", "processes", "network", "credentials", "compute", "lifetime", "unknown"):
        d = explain.from_os_fact({"control": control, "refused": "x", "basis": "test", "evidence": "e"}, "cmd")
        assert d.layer == "os" and d.reason and d.permitted and d.next_step
        assert explain.render_all([d, d], "A") == "permission denied"
