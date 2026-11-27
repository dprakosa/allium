"""S3: the egress proxy. Unit tests (host handling, address classes), behaviour tests against local upstreams
with an injected resolver, and live tests from inside a sandbox through the netns-plumbed listener.

Run: .venv/bin/pytest -q spikes/test_s3_proxy.py            (live tests need internet; skipped otherwise)
"""

from __future__ import annotations

import socket
import ssl
import tempfile
import threading
from pathlib import Path

import pytest

from spikes.proxy import Proxy, Refusal, is_public, listen_in_netns, matches, normalize_host, parse_grant, parse_sni
from spikes.staging import LiveSandbox, force_rmtree


# ------------------------------------------------------------------ host handling
@pytest.mark.parametrize("raw", ["1.2.3.4", "127.1", "0x7f.0.0.1", "2130706433", "017700000001", "[::1]",
                                 "::ffff:127.0.0.1", "1.2.3.4.", "foo.123", "user@pypi.org", "", "0x7f000001"])
def test_ip_literals_and_bad_authorities_are_refused(raw):
    with pytest.raises(Refusal):
        normalize_host(raw)


@pytest.mark.parametrize("raw,norm", [("PyPI.org.", "pypi.org"), ("bücher.de", "xn--bcher-kva.de"),
                                      ("Registry.NPMJS.org", "registry.npmjs.org"), ("1e100.net", "1e100.net")])
def test_normalisation(raw, norm):
    assert normalize_host(raw) == norm


@pytest.mark.parametrize("pattern,host,ok", [
    ("pypi.org", "pypi.org", True), ("pypi.org", "evil-pypi.org", False), ("pypi.org", "pypi.org.evil.com", False),
    ("pypi.org", "www.pypi.org", False), ("*.npmjs.org", "registry.npmjs.org", True),
    ("*.npmjs.org", "npmjs.org", False), ("*.npmjs.org", "evilnpmjs.org", False), ("*.npmjs.org", "a.b.npmjs.org", True),
])
def test_host_matching(pattern, host, ok):
    assert matches(pattern, host) is ok


@pytest.mark.parametrize("addr,public", [
    ("10.0.0.1", False), ("127.0.0.1", False), ("169.254.169.254", False), ("100.64.0.1", False),
    ("192.168.1.1", False), ("172.16.0.1", False), ("0.0.0.0", False), ("224.0.0.1", False), ("::1", False),
    ("fd00::1", False), ("fe80::1", False), ("::ffff:10.0.0.1", False), ("::ffff:127.0.0.1", False),
    ("151.101.0.223", True), ("2606:4700::1111", True), ("::ffff:151.101.0.223", True),
])
def test_internal_address_classes(addr, public):
    assert is_public(addr) is public


def test_grant_ports():
    g = parse_grant("net:PyPI.org")
    assert g.covers("pypi.org", 443, connect=True) and g.covers("pypi.org", 80, connect=False)
    assert not g.covers("pypi.org", 8443, connect=True)
    assert parse_grant("example.com:8443").covers("example.com", 8443, connect=True)
    with pytest.raises(Refusal):
        parse_grant("net:10.0.0.1")


def _client_hello(sni: str) -> bytes:
    ctx = ssl.create_default_context()
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inc, out, server_hostname=sni)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def test_sni_parser():
    assert parse_sni(_client_hello("pypi.org")) == "pypi.org"
    assert parse_sni(b"GET / HTTP/1.1\r\n") is None


# ------------------------------------------------------------------ behaviour with local upstreams
class Echo:
    """A local upstream: echoes bytes (and answers plain HTTP with a fixed body)."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._one, args=(c,), daemon=True).start()

    def _one(self, c):
        data = c.recv(65536)
        if data.startswith(b"GET "):
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nupstream")
        else:
            while data:
                c.sendall(data)
                data = c.recv(65536)
        c.close()


@pytest.fixture()
def local():
    """A proxy on a host loopback listener, an echo upstream, and a resolver mapping test names."""
    echo = Echo()
    calls = []
    table = {"allowed.test": ["127.0.0.1"], "internal.test": ["10.0.0.5"], "mixed.test": ["10.0.0.9", "127.0.0.1"]}

    async def resolver(host, port):
        calls.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in table.get(host, [])]

    proxy = Proxy(resolver=resolver, public=lambda a: a == "127.0.0.1")   # test: treat the echo host as public
    lst = socket.socket()
    lst.bind(("127.0.0.1", 0))
    lst.listen(8)
    port = lst.getsockname()[1]
    proxy.serve(lst)
    yield proxy, port, echo, calls
    proxy.close()


def _send(port: int, data: bytes, read: bool = True) -> tuple[socket.socket, bytes]:
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(data)
    return s, (s.recv(65536) if read else b"")


def test_not_granted_is_refused_with_explanation(local):
    proxy, port, echo, _ = local
    _, resp = _send(port, b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n")
    assert resp.startswith(b"HTTP/1.1 403 ShellGuard refused: network access to allowed.test:443 is not granted")


def test_granted_name_resolving_to_internal_is_refused(local):
    proxy, port, echo, _ = local
    proxy.grant(f"internal.test:{echo.port}")
    _, resp = _send(port, f"CONNECT internal.test:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    assert b"403" in resp.split(b"\r\n")[0] and b"internal addresses" in resp


def test_connects_to_the_exact_checked_address_once(local):
    proxy, port, echo, calls = local
    proxy.grant(f"mixed.test:{echo.port}")
    s, resp = _send(port, f"CONNECT mixed.test:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    assert resp.startswith(b"HTTP/1.1 200")
    s.sendall(b"ping")
    assert s.recv(16) == b"ping"
    assert calls == ["mixed.test"]                          # resolved once
    rec = [r for r in proxy.records if r.decision == "allowed"][-1]
    assert rec.addr == "127.0.0.1"                          # the internal 10.0.0.9 answer was dropped


def test_sni_mismatch_closes_the_tunnel(local):
    proxy, port, echo, _ = local
    proxy.grant(f"allowed.test:{echo.port}")
    s, resp = _send(port, f"CONNECT allowed.test:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    assert resp.startswith(b"HTTP/1.1 200")
    s.sendall(_client_hello("other.test"))
    assert s.recv(16) == b""                                # closed, nothing forwarded
    assert proxy.records[-1].reason.startswith("TLS SNI")


def test_matching_sni_is_forwarded(local):
    proxy, port, echo, _ = local
    proxy.grant(f"allowed.test:{echo.port}")
    s, resp = _send(port, f"CONNECT allowed.test:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    hello = _client_hello("allowed.test")
    s.sendall(hello)
    got = b""
    while len(got) < len(hello):
        chunk = s.recv(65536)
        if not chunk:
            break
        got += chunk
    assert got == hello


def test_revoking_a_grant_closes_its_open_tunnels(local):
    proxy, port, echo, _ = local
    gid = proxy.grant(f"allowed.test:{echo.port}")
    s, resp = _send(port, f"CONNECT allowed.test:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    s.sendall(b"hello")
    assert s.recv(16) == b"hello"
    proxy.revoke(gid)
    s.settimeout(3)
    assert s.recv(16) == b""


@pytest.mark.parametrize("req,why", [
    (b"GET http://allowed.test:{p}/ HTTP/1.1\r\nHost: evil.test\r\n\r\n", b"does not match"),
    (b"GET http://u:p@allowed.test:{p}/ HTTP/1.1\r\nHost: allowed.test:{p}\r\n\r\n", b"userinfo"),
    (b"GET https://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\n\r\n", b"absolute-form http"),
    (b"GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n", b"absolute-form http"),
])
def test_plain_http_rules(local, req, why):
    proxy, port, echo, _ = local
    proxy.grant(f"allowed.test:{echo.port}")
    _, resp = _send(port, req.replace(b"{p}", str(echo.port).encode()))
    assert resp.split(b"\r\n")[0].startswith(b"HTTP/1.1 403") and why in resp


def test_plain_http_allowed_one_request_per_connection(local):
    proxy, port, echo, _ = local
    proxy.grant(f"allowed.test:{echo.port}")
    s, resp = _send(port, f"GET http://allowed.test:{echo.port}/x HTTP/1.1\r\nHost: allowed.test:{echo.port}\r\n"
                          f"Proxy-Authorization: secret\r\n\r\n".encode())
    while not resp.endswith(b"upstream"):
        chunk = s.recv(65536)
        if not chunk:
            break
        resp += chunk
    assert resp.startswith(b"HTTP/1.1 200") and resp.endswith(b"upstream")
    assert s.recv(16) == b""                                # connection closed after one response


# ------------------------------------------------------------------ live, from inside a sandbox
def _online() -> bool:
    try:
        socket.create_connection(("pypi.org", 443), timeout=4).close()
        return True
    except OSError:
        return False


live = pytest.mark.skipif(not _online(), reason="needs internet")


@pytest.fixture()
def sandboxed():
    base = Path.home() / ".cache" / "sg-spike"
    base.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(dir=base))
    ws, up, wk = root / "ws", root / "up", root / "wk"
    for d in (ws, up, wk):
        d.mkdir()
    sb = LiveSandbox(ws, up, wk, "")
    proxy = Proxy()
    lst, port = listen_in_netns(sb.pid)
    proxy.serve(lst)

    def sh(cmd: str, timeout: int = 120) -> tuple[int, str]:
        import subprocess
        p = f"http://127.0.0.1:{port}"
        exports = f"export HTTPS_PROXY={p} HTTP_PROXY={p} https_proxy={p} http_proxy={p}"
        r = subprocess.run(["nsenter", "--preserve-credentials", "-U", "-n", "-m", "-p", "-t", str(sb.pid),
                            "/bin/sh", "-c", f"cd {ws} && {exports} && {cmd}"],
                           capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout + r.stderr
    yield proxy, sh, port
    proxy.close()
    sb.close()
    force_rmtree(root)


@live
def test_live_no_route_without_the_proxy(sandboxed):
    proxy, sh, port = sandboxed
    rc, out = sh("env -u HTTPS_PROXY -u https_proxy curl -sS -m 5 https://pypi.org/simple/ -o /dev/null")
    assert rc != 0 and ("resolve" in out.lower() or "connect" in out.lower()), out


@live
def test_live_pip_needs_both_hosts_and_says_which_is_missing(sandboxed):
    proxy, sh, port = sandboxed
    proxy.grant("net:pypi.org")
    rc, out = sh("python3 -m venv /tmp/v && /tmp/v/bin/pip download --no-deps --retries 0 --timeout 10 "
                 "-d /tmp/d six==1.17.0", timeout=180)
    assert rc != 0, out
    assert any(r.decision == "refused" and "files.pythonhosted.org" in r.reason for r in proxy.records), out
    assert "ShellGuard refused: network access to files.pythonhosted.org:443 is not granted" in out, out[-1500:]
    proxy.grant("net:files.pythonhosted.org")
    rc, out = sh("/tmp/v/bin/pip download --no-deps --retries 0 --timeout 20 -d /tmp/d six==1.17.0", timeout=180)
    assert rc == 0, out[-1500:]
    hosts = {r.host for r in proxy.records if r.decision == "allowed"}
    assert hosts == {"pypi.org", "files.pythonhosted.org"}


@live
@pytest.mark.parametrize("url,why", [
    ("https://1.1.1.1/", "hostnames"),
    ("https://example.com/", "not granted"),
    ("http://localhost:22/", "hostnames|internal|not granted"),
])
def test_live_refusals(sandboxed, url, why):
    import re
    proxy, sh, port = sandboxed
    proxy.grant("net:pypi.org")
    proxy.grant("net:localhost:22")
    rc, out = sh(f"curl -fsS -m 10 -o /dev/null {url}")
    assert rc != 0
    assert re.search(why, " ".join(r.reason for r in proxy.records if r.decision == "refused")), proxy.records
