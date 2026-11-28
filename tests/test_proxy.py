"""The egress proxy, without a sandbox: host handling, address classes, and behaviour against local upstreams with an
injected resolver."""

from __future__ import annotations

import socket
import ssl
import threading

import pytest

from allium.proxy import Proxy, Refusal, host_matches, is_public, normalize_host, parse_sni


@pytest.mark.parametrize("raw", ["1.2.3.4", "127.1", "0x7f.0.0.1", "2130706433", "017700000001", "[::1]",
                                 "::ffff:127.0.0.1", "1.2.3.4.", "foo.123", "user@pypi.org", "", "0x7f000001"])
def test_ip_literals_and_bad_authorities_are_refused(raw):
    with pytest.raises(Refusal):
        normalize_host(raw)


@pytest.mark.parametrize("raw,norm", [("PyPI.org.", "pypi.org"), ("bücher.de", "xn--bcher-kva.de"),
                                      ("1e100.net", "1e100.net")])
def test_normalisation(raw, norm):
    assert normalize_host(raw) == norm


@pytest.mark.parametrize("pattern,host,ok", [
    ("pypi.org", "pypi.org", True), ("pypi.org", "evil-pypi.org", False), ("pypi.org", "pypi.org.evil.com", False),
    ("*.npmjs.org", "registry.npmjs.org", True), ("*.npmjs.org", "npmjs.org", False),
    ("*.npmjs.org", "evilnpmjs.org", False),
])
def test_host_matching(pattern, host, ok):
    assert host_matches(pattern, host) is ok


@pytest.mark.parametrize("addr,public", [
    ("10.0.0.1", False), ("127.0.0.1", False), ("169.254.169.254", False), ("100.64.0.1", False),
    ("192.168.1.1", False), ("0.0.0.0", False), ("224.0.0.1", False), ("::1", False), ("fd00::1", False),
    ("fe80::1", False), ("::ffff:10.0.0.1", False), ("151.101.0.223", True), ("2606:4700::1111", True),
    ("64:ff9b::7f00:1", False), ("64:ff9b::a9fe:a9fe", False), ("64:ff9b:1::a00:1", False),  # NAT64 to internal
    ("64:ff9b::9765:df", True),                                                                  # NAT64 to public
])
def test_internal_destinations_are_never_public(addr, public):
    assert is_public(addr) is public


def _client_hello(sni: str) -> bytes:
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ssl.create_default_context().wrap_bio(inc, out, server_hostname=sni)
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
    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.threads = [threading.Thread(target=self._run, daemon=True)]
        self.threads[0].start()

    def close(self):
        self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()
        for t in self.threads:
            t.join(timeout=2)

    def _run(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            t = threading.Thread(target=self._one, args=(c,), daemon=True)
            self.threads.append(t)
            t.start()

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
    """A proxy on a host loopback listener, an echo upstream, a resolver for test names, and a grant table."""
    echo = Echo()
    calls, records, grants = [], [], {}
    table = {"allowed.test": ["127.0.0.1"], "internal.test": ["10.0.0.5"], "mixed.test": ["10.0.0.9", "127.0.0.1"]}

    async def resolver(host, port):
        calls.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in table.get(host, [])]

    proxy = Proxy(lambda h, p, c: grants.get((h, p)), records.append, resolver=resolver,
                  public=lambda a: a == "127.0.0.1")      # the test treats the echo host as public
    lst = socket.socket()
    lst.bind(("127.0.0.1", 0))
    lst.listen(8)
    port = lst.getsockname()[1]
    proxy.serve(lst)
    yield proxy, port, echo, calls, records, grants
    proxy.close()
    echo.close()


def _send(port: int, data: bytes) -> tuple[socket.socket, bytes]:
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(data)
    return s, s.recv(65536)


def test_not_granted_is_refused_with_its_reason(local):
    proxy, port, echo, calls, records, grants = local
    _, resp = _send(port, b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n")
    assert resp.startswith(b"HTTP/1.1 403 Allium refused: network access to allowed.test:443 is not granted")
    assert records[-1].decision == "refused" and calls == []          # refused before any DNS lookup


def test_a_granted_name_that_resolves_internally_is_refused(local):
    proxy, port, echo, calls, records, grants = local
    grants[("internal.test", echo.port)] = "g1"
    _, resp = _send(port, f"CONNECT internal.test:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    assert b"403" in resp.split(b"\r\n")[0] and b"internal addresses" in resp


def test_connects_once_to_the_exact_address_it_checked(local):
    proxy, port, echo, calls, records, grants = local
    grants[("mixed.test", echo.port)] = "g1"
    s, resp = _send(port, f"CONNECT mixed.test:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    assert resp.startswith(b"HTTP/1.1 200")
    s.sendall(b"ping")
    assert s.recv(16) == b"ping"
    s.close()
    assert calls == ["mixed.test"]


def test_sni_naming_another_host_closes_the_tunnel(local):
    proxy, port, echo, calls, records, grants = local
    grants[("allowed.test", echo.port)] = "g1"
    s, resp = _send(port, f"CONNECT allowed.test:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    s.sendall(_client_hello("other.test"))
    assert s.recv(16) == b""
    assert any(r.reason.startswith("TLS SNI") for r in records)


def test_closing_a_grant_closes_its_open_tunnels(local):
    proxy, port, echo, calls, records, grants = local
    grants[("allowed.test", echo.port)] = "g1"
    s, resp = _send(port, f"CONNECT allowed.test:{echo.port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    s.sendall(b"hello")
    assert s.recv(16) == b"hello"
    proxy.close_grant("g1")
    s.settimeout(3)
    assert s.recv(16) == b""


@pytest.mark.parametrize("req,why", [
    (b"GET http://allowed.test:{p}/ HTTP/1.1\r\nHost: evil.test\r\n\r\n", b"does not match"),
    (b"GET http://u:p@allowed.test:{p}/ HTTP/1.1\r\nHost: allowed.test:{p}\r\n\r\n", b"userinfo"),
    (b"GET https://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\n\r\n", b"absolute-form http"),
    (b"GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n", b"absolute-form http"),
])
def test_plain_http_rules(local, req, why):
    proxy, port, echo, calls, records, grants = local
    grants[("allowed.test", echo.port)] = "g1"
    _, resp = _send(port, req.replace(b"{p}", str(echo.port).encode()))
    assert resp.split(b"\r\n")[0].startswith(b"HTTP/1.1 403") and why in resp


def test_plain_http_one_request_per_connection_and_proxy_headers_stripped(local):
    proxy, port, echo, calls, records, grants = local
    grants[("allowed.test", echo.port)] = "g1"
    s, resp = _send(port, f"GET http://allowed.test:{echo.port}/x HTTP/1.1\r\nHost: allowed.test:{echo.port}\r\n"
                          "Proxy-Authorization: secret\r\n\r\n".encode())
    while not resp.endswith(b"upstream"):
        chunk = s.recv(65536)
        if not chunk:
            break
        resp += chunk
    assert resp.startswith(b"HTTP/1.1 200") and resp.endswith(b"upstream")
    assert s.recv(16) == b""


@pytest.mark.parametrize("raw", ["pypi.org\x00.evil.com", "pypi org", "a" * 300 + ".com"])
def test_malformed_hostnames_are_refused_not_crashed(raw):
    with pytest.raises(Refusal):
        normalize_host(raw)
