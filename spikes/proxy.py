"""Spike S3: the controller's egress proxy (throwaway prototype, not product code).

Outbound HTTP and HTTPS only. Policy, in order:
1. The authority must be a hostname: IP literals are refused in every form (v1 has no IP-literal grants).
2. Normalise: lowercase, strip one trailing dot, IDNA -> punycode. Userinfo is refused.
3. Match a grant: exact host, or "*.domain" for subdomains only. Port must match (443 for CONNECT, 80 for plain
   HTTP unless the grant names a port).
4. Resolve in the controller; keep only public addresses; refuse if none. Connect to the exact address checked.
5. CONNECT: optional SNI check (defence in depth only). Plain HTTP: absolute-form only, Host must match,
   one request per connection.
Refusals carry the explanation in the status line, which clients such as pip print.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

import h11
import idna


class Refusal(Exception):
    pass


# ------------------------------------------------------------------ host handling
def is_ip_literal(raw: str) -> bool:
    h = raw.strip()
    if h.startswith("[") or ":" in h:
        return True
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    try:
        socket.inet_aton(h)           # accepts 127.1, 0x7f.1, 2130706433, 017700000001 ...
        return True
    except OSError:
        pass
    # A numeric final label ("foo.123", "1.2.3.4.") is read as IPv4 by URL parsers: ambiguous, so refused.
    return h.rstrip(".").split(".")[-1].isdigit()


def normalize_host(raw: str) -> str:
    h = (raw or "").strip()
    if not h or "@" in h:
        raise Refusal("missing host or userinfo in the authority")
    if is_ip_literal(h):
        raise Refusal(f"{raw}: destinations must be hostnames (IP addresses are not granted in v1)")
    if h.endswith("."):
        h = h[:-1]
    try:
        h = idna.encode(h, uts46=True).decode("ascii")
    except idna.IDNAError as e:
        raise Refusal(f"{raw}: not a valid hostname ({e})") from None
    h = h.lower()
    if is_ip_literal(h):
        raise Refusal(f"{raw}: destinations must be hostnames")
    return h


def matches(pattern: str, host: str) -> bool:
    if pattern.startswith("*."):
        suffix = pattern[1:]                         # ".example.com"
        return host.endswith(suffix) and host != pattern[2:]
    return host == pattern


def is_public(addr: str) -> bool:
    ip = ipaddress.ip_address(addr)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


# ------------------------------------------------------------------ grants
@dataclass
class Grant:
    host: str                      # normalised hostname or *.domain
    port: int | None = None        # None: 443 for CONNECT, 80 for plain HTTP
    id: str = field(default_factory=lambda: "g_" + secrets.token_hex(4))

    def covers(self, host: str, port: int, connect: bool) -> bool:
        want = self.port if self.port is not None else (443 if connect else 80)
        return matches(self.host, host) and port == want


def parse_grant(spec: str) -> Grant:
    """`net:HOST[:PORT]` or `HOST[:PORT]`; `*.domain` allowed."""
    s = spec.removeprefix("net:")
    host, _, port = s.partition(":") if s.count(":") == 1 else (s, "", "")
    wildcard = host.startswith("*.")
    norm = normalize_host(host[2:] if wildcard else host)
    return Grant(("*." if wildcard else "") + norm, int(port) if port else None)


# ------------------------------------------------------------------ proxy
@dataclass
class Record:
    decision: str
    host: str
    port: int
    reason: str = ""
    addr: str = ""
    grant: str = ""
    bytes_up: int = 0
    bytes_down: int = 0
    sni: str | None = None


class Proxy:
    def __init__(self, *, resolver=None, public=is_public, sni_check: bool = True):
        self.grants: dict[str, Grant] = {}
        self.records: list[Record] = []
        self._resolver = resolver
        self._public = public
        self.sni_check = sni_check
        self._tunnels: dict[str, set] = {}
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self._thread.start()

    # grants ---------------------------------------------------------------
    def grant(self, spec: str) -> str:
        g = parse_grant(spec)
        self.grants[g.id] = g
        return g.id

    def revoke(self, grant_id: str) -> None:
        """Revoke a grant and close every tunnel it opened (end of a `once` execution)."""
        self.grants.pop(grant_id, None)

        def close():
            for w in self._tunnels.pop(grant_id, set()):
                w.close()
        self.loop.call_soon_threadsafe(close)

    # serving --------------------------------------------------------------
    def serve(self, listen_sock: socket.socket) -> None:
        listen_sock.setblocking(False)
        fut = asyncio.run_coroutine_threadsafe(asyncio.start_server(self._handle, sock=listen_sock), self.loop)
        self.server = fut.result(5)

    def close(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)

    # policy ---------------------------------------------------------------
    async def _decide(self, raw_host: str, port: int, connect: bool) -> tuple[str, Grant]:
        host = normalize_host(raw_host)
        grant = next((g for g in self.grants.values() if g.covers(host, port, connect)), None)
        if grant is None:
            raise Refusal(f"network access to {host}:{port} is not granted; request it with "
                          f"shell(command, network=[\"{host}\"])")
        infos = await (self._resolver(host, port) if self._resolver else
                       self.loop.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        addrs = [i[4][0] for i in infos]
        public = [a for a in addrs if self._public(a)]
        if not public:
            raise Refusal(f"{host} resolves only to internal addresses ({', '.join(addrs) or 'none'}); "
                          "internal destinations are never reachable")
        return public[0], grant

    # connections ----------------------------------------------------------
    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = h11.Connection(h11.SERVER)
        try:
            while True:
                ev = conn.next_event()
                if ev is h11.NEED_DATA:
                    data = await reader.read(65536)
                    if not data:
                        return
                    conn.receive_data(data)
                    continue
                break
            if not isinstance(ev, h11.Request):
                return
            method = ev.method.decode().upper()
            target = ev.target.decode()
            headers = [(k.decode().lower(), v.decode()) for k, v in ev.headers]
            if method == "CONNECT":
                await self._connect(conn, ev, target, reader, writer)
            else:
                await self._plain(conn, method, target, headers, reader, writer)
        except Exception as e:
            self.records.append(Record("error", "?", 0, reason=f"{type(e).__name__}: {e}"))
        finally:
            writer.close()

    def _refuse(self, writer, host, port, reason: str) -> None:
        self.records.append(Record("refused", host, port, reason=reason))
        line = ("ShellGuard refused: " + reason).encode("latin-1", "replace")[:400].replace(b"\r", b" ").replace(
            b"\n", b" ")
        body = line + b"\n"
        writer.write(b"HTTP/1.1 403 " + line + b"\r\nContent-Type: text/plain\r\nConnection: close\r\n"
                     + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)

    async def _connect(self, conn, ev, target, reader, writer) -> None:
        host, _, port_s = target.rpartition(":")
        try:
            if not host or not port_s.isdigit():
                raise Refusal(f"bad CONNECT target {target!r}")
            port = int(port_s)
            addr, grant = await self._decide(host, port, connect=True)
        except Refusal as e:
            self._refuse(writer, target, 0, str(e))
            await writer.drain()
            return
        up_r, up_w = await asyncio.open_connection(addr, port)
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        rec = Record("allowed", normalize_host(host), port, addr=addr, grant=grant.id)
        self.records.append(rec)
        first = bytes(conn.trailing_data[0]) or await reader.read(16384)
        sni = parse_sni(first)
        rec.sni = sni
        if self.sni_check and sni is not None and normalize_host(sni) != rec.host:
            rec.decision, rec.reason = "refused", f"TLS SNI {sni!r} does not match the CONNECT host"
            up_w.close()
            return
        self._tunnels.setdefault(grant.id, set()).update({writer, up_w})
        up_w.write(first)
        rec.bytes_up += len(first)
        await asyncio.gather(_pipe(reader, up_w, rec, "bytes_up"), _pipe(up_r, writer, rec, "bytes_down"))

    async def _plain(self, conn, method, target, headers, reader, writer) -> None:
        u = urllib.parse.urlsplit(target)
        try:
            if u.scheme != "http" or not u.hostname:
                raise Refusal("only absolute-form http:// requests are proxied (use CONNECT for https)")
            if u.username or u.password or "@" in u.netloc:
                raise Refusal("userinfo in the URL is refused")
            port = u.port or 80
            host_hdr = next((v for k, v in headers if k == "host"), "")
            hh, _, hp = host_hdr.rpartition(":") if host_hdr.count(":") == 1 else (host_hdr, "", "")
            if normalize_host(hh) != normalize_host(u.hostname) or (hp and int(hp) != port):
                raise Refusal(f"Host header {host_hdr!r} does not match the request URL")
            addr, grant = await self._decide(u.hostname, port, connect=False)
        except Refusal as e:
            self._refuse(writer, u.hostname or target, u.port or 80, str(e))
            await writer.drain()
            return
        rec = Record("allowed", normalize_host(u.hostname), port, addr=addr, grant=grant.id)
        self.records.append(rec)
        up_r, up_w = await asyncio.open_connection(addr, port)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        keep = [(k, v) for k, v in headers if not k.startswith("proxy-") and k not in ("connection", "keep-alive")]
        head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in keep) + "Connection: close\r\n\r\n"
        up_w.write(head.encode("latin-1"))
        while True:                                  # request body, if any
            ev = conn.next_event()
            if ev is h11.NEED_DATA:
                data = await reader.read(65536)
                if not data:
                    break
                conn.receive_data(data)
                continue
            if isinstance(ev, h11.Data):
                up_w.write(bytes(ev.data))
                rec.bytes_up += len(ev.data)
                continue
            break
        await up_w.drain()
        await _pipe(up_r, writer, rec, "bytes_down")   # one request per connection: then close


async def _pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter, rec: Record, counter: str) -> None:
    try:
        while data := await r.read(65536):
            w.write(data)
            setattr(rec, counter, getattr(rec, counter) + len(data))
            await w.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


def parse_sni(data: bytes) -> str | None:
    """SNI from a TLS ClientHello, or None if absent/unparseable. Never decrypts anything."""
    try:
        if len(data) < 5 or data[0] != 0x16:
            return None
        p = 5
        if data[p] != 0x01:
            return None
        p += 4 + 2 + 32                               # handshake header, version, random
        p += 1 + data[p]                              # session id
        p += 2 + struct.unpack("!H", data[p:p + 2])[0]  # cipher suites
        p += 1 + data[p]                              # compression
        end = p + 2 + struct.unpack("!H", data[p:p + 2])[0]
        p += 2
        while p + 4 <= end:
            etype, elen = struct.unpack("!HH", data[p:p + 4])
            p += 4
            if etype == 0:
                q = p + 2
                if data[q] == 0:
                    n = struct.unpack("!H", data[q + 1:q + 3])[0]
                    return data[q + 3:q + 3 + n].decode("ascii", "replace")
            p += elen
    except (IndexError, struct.error):
        return None
    return None


# ------------------------------------------------------------------ plumbing into a sandbox
def listen_in_netns(pid: int) -> tuple[socket.socket, int]:
    """Create the proxy's listening socket inside the sandbox's network namespace (helper + SCM_RIGHTS)."""
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    helper = Path(__file__).with_name("netns_listen.py")
    p = subprocess.run([sys.executable, "-I", str(helper), "--pid", str(pid), "--sock-fd", str(child.fileno())],
                       pass_fds=(child.fileno(),), capture_output=True, text=True, timeout=10,
                       env={"PATH": "/usr/bin:/bin"})
    child.close()
    if p.returncode != 0:
        raise RuntimeError("netns helper failed: " + p.stderr[-500:])
    msg, anc, _, _ = parent.recvmsg(2, socket.CMSG_SPACE(4))
    parent.close()
    fd = struct.unpack("i", anc[0][2][:4])[0]
    return socket.socket(fileno=fd), struct.unpack("!H", msg)[0]


def _wait(cond, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        time.sleep(0.02)
    return False


if __name__ == "__main__":
    print(os.getpid())
