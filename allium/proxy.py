"""The egress proxy: the sandbox's only way out, and only for granted HTTP/HTTPS destinations.

The sandbox has no route and no DNS. Its commands get ``HTTP(S)_PROXY`` pointing at a listening socket that lives in
the sandbox's network namespace (``sandbox/netns.py``) while the logic below runs in the controller. Each request is
checked in this order:

1. the authority must be a hostname: IP literals are refused in every form (decimal, octal, hex, bracketed, mapped);
2. normalise (lowercase, one trailing dot stripped, IDNA -> punycode); refuse userinfo;
3. ask the policy whether that host and port are granted right now (``policy(host, port, connect) -> grant id``);
4. resolve in the controller and keep only public addresses (loopback, private, link-local, CGNAT, ULA, multicast are
   never reachable, granted or not); connect to the exact address checked;
5. CONNECT: an SNI that names another host closes the tunnel (defence in depth only; the guarantee is the TCP
   destination). Plain HTTP: absolute-form only, ``Host`` must match, ``Proxy-*`` headers stripped, one request per
   connection.

Refusals carry their explanation in the 403 status line (pip prints it); the controller also appends them to the
command's result, because some clients (curl) do not show it. Revoking a grant closes the tunnels it opened.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct
import threading
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass

import h11
import idna

from .errors import AlliumError

MAX_CONNECTIONS = 64


class Refusal(AlliumError):
    pass


# ------------------------------------------------------------------ hosts and addresses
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
        socket.inet_aton(h)            # accepts 127.1, 0x7f.1, 2130706433, 017700000001 ...
        return True
    except OSError:
        pass
    return h.rstrip(".").split(".")[-1].isdigit()     # "foo.123" is read as IPv4 by URL parsers


def normalize_host(raw: str) -> str:
    h = (raw or "").strip()
    if not h or "@" in h:
        raise Refusal("a destination needs a hostname (and no userinfo)")
    if not h.isprintable() or any(c.isspace() for c in h):
        raise Refusal(f"{raw!r}: not a valid hostname")
    if is_ip_literal(h):
        raise Refusal(f"{raw}: destinations must be hostnames; IP addresses are never granted")
    h = h[:-1] if h.endswith(".") else h
    try:
        h = idna.encode(h, uts46=True).decode("ascii").lower()
    except (idna.IDNAError, ValueError) as e:
        raise Refusal(f"{raw!r}: not a valid hostname ({e})") from None
    if is_ip_literal(h):
        raise Refusal(f"{raw}: destinations must be hostnames")
    return h


def host_matches(pattern: str, host: str) -> bool:
    """Exact, or ``*.domain`` for subdomains only (never the apex, never a suffix-string match)."""
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) and host != pattern[2:]
    return host == pattern


# NAT64 prefixes embed an IPv4 address in the low 32 bits; a translator would forward to it.
NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))


def is_public(addr: str) -> bool:
    ip = ipaddress.ip_address(addr)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif any(ip in n for n in NAT64):
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip.is_global and not ip.is_multicast


def parse_sni(data: bytes) -> str | None:
    """The SNI of a TLS ClientHello, or None. Nothing is decrypted."""
    try:
        if len(data) < 5 or data[0] != 0x16 or data[5] != 0x01:
            return None
        p = 5 + 4 + 2 + 32
        p += 1 + data[p]
        p += 2 + struct.unpack("!H", data[p:p + 2])[0]
        p += 1 + data[p]
        end = p + 2 + struct.unpack("!H", data[p:p + 2])[0]
        p += 2
        while p + 4 <= end:
            etype, elen = struct.unpack("!HH", data[p:p + 4])
            p += 4
            if etype == 0 and data[p + 2] == 0:
                n = struct.unpack("!H", data[p + 3:p + 5])[0]
                return data[p + 5:p + 5 + n].decode("ascii", "replace")
            p += elen
    except (IndexError, struct.error):
        return None
    return None


# ------------------------------------------------------------------ the proxy
Policy = Callable[[str, int, bool], "str | None"]     # (host, port, is_connect) -> grant id, or None if not granted


@dataclass
class Record:
    decision: str            # allowed | refused
    host: str
    port: int
    reason: str = ""
    addr: str = ""
    grant: str = ""
    bytes_up: int = 0
    bytes_down: int = 0


class Proxy:
    def __init__(self, policy: Policy, on_record: Callable[[Record], None] = lambda r: None, *,
                 resolver=None, public: Callable[[str], bool] = is_public):
        self.policy, self.on_record = policy, on_record
        self._resolver, self._public = resolver, public
        self._tunnels: dict[str, set] = {}
        self._open = 0
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self.loop.run_forever, name="allium-proxy", daemon=True)
        self._thread.start()

    def serve(self, listen_sock: socket.socket) -> None:
        listen_sock.setblocking(False)
        fut = asyncio.run_coroutine_threadsafe(asyncio.start_server(self._handle, sock=listen_sock), self.loop)
        self._server = fut.result(5)

    def close_grant(self, grant_id: str) -> None:
        """Close every tunnel a grant opened (its `once` execution ended, or it was revoked)."""
        def close():
            for w in self._tunnels.pop(grant_id, set()):
                w.close()
        self.loop.call_soon_threadsafe(close)

    def close(self) -> None:
        def stop():
            for ws in self._tunnels.values():
                for w in ws:
                    w.close()
            self.loop.stop()
        if self.loop.is_running():
            self.loop.call_soon_threadsafe(stop)
        self._thread.join(timeout=5)

    # policy --------------------------------------------------------------
    async def _decide(self, raw_host: str, port: int, connect: bool) -> tuple[str, str, str]:
        host = normalize_host(raw_host)
        grant = self.policy(host, port, connect)
        if grant is None:
            raise Refusal(f"network access to {host}:{port} is not granted")
        infos = await (self._resolver(host, port) if self._resolver else
                       self.loop.getaddrinfo(host, port, type=socket.SOCK_STREAM))
        addrs = [i[4][0] for i in infos]
        public = [a for a in addrs if self._public(a)]
        if not public:
            raise Refusal(f"{host} resolves only to internal addresses ({', '.join(addrs) or 'none'}); "
                          "internal destinations are never reachable")
        return host, public[0], grant

    def _refuse(self, writer, host: str, port: int, reason: str) -> None:
        rec = Record("refused", host, port, reason=reason)
        self.on_record(rec)
        line = ("Allium refused: " + reason).encode("latin-1", "replace")[:400]
        line = line.replace(b"\r", b" ").replace(b"\n", b" ")
        body = line + b"\n"
        writer.write(b"HTTP/1.1 403 " + line + b"\r\nContent-Type: text/plain\r\nConnection: close\r\n"
                     + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)

    # connections ---------------------------------------------------------
    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._open >= MAX_CONNECTIONS:
            self._refuse(writer, "?", 0, f"too many open connections (limit {MAX_CONNECTIONS})")
            writer.close()
            return
        self._open += 1
        conn = h11.Connection(h11.SERVER)
        try:
            while (ev := conn.next_event()) is h11.NEED_DATA:
                data = await reader.read(65536)
                if not data:
                    return
                conn.receive_data(data)
            if not isinstance(ev, h11.Request):
                return
            method, target = ev.method.decode().upper(), ev.target.decode()
            headers = [(k.decode().lower(), v.decode()) for k, v in ev.headers]
            if method == "CONNECT":
                await self._connect(conn, target, reader, writer)
            else:
                await self._plain(conn, method, target, headers, reader, writer)
        except (h11.RemoteProtocolError, ConnectionError, OSError):
            pass
        finally:
            self._open -= 1
            writer.close()

    async def _connect(self, conn, target: str, reader, writer) -> None:
        raw_host, _, port_s = target.rpartition(":")
        try:
            if not raw_host or not port_s.isdigit():
                raise Refusal(f"bad CONNECT target {target!r}")
            host, addr, grant = await self._decide(raw_host, int(port_s), connect=True)
        except Refusal as e:
            self._refuse(writer, raw_host or target, int(port_s) if port_s.isdigit() else 0, str(e))
            await writer.drain()
            return
        up_r, up_w = await asyncio.open_connection(addr, int(port_s))
        writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        await writer.drain()
        rec = Record("allowed", host, int(port_s), addr=addr, grant=grant)
        first = bytes(conn.trailing_data[0]) or await reader.read(16384)
        sni = parse_sni(first)
        if sni is not None and sni.lower().rstrip(".") != host:
            up_w.close()
            self.on_record(Record("refused", host, int(port_s), reason=f"TLS SNI {sni!r} does not match {host}"))
            return
        self._tunnels.setdefault(grant, set()).update({writer, up_w})
        up_w.write(first)
        rec.bytes_up += len(first)
        try:
            await asyncio.gather(_pipe(reader, up_w, rec, "bytes_up"), _pipe(up_r, writer, rec, "bytes_down"))
        finally:
            self._tunnels.get(grant, set()).difference_update({writer, up_w})
            self.on_record(rec)

    async def _plain(self, conn, method: str, target: str, headers, reader, writer) -> None:
        u = urllib.parse.urlsplit(target)
        try:
            if u.scheme != "http" or not u.hostname:
                raise Refusal("only absolute-form http:// requests are proxied (https goes through CONNECT)")
            if u.username or u.password or "@" in u.netloc:
                raise Refusal("userinfo in the URL is refused")
            port = u.port or 80
            host_hdr = next((v for k, v in headers if k == "host"), "")
            hh, _, hp = host_hdr.rpartition(":") if host_hdr.count(":") == 1 else (host_hdr, "", "")
            if normalize_host(hh) != normalize_host(u.hostname) or (hp and int(hp) != port):
                raise Refusal(f"the Host header {host_hdr!r} does not match the request URL")
            host, addr, grant = await self._decide(u.hostname, port, connect=False)
        except Refusal as e:
            self._refuse(writer, u.hostname or target, u.port or 80, str(e))
            await writer.drain()
            return
        rec = Record("allowed", host, port, addr=addr, grant=grant)
        up_r, up_w = await asyncio.open_connection(addr, port)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        keep = [(k, v) for k, v in headers if not k.startswith("proxy-") and k not in ("connection", "keep-alive")]
        up_w.write((f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in keep)
                    + "Connection: close\r\n\r\n").encode("latin-1"))
        while True:
            ev = conn.next_event()
            if ev is h11.NEED_DATA:
                data = await reader.read(65536)
                if not data:
                    break
                conn.receive_data(data)
            elif isinstance(ev, h11.Data):
                up_w.write(bytes(ev.data))
                rec.bytes_up += len(ev.data)
            else:
                break
        await up_w.drain()
        self._tunnels.setdefault(grant, set()).update({writer, up_w})
        try:
            await _pipe(up_r, writer, rec, "bytes_down")
        finally:
            self._tunnels.get(grant, set()).difference_update({writer, up_w})
            self.on_record(rec)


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


def listen_in_netns(pid: int) -> tuple[socket.socket, int]:
    """The proxy's listening socket, created inside the sandbox's network namespace by ``sandbox/netns.py``."""
    import sys

    from . import hostcmd

    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        r = hostcmd.run([sys.executable, "-I", "-m", "allium.sandbox.netns", "--pid", str(pid),
                         "--sock-fd", str(child.fileno())], pass_fds=(child.fileno(),), timeout=10)
    finally:
        child.close()
    if r.returncode != 0:
        parent.close()
        raise AlliumError("could not create the proxy socket in the sandbox: " + r.stderr.strip()[-300:])
    msg, anc, _, _ = parent.recvmsg(2, socket.CMSG_SPACE(4))
    parent.close()
    return socket.socket(fileno=struct.unpack("i", anc[0][2][:4])[0]), struct.unpack("!H", msg)[0]
