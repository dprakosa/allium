"""Spike S3 helper: create a listening TCP socket *inside* a sandbox's network namespace and hand its fd to the
controller over SCM_RIGHTS. The socket keeps its namespace; the proxy logic stays in the controller.

    python -I spikes/netns_listen.py --pid P --sock-fd N

Run in a fresh single-threaded interpreter (setns(CLONE_NEWUSER) refuses multithreaded callers). Standalone:
imports only the stdlib, because -I does not put the script's directory on sys.path.
"""

import argparse
import fcntl
import os
import socket
import struct

NS_GET_USERNS = 0xB701


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--sock-fd", type=int, required=True)
    a = ap.parse_args()
    chan = socket.socket(fileno=a.sock_fd)
    net = os.open(f"/proc/{a.pid}/ns/net", os.O_RDONLY)
    owner = fcntl.ioctl(net, NS_GET_USERNS)          # the user namespace that owns the sandbox's netns
    os.setns(owner, os.CLONE_NEWUSER)
    os.setns(net, os.CLONE_NEWNET)
    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lst.bind(("127.0.0.1", 0))
    lst.listen(64)
    port = lst.getsockname()[1]
    chan.sendmsg([struct.pack("!H", port)], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", lst.fileno()))])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
