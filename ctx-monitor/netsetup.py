"""Give the sandbox a default route to a 'sinkhole' container.

The sandbox sits on an internal Docker network with no default route, so a
connection to an outside IP fails inside the kernel ("network unreachable")
before any packet is sent, and the packet logger would never see it.

This script runs once, in a short-lived helper container that shares the
sandbox's network namespace, and adds `default via <sinkhole-ip>`. The
sinkhole is a container on the same internal network with IP forwarding
off, so packets sent to it are simply dropped. Nothing is forwarded, and the
internal network has no way out anyway, but the packets now leave the
sandbox's interface where the packet logger sees them (destination and port).

Uses raw netlink from the standard library, so no iproute2 is needed.

Usage: python netsetup.py <gateway-ipv4>
"""

import errno
import ipaddress
import socket
import struct
import sys

NETLINK_ROUTE = 0
RTM_NEWROUTE = 24
NLM_F_REQUEST, NLM_F_ACK, NLM_F_EXCL, NLM_F_CREATE = 0x1, 0x4, 0x200, 0x400
NLMSG_ERROR = 2
RTA_GATEWAY = 5
RT_TABLE_MAIN, RTPROT_BOOT, RT_SCOPE_UNIVERSE, RTN_UNICAST = 254, 3, 0, 1


def _attr(kind: int, payload: bytes) -> bytes:
    length = 4 + len(payload)
    return struct.pack("HH", length, kind) + payload + b"\0" * (((length + 3) & ~3) - length)


def add_default_route(gateway: str) -> None:
    gw = ipaddress.IPv4Address(gateway)
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)
    sock.bind((0, 0))
    rtmsg = struct.pack("BBBBBBBBI", socket.AF_INET, 0, 0, 0, RT_TABLE_MAIN, RTPROT_BOOT,
                        RT_SCOPE_UNIVERSE, RTN_UNICAST, 0)
    body = rtmsg + _attr(RTA_GATEWAY, gw.packed)
    flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
    sock.send(struct.pack("IHHII", 16 + len(body), RTM_NEWROUTE, flags, 1, 0) + body)
    data = sock.recv(65536)
    rtype = struct.unpack("IHHII", data[:16])[1]
    if rtype == NLMSG_ERROR:
        err = struct.unpack("i", data[16:20])[0]
        if err != 0:
            raise OSError(-err, f"adding default route failed: {errno.errorcode.get(-err, err)}")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    add_default_route(sys.argv[1])
    print(f"default route via {sys.argv[1]} ready")
    return 0


if __name__ == "__main__":
    sys.exit(main())
