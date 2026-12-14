"""Minimal packet logger for the sandbox's network namespace.

Runs in a sidecar container that shares the sandbox's network namespace. It
reads every outgoing packet from a raw AF_PACKET socket and prints one JSON
object per line for:

- DNS queries                      {"kind": "dns", "name": ..., "qtype": ...}
- new TCP connections (SYN)        {"kind": "conn", "proto": "tcp", "dst": ..., "port": ...}
- UDP datagrams (non-DNS)          {"kind": "conn", "proto": "udp", "dst": ..., "port": ...}
- ICMP (e.g. ping, ICMP tunnels)   {"kind": "conn", "proto": "icmp", "dst": ...}

Standard library only, so it does not depend on tcpdump or libpcap.
"""

import ipaddress
import json
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
QTYPES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}
DOCKER_DNS = "127.0.0.11"
MAX_KEYS = 20000
_seen = set()


def emit_once(key, **ev):
    """Emit each distinct event once, so a flood cannot grow the log without limit."""
    if key in _seen:
        return
    if len(_seen) >= MAX_KEYS:
        if "overflow" not in _seen:
            _seen.add("overflow")
            emit(kind="sniffer_overflow", limit=MAX_KEYS)  # the report turns this into a FAIL
        return
    _seen.add(key)
    emit(**ev)


def emit(**ev):
    ev["ts"] = round(time.time(), 3)
    sys.stdout.write(json.dumps(ev) + "\n")
    sys.stdout.flush()


def parse_dns_query(payload: bytes):
    """Return (name, qtype) for a DNS query, or None."""
    if len(payload) < 12:
        return None
    flags, qdcount = struct.unpack("!2xHH", payload[:6])
    if flags & 0x8000 or qdcount < 1:  # a response, or no question
        return None
    labels, i = [], 12
    while i < len(payload):
        n = payload[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 or i + 1 + n > len(payload) or len(labels) > 127:
            return None
        labels.append(payload[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    if not labels or i + 2 > len(payload):
        return None
    qtype = struct.unpack("!H", payload[i:i + 2])[0]
    return ".".join(labels).lower(), QTYPES.get(qtype, str(qtype))


def handle_l4(proto: int, src: str, dst: str, l4: bytes):
    if proto == 6 and len(l4) >= 14:  # TCP
        dport = struct.unpack("!H", l4[2:4])[0]
        flags = l4[13]
        if flags & 0x02 and not flags & 0x10:  # SYN without ACK: a new connection
            emit_once(("tcp", dst, dport), kind="conn", proto="tcp", src=src, dst=dst, port=dport)
    elif proto == 17 and len(l4) >= 8:  # UDP
        sport, dport = struct.unpack("!HH", l4[:4])
        payload = l4[8:]
        if dport == 53 or dst == DOCKER_DNS:
            q = parse_dns_query(payload)
            if q:
                emit_once(("dns",) + q, kind="dns", name=q[0], qtype=q[1], dst=dst)
            return
        if sport == 53 or src == DOCKER_DNS:
            return  # resolver replies
        emit_once(("udp", dst, dport), kind="conn", proto="udp", src=src, dst=dst, port=dport)
    elif proto in (1, 58):  # ICMP / ICMPv6
        emit_once(("icmp", dst), kind="conn", proto="icmp", src=src, dst=dst, port=0)
    elif proto != 6:
        emit_once((f"ip{proto}", dst), kind="conn", proto=f"ip-proto-{proto}", src=src, dst=dst, port=0)


def handle_frame(frame: bytes):
    if len(frame) < 14:
        return
    ethertype = struct.unpack("!H", frame[12:14])[0]
    ip = frame[14:]
    if ethertype == 0x0800 and len(ip) >= 20:
        ihl = (ip[0] & 0x0F) * 4
        proto = ip[9]
        src = str(ipaddress.IPv4Address(ip[12:16]))
        dst = str(ipaddress.IPv4Address(ip[16:20]))
        handle_l4(proto, src, dst, ip[ihl:])
    elif ethertype == 0x86DD and len(ip) >= 40:
        proto = ip[6]  # extension headers are not followed; good enough for logging
        src = str(ipaddress.IPv6Address(ip[8:24]))
        dst = str(ipaddress.IPv6Address(ip[24:40]))
        handle_l4(proto, src, dst, ip[40:])


SOL_PACKET = 263
PACKET_STATISTICS = 6
SO_ATTACH_FILTER = 26

# Classic BPF program run in the kernel: keep only IPv6, and IPv4 UDP, ICMP and
# TCP SYN-without-ACK. Bulk traffic (data and ACKs to the proxy) never reaches
# Python, so the logger keeps up and does not drop the packets that matter.
_BPF = [
    (0x28, 0, 0, 12),          # ldh [12]            ethertype
    (0x15, 0, 1, 0x86DD),      # jeq IPv6 ? next : +1
    (0x06, 0, 0, 0xFFFF),      # ret accept
    (0x15, 0, 9, 0x0800),      # jeq IPv4 ? next : drop
    (0x30, 0, 0, 23),          # ldb [23]            IP protocol
    (0x15, 6, 0, 17),          # UDP  -> accept
    (0x15, 5, 0, 1),           # ICMP -> accept
    (0x15, 0, 4, 6),           # TCP ? next : accept (other protocols, e.g. SCTP, are logged too)
    (0xB1, 0, 0, 14),          # ldxb 4*([14]&0xf)   IP header length
    (0x50, 0, 0, 27),          # ldb [x+27]          TCP flags
    (0x54, 0, 0, 0x12),        # and #(SYN|ACK)
    (0x15, 0, 1, 0x02),        # == SYN ? accept : drop
    (0x06, 0, 0, 0xFFFF),      # ret accept
    (0x06, 0, 0, 0),           # ret drop
]


def attach_filter(sock):
    import ctypes
    prog = b"".join(struct.pack("HBBI", *ins) for ins in _BPF)
    buf = ctypes.create_string_buffer(prog)
    fprog = struct.pack("HL", len(_BPF), ctypes.addressof(buf))
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)
    return buf  # keep alive


def main():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    try:
        keep = attach_filter(s)  # noqa: F841
    except OSError as exc:
        emit(kind="sniffer_error", error=f"bpf filter not attached: {exc}")
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    except OSError:
        pass
    s.settimeout(1.0)
    dropped_total = 0
    last_check = time.time()
    emit(kind="sniffer_start")
    while True:
        now = time.time()
        if now - last_check >= 1.0:
            last_check = now
            _, drops = struct.unpack("II", s.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
            if drops:
                dropped_total += drops
                emit(kind="sniffer_drops", dropped=dropped_total)  # the report turns this into a FAIL
        try:
            frame, addr = s.recvfrom(65535)
        except socket.timeout:
            continue
        if addr[2] != PACKET_OUTGOING:
            continue
        if addr[0] == "lo" and b"\x7f\x00\x00\x0b" not in frame[26:34]:
            continue  # on loopback only DNS to Docker's resolver (127.0.0.11) is of interest
        try:
            handle_frame(frame)
        except Exception as exc:  # never die on a malformed packet
            emit_once(("err", str(exc)[:80]), kind="sniffer_error", error=str(exc)[:200])


if __name__ == "__main__":
    main()
