"""Parse the network evidence collected from the sandbox.

Two sources:
- the logging proxy (JSON lines): every HTTP/HTTPS request that went through it
- the packet logger in the sandbox's network namespace (JSON lines): DNS
  lookups and any connection attempt that tried to bypass the proxy
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

@dataclass
class NetworkSummary:
    proxy_requests: list[dict] = field(default_factory=list)
    dns_queries: list[str] = field(default_factory=list)
    direct_attempts: list[dict] = field(default_factory=list)
    overflow: list[str] = field(default_factory=list)  # which logger hit its limit

    @property
    def blocked(self) -> list[dict]:
        return [r for r in self.proxy_requests if r.get("allowed") is False]

    @property
    def allowed(self) -> list[dict]:
        return [r for r in self.proxy_requests if r.get("allowed") is True]


def parse_proxy_log(text: str) -> list[dict]:
    return [ev for ev in _json_lines(text) if ev.get("kind") == "proxy" and "allowed" in ev]


def _json_lines(text: str):
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def parse_packets(text: str, proxy_ips: set[str]) -> tuple[list[str], list[dict]]:
    """Return (dns_queries, direct_attempts) from the packet logger output.

    A direct attempt is an outgoing new TCP connection, UDP datagram or ICMP
    packet to anything other than the proxy or loopback.
    """
    dns: list[str] = []
    direct: dict[tuple, dict] = {}
    for ev in _json_lines(text):
        if ev.get("kind") == "dns":
            name = str(ev.get("name", "")).rstrip(".")
            if name and name not in dns:
                dns.append(name)
        elif ev.get("kind") == "conn":
            dst = str(ev.get("dst", ""))
            if dst in proxy_ips or dst.startswith("127.") or dst == "::1":
                continue
            key = (dst, ev.get("port"), ev.get("proto"))
            if key not in direct:
                direct[key] = {"dst": dst, "port": ev.get("port"), "proto": ev.get("proto"),
                               "count": 0, "first_ts": ev.get("ts")}
            direct[key]["count"] += 1
    return dns, list(direct.values())


# Ignore lookups that the sandbox's own plumbing makes.
_INFRA_NAMES = {"safeclone-proxy"}


def summarize(proxy_log: str, packet_log: str, proxy_ips: set[str]) -> NetworkSummary:
    dns, direct = parse_packets(packet_log, proxy_ips)
    overflow = []
    if any(ev.get("kind") in ("sniffer_overflow", "sniffer_drops") for ev in _json_lines(packet_log)):
        overflow.append("packet logger")
    if any(ev.get("kind") == "proxy_overflow" for ev in _json_lines(proxy_log)):
        overflow.append("proxy")
    # A log that lost its first line was rotated or tampered with: evidence is missing.
    if not any(ev.get("kind") == "proxy_start" for ev in _json_lines(proxy_log)):
        overflow.append("proxy (start of log missing)")
    if not any(ev.get("kind") == "sniffer_start" for ev in _json_lines(packet_log)):
        overflow.append("packet logger (start of log missing)")
    dns = [d for d in dns if d not in _INFRA_NAMES and not d.startswith("safeclone-proxy.")]
    return NetworkSummary(proxy_requests=parse_proxy_log(proxy_log), dns_queries=dns, direct_attempts=direct,
                          overflow=overflow)
