"""Logging HTTP/HTTPS forward proxy for the safeclone sandbox.

Every request the sandbox makes through the proxy is written to stdout as one
JSON object per line. Requests to hosts on the allowlist are forwarded;
everything else is refused with 403 and logged as blocked.

Only the standard library is used so the image stays small and auditable.
"""

import asyncio
import ipaddress
import json
import os
import re
import socket
import sys
import time

LISTEN_PORT = int(os.environ.get("SAFECLONE_PROXY_PORT", "3128"))
ALLOW_FILE = os.environ.get("SAFECLONE_ALLOW_FILE", "/run/safeclone/allow")
ENV_ALLOW = os.environ.get("SAFECLONE_ALLOW", "")
# Only for the test suite, which uses a git server on a private network and port 8080.
UNSAFE_TEST_UPSTREAM = os.environ.get("SAFECLONE_UNSAFE_TEST_UPSTREAM") == "1"
IDLE_TIMEOUT = 300
MAX_HEADER = 64 * 1024


MAX_KEYS = 20000
_seen = set()


def log_request(**event):
    """Log each distinct (phase, method, host, port, allowed) once.

    Repeated requests cannot push earlier evidence out of the size-capped
    log. If an absurd number of distinct requests arrives, one overflow event
    is written and the report treats the run as FAIL.
    """
    key = (event.get("phase"), event.get("method"), event.get("host"), event.get("port"), event.get("allowed"))
    if key in _seen:
        return
    if len(_seen) >= MAX_KEYS:
        if "overflow" not in _seen:
            _seen.add("overflow")
            log(kind="proxy_overflow", limit=MAX_KEYS)
        return
    _seen.add(key)
    log(**event)


def log(**event):
    event["ts"] = round(time.time(), 3)
    sys.stdout.write(json.dumps(event) + "\n")
    sys.stdout.flush()


def current_policy():
    """Return (phase, rules). The host CLI rewrites ALLOW_FILE between phases."""
    try:
        with open(ALLOW_FILE) as fh:
            text = fh.read()
    except OSError:
        return "initial", [h.strip().lower() for h in ENV_ALLOW.split(",") if h.strip()]
    phase = "unknown"
    rules = []
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        if ln.startswith("phase="):
            phase = ln[6:]
        else:
            rules.append(ln.lower())
    return phase, rules


def host_allowed(host: str, rules) -> bool:
    host = host.lower().rstrip(".")
    for rule in rules:
        if rule.startswith("*."):
            base = rule[2:]
            if host == base or host.endswith("." + base):
                return True
        elif host == rule:
            return True
    return False


def split_host_port(hostport: str, default_port: int):
    if hostport.startswith("["):  # [ipv6]:port
        end = hostport.find("]")
        host = hostport[1:end]
        rest = hostport[end + 1:]
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if hostport.count(":") == 1:
        host, port = hostport.split(":")
        return host, int(port)
    return hostport, default_port


async def pipe(reader, writer):
    try:
        while True:
            data = await asyncio.wait_for(reader.read(65536), IDLE_TIMEOUT)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def refuse(writer, code=403, reason="Forbidden"):
    body = b"Blocked by safeclone sandbox\n"
    writer.write(
        f"HTTP/1.1 {code} {reason}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
        + body
    )
    try:
        await writer.drain()
    finally:
        writer.close()


_TOKEN = re.compile(r"^[\x21-\x7e]{1,8192}$")
_HOSTNAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,62})(\.[a-z0-9]([a-z0-9-]{0,62}))*\.?$")


async def resolve_checked(host: str, port: int):
    """Resolve host and return one IP that is safe to connect to.

    Refuses loopback, private, link-local, CGNAT, multicast and reserved
    addresses, so an allowed name cannot be pointed (via attacker-controlled
    DNS) at the Docker host, the LAN or a cloud metadata service. The proxy
    then connects to this exact IP, so a second lookup cannot differ.
    """
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    for family, _, _, _, sockaddr in infos:
        ip = ipaddress.ip_address(sockaddr[0].split("%")[0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if UNSAFE_TEST_UPSTREAM or ip.is_global:
            return str(ip)
    raise PermissionError(f"{host} resolves only to non-public addresses")


async def handle(reader, writer):
    """Wrapper: never let a client error reach asyncio's default handler,
    which would print a traceback into the (size-capped) log."""
    try:
        await _handle(reader, writer)
    except Exception:
        try:
            writer.close()
        except Exception:
            pass


async def _handle(reader, writer):
    peer = writer.get_extra_info("peername")
    client = peer[0] if peer else None
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
    except Exception:
        writer.close()
        return
    if len(head) > MAX_HEADER:
        await refuse(writer, 431, "Request Header Fields Too Large")
        return

    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or not all(_TOKEN.match(p) for p in parts):
        log_request(kind="proxy", phase=current_policy()[0], method="?", host="(malformed request)", port=0,
                    allowed=False, client=client)
        await refuse(writer, 400, "Bad Request")
        return
    method, target, version = parts
    connect = method.upper() == "CONNECT"

    if connect:
        hostport, path = target, ""
    elif target.lower().startswith("http://"):
        hostport, _, path = target[7:].partition("/")
        path = "/" + path
    else:
        await refuse(writer, 400, "Bad Request")
        return
    try:
        host, port = split_host_port(hostport, 443 if connect else 80)
    except ValueError:
        await refuse(writer, 400, "Bad Request")
        return
    host = host.lower()

    phase, rules = current_policy()
    allowed = bool(_HOSTNAME.match(host)) and host_allowed(host, rules)
    if not UNSAFE_TEST_UPSTREAM and port != (443 if connect else 80):
        allowed = False
    log_request(kind="proxy", phase=phase, method=method, host=host, port=port, path=path[:200],
                allowed=allowed, client=client)
    if not allowed:
        await refuse(writer)
        return

    try:
        ip = await asyncio.wait_for(resolve_checked(host, port), 10)
        up_r, up_w = await asyncio.wait_for(asyncio.open_connection(ip, port), 20)
    except Exception as exc:
        log_request(kind="proxy_error", phase=phase, method=method, host=host, port=port, allowed=None,
                    error=str(exc)[:300])
        await refuse(writer, 502, "Bad Gateway")
        return

    if connect:
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        await asyncio.gather(pipe(reader, up_w), pipe(up_r, writer))
        return

    # Plain HTTP: one request per connection, so every request is logged and
    # the Host header always matches the host that was checked.
    new_lines = [f"{method} {path} {version}", f"Host: {hostport}", "Connection: close"]
    for line in lines[1:]:
        if not line:
            continue
        if line.lower().startswith(("proxy-connection:", "proxy-authorization:", "host:", "connection:",
                                    "keep-alive:")):
            continue
        new_lines.append(line)
    up_w.write(("\r\n".join(new_lines) + "\r\n\r\n").encode("latin-1"))
    await up_w.drain()
    await asyncio.gather(pipe(reader, up_w), pipe(up_r, writer))


async def main():
    asyncio.get_running_loop().set_exception_handler(lambda loop, ctx: None)
    server = await asyncio.start_server(handle, "0.0.0.0", LISTEN_PORT)
    log(kind="proxy_start", port=LISTEN_PORT, unsafe_test_upstream=UNSAFE_TEST_UPSTREAM)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
