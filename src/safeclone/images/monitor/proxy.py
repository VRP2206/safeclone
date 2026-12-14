"""Logging HTTP/HTTPS forward proxy for the safeclone sandbox.

Every request the sandbox makes through the proxy is written to stdout as one
JSON object per line. Requests to hosts on the allowlist are forwarded;
everything else is refused with 403 and logged as blocked.

Only the standard library is used so the image stays small and auditable.
"""

import asyncio
import json
import os
import sys
import time

LISTEN_PORT = int(os.environ.get("SAFECLONE_PROXY_PORT", "3128"))
ALLOW_FILE = os.environ.get("SAFECLONE_ALLOW_FILE", "/run/safeclone/allow")
ENV_ALLOW = os.environ.get("SAFECLONE_ALLOW", "")
IDLE_TIMEOUT = 300
MAX_HEADER = 64 * 1024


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


async def handle(reader, writer):
    peer = writer.get_extra_info("peername")
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
    except Exception:
        writer.close()
        return
    if len(head) > MAX_HEADER:
        await refuse(writer, 431, "Request Header Fields Too Large")
        return

    lines = head.decode("latin-1").split("\r\n")
    try:
        method, target, version = lines[0].split(" ", 2)
    except ValueError:
        await refuse(writer, 400, "Bad Request")
        return

    if method.upper() == "CONNECT":
        try:
            host, port = split_host_port(target, 443)
        except ValueError:
            await refuse(writer, 400, "Bad Request")
            return
        phase, rules = current_policy()
        allowed = host_allowed(host, rules)
        log(kind="proxy", phase=phase, method="CONNECT", host=host, port=port, allowed=allowed,
            client=peer[0] if peer else None)
        if not allowed:
            await refuse(writer)
            return
        try:
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(host, port), 20)
        except Exception as exc:
            log(kind="proxy", method="CONNECT", host=host, port=port, error=str(exc))
            await refuse(writer, 502, "Bad Gateway")
            return
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        await asyncio.gather(pipe(reader, up_w), pipe(up_r, writer))
        return

    # Plain HTTP: absolute-form request target, e.g. GET http://host/path HTTP/1.1
    if not target.lower().startswith("http://"):
        await refuse(writer, 400, "Bad Request")
        return
    rest = target[7:]
    hostport, _, path = rest.partition("/")
    try:
        host, port = split_host_port(hostport, 80)
    except ValueError:
        await refuse(writer, 400, "Bad Request")
        return
    phase, rules = current_policy()
    allowed = host_allowed(host, rules)
    log(kind="proxy", phase=phase, method=method, host=host, port=port, path="/" + path[:200],
        allowed=allowed, client=peer[0] if peer else None)
    if not allowed:
        await refuse(writer)
        return
    try:
        up_r, up_w = await asyncio.wait_for(asyncio.open_connection(host, port), 20)
    except Exception as exc:
        log(kind="proxy", method=method, host=host, port=port, error=str(exc))
        await refuse(writer, 502, "Bad Gateway")
        return
    new_lines = [f"{method} /{path} {version}"]
    for line in lines[1:]:
        if line.lower().startswith(("proxy-connection:", "proxy-authorization:")):
            continue
        new_lines.append(line)
    up_w.write("\r\n".join(new_lines).encode("latin-1"))
    await up_w.drain()
    await asyncio.gather(pipe(reader, up_w), pipe(up_r, writer))


async def main():
    server = await asyncio.start_server(handle, "0.0.0.0", LISTEN_PORT)
    log(kind="proxy_start", port=LISTEN_PORT)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
