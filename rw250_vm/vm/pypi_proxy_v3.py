#!/usr/bin/env python3
"""PyPI-only HTTPS proxy for the DySec sandbox (v3 = v2 + optional raw.githubusercontent.com).

v3: if ALLOWED_HOSTS also lists raw.githubusercontent.com, that one host is allowed only to
GitHub's own range 185.199.108.0/22 (used once, to fetch the encrypted DataDog zips).

Changes from v1:
  * binds only to BIND_ADDR (default 192.168.244.1, the VMnet1 host-only address)
  * accepts only CONNECT <allowed-hostname>:443; raw IPs and other ports are refused
  * resolves the hostname itself with the Windows host's DNS, keeps only addresses
    inside Fastly ranges (PyPI's CDN), and connects to that checked IP, not the name
  * log columns: time, source IP:port, target, verdict, upstream IP
Run it as a normal user, not as administrator.
"""
import asyncio
import datetime
import ipaddress
import os
import socket
import sys

ALLOWED = {h.strip().lower() for h in os.environ.get(
    "ALLOWED_HOSTS", "pypi.org,files.pythonhosted.org").split(",") if h.strip()}
LOG = os.environ.get("PROXY_LOG", "proxy.log")
BIND = os.environ.get("BIND_ADDR", "192.168.244.1")
PORT = int(os.environ.get("PROXY_PORT", "3128"))

# Fastly public ranges (https://api.fastly.com/public-ip-list). PyPI is served by Fastly.
FASTLY = [ipaddress.ip_network(n) for n in (
    "23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24", "103.245.222.0/23",
    "103.245.224.0/24", "104.156.80.0/20", "140.248.64.0/18", "140.248.128.0/17",
    "146.75.0.0/17", "151.101.0.0/16", "157.52.64.0/18", "167.82.0.0/17",
    "167.82.128.0/20", "167.82.160.0/20", "167.82.224.0/20", "172.111.64.0/18",
    "185.31.16.0/22", "199.27.72.0/21", "199.232.0.0/16",
    "2a04:4e40::/32", "2a04:4e42::/32")]


def log(peer, target, verdict, ip="-"):
    t = datetime.datetime.now().isoformat(timespec="seconds")
    line = f"{t}\t{peer}\t{target}\t{verdict}\t{ip}\n"
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line)
    print(line, end="", flush=True)


def is_raw_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


GITHUB_RAW = [ipaddress.ip_network("185.199.108.0/22")]


async def resolve_checked(host):
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    ranges = GITHUB_RAW if host == "raw.githubusercontent.com" else FASTLY
    for fam, _, _, _, addr in infos:
        ip = ipaddress.ip_address(addr[0])
        if ip.is_global and any(ip in n for n in ranges):
            return addr[0]
    return None


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def deny(writer, code=b"403 Forbidden"):
    try:
        writer.write(b"HTTP/1.1 " + code + b"\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
    finally:
        writer.close()


async def handle(reader, writer):
    peer = writer.get_extra_info("peername")
    peer = f"{peer[0]}:{peer[1]}" if peer else "?"   # source port lets you match tcpstates LPORT
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
    except Exception:
        writer.close()
        return
    first = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = first.split()
    if len(parts) < 2 or parts[0].upper() != "CONNECT":
        log(peer, first[:200], "DENY_NOT_CONNECT")
        return await deny(writer)
    target = parts[1]
    host, _, port = target.rpartition(":")
    host = host.strip("[]").lower().rstrip(".")
    if is_raw_ip(host):
        log(peer, target, "DENY_RAW_IP")
        return await deny(writer)
    if port != "443":
        log(peer, target, "DENY_PORT")
        return await deny(writer)
    if host not in ALLOWED:
        log(peer, target, "DENY_HOST")
        return await deny(writer)
    try:
        ip = await asyncio.wait_for(resolve_checked(host), 15)
    except Exception as e:
        log(peer, target, f"DNS_FAIL {type(e).__name__}")
        return await deny(writer, b"502 Bad Gateway")
    if ip is None:
        log(peer, target, "DENY_NOT_FASTLY")
        return await deny(writer)
    try:
        r2, w2 = await asyncio.wait_for(asyncio.open_connection(ip, 443), 30)
    except Exception as e:
        log(peer, target, f"UPSTREAM_FAIL {type(e).__name__}", ip)
        return await deny(writer, b"502 Bad Gateway")
    log(peer, target, "ALLOW", ip)
    writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
    await writer.drain()
    await asyncio.gather(pipe(reader, w2), pipe(r2, writer))


async def main():
    server = await asyncio.start_server(handle, BIND, PORT)
    print(f"proxy on {BIND}:{PORT}, allowed: {sorted(ALLOWED)}, log: {LOG}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        sys.exit(asyncio.run(main()))
    except KeyboardInterrupt:
        pass
