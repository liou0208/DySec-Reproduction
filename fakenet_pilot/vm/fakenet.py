#!/usr/bin/env python3
"""Fake internet for the DySec sandbox containers (runs as root on the VM).

DNS  on GW:53/udp  : every A query is answered with GW, so any hostname "resolves".
Sink on GW:8080/tcp: iptables DNATs every container TCP connection (except the PyPI proxy)
                     here. It logs the original destination (SO_ORIGINAL_DST), the TLS SNI or
                     HTTP Host/request line, answers HTTP with an empty 200 and closes TLS.
Nothing is forwarded anywhere: this is a sinkhole, not a relay.
Log: one JSON object per line in FAKENET_LOG.
"""
import datetime
import json
import os
import socket
import socketserver
import struct
import threading

GW = os.environ.get("FAKENET_GW", "172.30.0.1")
LOG = os.environ.get("FAKENET_LOG", "/opt/dysec_rw/rerun3000/vm_mal/pilot_fakenet/fakenet.log")
LOCK = threading.Lock()


def log(**kv):
    kv = {"time": datetime.datetime.utcnow().isoformat(timespec="seconds") + "Z", **kv}
    with LOCK, open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(kv, ensure_ascii=False) + "\n")


def qname(data, off=12):
    labels = []
    while off < len(data):
        n = data[off]
        if n == 0:
            return ".".join(labels), off + 1
        if n & 0xC0:
            return ".".join(labels), off + 2
        labels.append(data[off + 1:off + 1 + n].decode("latin-1"))
        off += 1 + n
    return ".".join(labels), off


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        try:
            name, end = qname(data)
            qtype = struct.unpack(">H", data[end:end + 2])[0]
            question = data[12:end + 4]
            answer = b""
            if qtype == 1:  # A
                answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(GW)
            hdr = data[:2] + b"\x81\x80" + struct.pack(">HHHH", 1, 1 if answer else 0, 0, 0)
            sock.sendto(hdr + question + answer, self.client_address)
            log(kind="dns", src=self.client_address[0], name=name, qtype=qtype)
        except Exception as e:
            log(kind="dns_error", src=self.client_address[0], error=repr(e))


def sni(data):
    """Server name from a TLS ClientHello, or None."""
    try:
        if data[0] != 0x16 or data[5] != 0x01:
            return None
        p = 9 + 2 + 32
        p += 1 + data[p]                                    # session id
        p += 2 + struct.unpack(">H", data[p:p + 2])[0]      # cipher suites
        p += 1 + data[p]                                    # compression
        end = p + 2 + struct.unpack(">H", data[p:p + 2])[0]
        p += 2
        while p + 4 <= end:
            et, el = struct.unpack(">HH", data[p:p + 4])
            if et == 0:
                n = struct.unpack(">H", data[p + 7:p + 9])[0]
                return data[p + 9:p + 9 + n].decode("latin-1")
            p += 4 + el
    except Exception:
        pass
    return None


class Sink(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        dst = "?"
        try:
            raw = s.getsockopt(socket.SOL_IP, 80, 16)       # SO_ORIGINAL_DST
            port, ip = struct.unpack(">H", raw[2:4])[0], socket.inet_ntoa(raw[4:8])
            dst = f"{ip}:{port}"
        except Exception:
            pass
        s.settimeout(5)
        try:
            data = s.recv(4096)
        except Exception:
            data = b""
        rec = {"kind": "tcp", "src": self.client_address[0], "orig_dst": dst, "bytes": len(data)}
        name = sni(data) if data else None
        if name:
            rec.update(proto="tls", sni=name)
        elif data[:8].split(b" ")[0] in (b"GET", b"POST", b"PUT", b"HEAD", b"DELETE", b"OPTIONS", b"PATCH"):
            lines = data.split(b"\r\n")
            rec.update(proto="http", request=lines[0][:300].decode("latin-1"))
            for l in lines[1:]:
                if l.lower().startswith(b"host:"):
                    rec["host"] = l[5:].strip()[:200].decode("latin-1")
            try:
                s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except Exception:
                pass
        else:
            rec.update(proto="other", head=data[:64].hex())
        log(**rec)


class TS(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


class US(socketserver.ThreadingMixIn, socketserver.UDPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    threading.Thread(target=US((GW, 53), DNS).serve_forever, daemon=True).start()
    print(f"fakenet DNS {GW}:53, sink {GW}:8080, log {LOG}", flush=True)
    TS((GW, 8080), Sink).serve_forever()
