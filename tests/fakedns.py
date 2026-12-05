"""A tiny scriptable DNS server for tests: UDP and TCP on one local port. Not shipped in the package."""
import socket
import socketserver
import struct
import threading

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "DS": 43, "DNSKEY": 48, "CAA": 257}
RC = {"NOERROR": 0, "SERVFAIL": 2, "NXDOMAIN": 3, "REFUSED": 5}


def name_wire(name):
    out = b""
    for label in name.rstrip(".").split(".") if name.rstrip(".") else []:
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def rdata(rtype, value):
    if rtype == "A":
        return socket.inet_aton(value)
    if rtype == "AAAA":
        return socket.inet_pton(socket.AF_INET6, value)
    if rtype in ("NS", "CNAME", "PTR"):
        return name_wire(value)
    if rtype == "MX":
        return struct.pack(">H", value[0]) + name_wire(value[1])
    if rtype == "TXT":
        data = value.encode()
        chunks = [data[i:i + 255] for i in range(0, len(data), 255)] or [b""]
        return b"".join(bytes([len(c)]) + c for c in chunks)
    if rtype == "SOA":
        m, r, serial, refresh, retry, expire, minimum = value
        return name_wire(m) + name_wire(r) + struct.pack(">IiiiI", serial, refresh, retry, expire, minimum)
    if rtype == "CAA":
        flags, tag, val = value
        return bytes([flags, len(tag)]) + tag.encode() + val.encode()
    if rtype == "DS":
        tag, alg, dtype, digest = value
        return struct.pack(">HBB", tag, alg, dtype) + bytes.fromhex(digest)
    if rtype == "DNSKEY":
        flags, alg, keylen = value
        return struct.pack(">HBB", flags, 3, alg) + b"\x01" * keylen
    raise ValueError(rtype)


class Zone:
    """records: {(name, TYPE): [(ttl, value), ...]}. Behavior knobs make a server misbehave on purpose.
    servfail_names is a collection of (name, TYPE) pairs that answer SERVFAIL."""

    def __init__(self, records, aa=True, rcode="NOERROR", refuse=False, truncate_udp=False, ad=False,
                 servfail_names=()):
        self.records = {(n.lower(), t): v for (n, t), v in records.items()}
        self.aa, self.rcode, self.refuse, self.truncate_udp, self.ad = aa, rcode, refuse, truncate_udp, ad
        self.servfail_names = set(servfail_names)
        self.queries = []

    def names(self):
        return {n for n, _ in self.records}

    def answer(self, packet, udp):
        qid = struct.unpack(">H", packet[:2])[0]
        pos = 12
        labels = []
        while packet[pos]:
            labels.append(packet[pos + 1:pos + 1 + packet[pos]].decode())
            pos += 1 + packet[pos]
        qname = ".".join(labels).lower()
        qtype, qclass = struct.unpack(">HH", packet[pos + 1:pos + 5])
        question = packet[12:pos + 5]
        tname = {v: k for k, v in TYPES.items()}.get(qtype, "?")
        self.queries.append((qname, tname))
        rd = bool(struct.unpack(">H", packet[2:4])[0] & 0x0100)
        if self.refuse:
            return struct.pack(">HHHHHH", qid, 0x8000 | 5, 1, 0, 0, 0) + question
        if (qname, tname) in self.servfail_names:
            return struct.pack(">HHHHHH", qid, 0x8000 | 2, 1, 0, 0, 0) + question
        flags = 0x8000 | (0x0400 if self.aa else 0) | (0x0100 if rd else 0) | 0x0080 | (0x0020 if self.ad else 0)
        answers = []
        chain = qname
        for _ in range(5):  # follow a CNAME the way a recursive resolver would
            hit = self.records.get((chain, tname))
            if hit:
                answers += [(chain, tname, ttl, val) for ttl, val in hit]
                break
            cn = self.records.get((chain, "CNAME"))
            if cn and tname != "CNAME":
                answers.append((chain, "CNAME", cn[0][0], cn[0][1]))
                chain = cn[0][1].lower()
            else:
                break
        authority = []
        rcode = RC[self.rcode]
        if not answers and not rcode:
            if qname not in self.names() and not any(n.endswith("." + qname) for n in self.names()):
                rcode = 3 if self.rcode == "NOERROR" else rcode
            soa = [(n, "SOA", ttl, v) for (n, t), vals in self.records.items() if t == "SOA" for ttl, v in vals][:1]
            authority = soa
        if udp and self.truncate_udp and answers:
            return struct.pack(">HHHHHH", qid, flags | 0x0200 | rcode, 1, 0, 0, 0) + question
        body = b""
        for n, t, ttl, v in answers + authority:
            r = rdata(t, v)
            body += name_wire(n) + struct.pack(">HHIH", TYPES[t], 1, ttl, len(r)) + r
        return struct.pack(">HHHHHH", qid, flags | rcode, 1, len(answers), len(authority), 0) + question + body


class _UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        out = self.server.zone.answer(data, True)
        if out:
            sock.sendto(out, self.client_address)


class _TCP(socketserver.BaseRequestHandler):
    def handle(self):
        head = self.request.recv(2)
        if len(head) < 2:
            return
        need = struct.unpack(">H", head)[0]
        data = b""
        while len(data) < need:
            chunk = self.request.recv(need - len(data))
            if not chunk:
                return
            data += chunk
        out = self.server.zone.answer(data, False)
        self.request.sendall(struct.pack(">H", len(out)) + out)


class _UDPServer(socketserver.ThreadingUDPServer):
    daemon_threads = True


class _TCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class FakeDns:
    """Context manager serving one Zone over UDP (and TCP). host/port can be pinned so several
    servers share a port on different loopback addresses (127.0.0.2, 127.0.0.3, ...)."""

    def __init__(self, zone, tcp=True, host="127.0.0.1", port=0):
        self.zone, self.with_tcp, self.host, self.port = zone, tcp, host, port
        self.udp = self.tcp = None

    def __enter__(self):
        for _ in range(50):
            self.udp = _UDPServer((self.host, self.port), _UDP)
            self.port = self.udp.server_address[1]
            if not self.with_tcp:
                break
            try:
                self.tcp = _TCPServer((self.host, self.port), _TCP)
                break
            except OSError:
                self.udp.server_close()
                if self.port:
                    raise
        else:
            raise RuntimeError("no free port")
        self.udp.zone = self.zone
        threading.Thread(target=self.udp.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        if self.tcp:
            self.tcp.zone = self.zone
            threading.Thread(target=self.tcp.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        return self

    def __exit__(self, *exc):
        for s in (self.udp, self.tcp):
            if s:
                s.shutdown()
                s.server_close()
