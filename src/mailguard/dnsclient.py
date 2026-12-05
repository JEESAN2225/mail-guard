"""A small DNS client over UDP and TCP, standard library only.

Enough to ask for A, AAAA, MX, NS, TXT, SOA, CNAME, CAA, PTR, DS and DNSKEY records and to read
the flags that matter (authoritative answer, truncated, response code, AD bit).
"""
from __future__ import annotations

import random
import socket
import struct
from typing import Any, Dict, List, Optional, Tuple

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28,
         "DS": 43, "RRSIG": 46, "DNSKEY": 48, "CAA": 257, "ANY": 255}
TYPE_NAMES = {v: k for k, v in TYPES.items()}
PORT = 53  # tests point this at a local fake server
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


class DnsError(Exception):
    """Network failure or a reply that cannot be parsed."""


# ------------------------------------------------------------------ encoding

def encode_name(name: str) -> bytes:
    out = b""
    name = name.rstrip(".")
    if name:
        for label in name.split("."):
            raw = label.encode("idna") if not label.isascii() else label.encode("ascii")
            if not raw or len(raw) > 63:
                raise ValueError("bad label in %r" % name)
            out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(name: str, qtype: str, qid: Optional[int] = None, dnssec: bool = False, rd: bool = True) -> bytes:
    qid = random.randrange(65536) if qid is None else qid
    flags = 0x0100 if rd else 0
    arcount = 1 if dnssec else 0
    packet = struct.pack(">HHHHHH", qid, flags, 1, 0, 0, arcount)
    packet += encode_name(name) + struct.pack(">HH", TYPES[qtype], 1)
    if dnssec:  # EDNS0 OPT record, 1232-byte payload, DO bit set
        packet += b"\x00" + struct.pack(">HHIH", 41, 1232, 0x00008000, 0)
    return packet


# ------------------------------------------------------------------ decoding

def read_name(buf: bytes, pos: int) -> Tuple[str, int]:
    """Return (name, position after the name). Follows compression pointers, refuses loops."""
    labels: List[str] = []
    end: Optional[int] = None
    jumps = 0
    while True:
        if pos >= len(buf):
            raise DnsError("name runs past the end of the packet")
        length = buf[pos]
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(buf):
                raise DnsError("truncated compression pointer")
            if end is None:
                end = pos + 2
            pos = ((length & 0x3F) << 8) | buf[pos + 1]
            jumps += 1
            if jumps > 20:
                raise DnsError("compression loop")
            continue
        pos += 1
        if length == 0:
            break
        labels.append(buf[pos:pos + length].decode("ascii", "replace"))
        pos += length
    return ".".join(labels), (end if end is not None else pos)


def _txt(rdata: bytes) -> str:
    parts, i = [], 0
    while i < len(rdata):
        n = rdata[i]
        parts.append(rdata[i + 1:i + 1 + n].decode("utf-8", "replace"))
        i += 1 + n
    return "".join(parts)


def parse_rdata(rtype: int, buf: bytes, start: int, length: int) -> Any:
    rdata = buf[start:start + length]
    if rtype == 1 and length == 4:
        return socket.inet_ntoa(rdata)
    if rtype == 28 and length == 16:
        return socket.inet_ntop(socket.AF_INET6, rdata)
    if rtype in (2, 5, 12):
        return read_name(buf, start)[0]
    if rtype == 15:
        return (struct.unpack(">H", rdata[:2])[0], read_name(buf, start + 2)[0])
    if rtype == 16:
        return _txt(rdata)
    if rtype == 6:
        mname, p = read_name(buf, start)
        rname, p = read_name(buf, p)
        serial, refresh, retry, expire, minimum = struct.unpack(">IiiiI", buf[p:p + 20])
        return {"mname": mname, "rname": rname, "serial": serial, "refresh": refresh,
                "retry": retry, "expire": expire, "minimum": minimum}
    if rtype == 257 and length >= 2:
        flags, taglen = rdata[0], rdata[1]
        return {"flags": flags, "tag": rdata[2:2 + taglen].decode("ascii", "replace"),
                "value": rdata[2 + taglen:].decode("utf-8", "replace")}
    if rtype == 43 and length >= 4:
        tag, alg, digest_type = struct.unpack(">HBB", rdata[:4])
        return {"key_tag": tag, "algorithm": alg, "digest_type": digest_type, "digest": rdata[4:].hex()}
    if rtype == 48 and length >= 4:
        flags, proto, alg = struct.unpack(">HBB", rdata[:4])
        return {"flags": flags, "protocol": proto, "algorithm": alg, "key_len": len(rdata) - 4}
    return rdata.hex()


def parse_response(buf: bytes) -> Dict[str, Any]:
    if len(buf) < 12:
        raise DnsError("short reply")
    qid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", buf[:12])
    pos = 12
    for _ in range(qd):
        _, pos = read_name(buf, pos)
        pos += 4

    def records(count: int) -> List[Dict[str, Any]]:
        nonlocal pos
        out = []
        for _ in range(count):
            name, pos = read_name(buf, pos)
            if pos + 10 > len(buf):
                raise DnsError("truncated record")
            rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", buf[pos:pos + 10])
            pos += 10
            if pos + rdlen > len(buf):
                raise DnsError("record data runs past the packet")
            out.append({"name": name.lower(), "type": TYPE_NAMES.get(rtype, str(rtype)), "ttl": ttl,
                        "data": parse_rdata(rtype, buf, pos, rdlen)})
            pos += rdlen
        return out

    answers, authority = records(an), records(ns)
    return {"id": qid, "rcode": RCODES.get(flags & 0xF, str(flags & 0xF)), "aa": bool(flags & 0x0400),
            "tc": bool(flags & 0x0200), "ra": bool(flags & 0x0080), "ad": bool(flags & 0x0020),
            "answers": answers, "authority": authority}


# ------------------------------------------------------------------ transport

def system_resolvers(path: str = "/etc/resolv.conf") -> List[str]:
    found: List[str] = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver" and parts[1] not in found:
                    found.append(parts[1])
    except OSError:
        pass
    return found or ["1.1.1.1", "8.8.8.8"]


def split_server(server: str) -> Tuple[str, int]:
    """'192.0.2.1' or '192.0.2.1#5353' (dig style) -> (address, port)."""
    addr, _, port = server.partition("#")
    return addr, int(port) if port else PORT


def exchange_tcp(packet: bytes, server: str, timeout: float) -> bytes:
    addr, port = split_server(server)
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect((addr, port))
        s.sendall(struct.pack(">H", len(packet)) + packet)
        head = b""
        while len(head) < 2:
            chunk = s.recv(2 - len(head))
            if not chunk:
                raise DnsError("connection closed")
            head += chunk
        need, data = struct.unpack(">H", head)[0], b""
        while len(data) < need:
            chunk = s.recv(need - len(data))
            if not chunk:
                raise DnsError("connection closed")
            data += chunk
        return data


def query(name: str, qtype: str, server: str, timeout: float = 3.0, dnssec: bool = False,
          rd: bool = True) -> Dict[str, Any]:
    """Ask one server. Retries once, then falls back to TCP if the answer is truncated."""
    qtype = qtype.upper()
    if qtype not in TYPES:
        raise ValueError("unknown type " + qtype)
    last: Optional[Exception] = None
    for _ in range(2):
        qid = random.randrange(65536)
        packet = build_query(name, qtype, qid, dnssec, rd)
        addr, port = split_server(server)
        fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
        try:
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.sendto(packet, (addr, port))
                while True:
                    data, _addr = s.recvfrom(4096)
                    if len(data) >= 2 and struct.unpack(">H", data[:2])[0] == qid:
                        break
            reply = parse_response(data)
            if reply["tc"]:
                reply = parse_response(exchange_tcp(packet, server, timeout))
            return reply
        except (OSError, DnsError) as e:
            last = e
    raise DnsError("%s did not answer for %s %s: %s" % (server, qname(name), qtype, last or "timeout"))


def qname(name: str) -> str:
    return name.rstrip(".").lower()


class Resolver:
    """Recursive lookups through one resolver, plus direct questions to authoritative servers."""

    def __init__(self, server: Optional[str] = None, timeout: float = 3.0) -> None:
        self.server = server or system_resolvers()[0]
        self.timeout = timeout
        self._cache: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    def ask(self, name: str, qtype: str, server: Optional[str] = None, dnssec: bool = False,
            rd: bool = True) -> Dict[str, Any]:
        srv = server or self.server
        key = (qname(name), qtype.upper(), srv + ("|d" if dnssec else "") + ("" if rd else "|nr"))
        if key not in self._cache:
            self._cache[key] = query(name, qtype, srv, self.timeout, dnssec, rd)
        return self._cache[key]

    def records(self, name: str, qtype: str, server: Optional[str] = None) -> List[Dict[str, Any]]:
        """Answer records of the requested type only (CNAME hops are followed by the resolver)."""
        reply = self.ask(name, qtype, server)
        return [r for r in reply["answers"] if r["type"] == qtype.upper()]

    def values(self, name: str, qtype: str, server: Optional[str] = None) -> List[Any]:
        return [r["data"] for r in self.records(name, qtype, server)]


def resolve_host(name: str, timeout: float = 3.0) -> List[str]:
    """IPv4 and IPv6 addresses through the system resolver (what a program on this box would get)."""
    try:
        infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return []
    return sorted({i[4][0] for i in infos})


def reverse_name(ip: str) -> str:
    """The PTR lookup name for an address."""
    if ":" in ip:
        packed = socket.inet_pton(socket.AF_INET6, ip)
        nibbles = "".join("%02x" % b for b in packed)
        return ".".join(reversed(nibbles)) + ".ip6.arpa"
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
