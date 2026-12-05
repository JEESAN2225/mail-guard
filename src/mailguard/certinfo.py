"""Read X.509 certificates with the standard library only (no openssl, no cryptography).

Gives validity dates, subject and issuer common names, subject alternative names,
public key type and size, and the signature algorithm.
"""
from __future__ import annotations

import base64
import datetime
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

_PEM = re.compile(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S)

_OID_CN = "2.5.4.3"
_OID_SAN = "2.5.29.17"
_OID_RSA = "1.2.840.113549.1.1.1"
_OID_EC = "1.2.840.10045.2.1"
_CURVES = {"1.2.840.10045.3.1.7": 256, "1.3.132.0.34": 384, "1.3.132.0.35": 521, "1.3.132.0.10": 256}
SIG_NAMES = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
}
WEAK_SIGNATURES = ("md5WithRSAEncryption", "sha1WithRSAEncryption", "ecdsa-with-SHA1")


def _tlv(buf: bytes, pos: int) -> Tuple[int, int, int]:
    """(tag, content_start, content_end) of the element at pos."""
    tag = buf[pos]
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    if pos + length > len(buf):
        raise ValueError("truncated certificate")
    return tag, pos, pos + length


def _children(buf: bytes, start: int, end: int) -> Iterator[Tuple[int, int, int]]:
    pos = start
    while pos < end:
        tag, s, e = _tlv(buf, pos)
        yield tag, s, e
        pos = e


def _oid(raw: bytes) -> str:
    if not raw:
        return ""
    parts = [str(raw[0] // 40), str(raw[0] % 40)]
    value = 0
    for b in raw[1:]:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _time(buf: bytes, tag: int, s: int, e: int) -> datetime.datetime:
    text = buf[s:e].decode("ascii").rstrip("Z")
    if tag == 0x17:  # UTCTime YYMMDDHHMMSS
        year = int(text[:2])
        year += 2000 if year < 50 else 1900
        text = "%04d%s" % (year, text[2:])
    return datetime.datetime.strptime(text[:14], "%Y%m%d%H%M%S")


def _common_name(buf: bytes, s: int, e: int) -> str:
    for _, rs, re_ in _children(buf, s, e):
        for _, as_, ae in _children(buf, rs, re_):
            kids = list(_children(buf, as_, ae))
            if len(kids) == 2 and _oid(buf[kids[0][1]:kids[0][2]]) == _OID_CN:
                return buf[kids[1][1]:kids[1][2]].decode("utf-8", "replace")
    return ""


def _sig_oid(buf: bytes, s: int, e: int) -> str:
    for tag, cs, ce in _children(buf, s, e):
        if tag == 0x06:
            return _oid(buf[cs:ce])
    return ""


def _public_key(buf: bytes, s: int, e: int) -> Tuple[str, int]:
    """('RSA'|'EC'|'other', bits)"""
    kids = list(_children(buf, s, e))
    algo = list(_children(buf, kids[0][1], kids[0][2]))
    oid = _oid(buf[algo[0][1]:algo[0][2]])
    if oid == _OID_RSA:
        bs = kids[1][1]  # BIT STRING: first byte is unused-bit count
        _, ss, se = _tlv(buf, bs + 1)
        n_tag, ns, ne = next(iter(_children(buf, ss, se)))
        n = buf[ns:ne].lstrip(b"\x00")
        return "RSA", len(n) * 8 - (8 - n[0].bit_length()) if n else 0
    if oid == _OID_EC and len(algo) > 1 and algo[1][0] == 0x06:
        return "EC", _CURVES.get(_oid(buf[algo[1][1]:algo[1][2]]), 0)
    return "other", 0


def spki_info(der: bytes) -> Tuple[str, int]:
    """Key type and size from a DER SubjectPublicKeyInfo (what a DKIM p= tag holds)."""
    try:
        _, s, e = _tlv(der, 0)
        return _public_key(der, s, e)
    except (ValueError, IndexError):
        return "other", 0


def _san(buf: bytes, ext_start: int, ext_end: int) -> List[str]:
    """ext_start..ext_end is the content of the [3] wrapper: one SEQUENCE of Extension SEQUENCEs."""
    names: List[str] = []
    _, seq_s, seq_e = _tlv(buf, ext_start)
    for _, xs, xe in _children(buf, seq_s, seq_e):             # each Extension
        kids = list(_children(buf, xs, xe))
        if not kids or _oid(buf[kids[0][1]:kids[0][2]]) != _OID_SAN:
            continue
        octets = kids[-1]                                      # OCTET STRING holding GeneralNames
        _, gs, ge = _tlv(buf, octets[1])
        for tag, ns, ne in _children(buf, gs, ge):
            if tag == 0x82:
                names.append(buf[ns:ne].decode("ascii", "replace"))
            elif tag == 0x87 and ne - ns == 4:
                names.append(".".join(str(b) for b in buf[ns:ne]))
    return names


def _parse_der(der: bytes) -> Dict[str, Any]:
    _, cs, _ce = _tlv(der, 0)
    _, ts, te = _tlv(der, cs)
    kids = list(_children(der, ts, te))
    if kids[0][0] == 0xA0:                                     # explicit version
        kids = kids[1:]
    sigalg, issuer, validity, subject, spki = kids[1], kids[2], kids[3], kids[4], kids[5]
    times = list(_children(der, validity[1], validity[2]))
    san: List[str] = []
    for tag, s, e in kids[6:]:
        if tag == 0xA3:
            san = _san(der, s, e)
    key_type, key_bits = _public_key(der, spki[1], spki[2])
    sig = _sig_oid(der, sigalg[1], sigalg[2])
    subject_dn = der[subject[1]:subject[2]]
    issuer_dn = der[issuer[1]:issuer[2]]
    return {
        "not_before": _time(der, times[0][0], times[0][1], times[0][2]),
        "not_after": _time(der, times[1][0], times[1][1], times[1][2]),
        "subject": _common_name(der, subject[1], subject[2]),
        "issuer": _common_name(der, issuer[1], issuer[2]),
        "san": san,
        "self_signed": subject_dn == issuer_dn,
        "key_type": key_type,
        "key_bits": key_bits,
        "signature": SIG_NAMES.get(sig, sig),
    }


def parse_certificates(pem: str) -> List[Dict[str, Any]]:
    """Every certificate in a PEM text (a chain file has several). Broken ones are skipped."""
    out: List[Dict[str, Any]] = []
    for m in _PEM.finditer(pem or ""):
        try:
            out.append(_parse_der(base64.b64decode("".join(m.group(1).split()))))
        except (ValueError, IndexError, UnicodeDecodeError):
            continue
    return out


def parse_certificate(pem: str) -> Optional[Dict[str, Any]]:
    """The first certificate in a PEM text, or None."""
    certs = parse_certificates(pem)
    return certs[0] if certs else None


def parse_der_certificate(der: bytes) -> Optional[Dict[str, Any]]:
    try:
        return _parse_der(der)
    except (ValueError, IndexError, UnicodeDecodeError):
        return None


def utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


def days_left(not_after: datetime.datetime, now: Optional[datetime.datetime] = None) -> int:
    return (not_after - (now or utcnow())).days


def name_matches(pattern: str, host: str) -> bool:
    """Certificate name matching: a leading '*.' covers exactly one label."""
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if pattern == host:
        return True
    if pattern.startswith("*."):
        rest = host.split(".", 1)
        return len(rest) == 2 and rest[1] == pattern[2:]
    return False
