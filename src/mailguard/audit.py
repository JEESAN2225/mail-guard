"""mail-guard: read-only email authentication check for a domain.

Reads SPF (including the 10-lookup limit), DMARC, DKIM keys, MTA-STS, TLS-RPT and the MX hosts
through DNS. Sends no mail.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import ipaddress
import re
import sys
import time
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Set, Tuple

from . import __version__
from .certinfo import spki_info
from .dnsclient import DnsError, Resolver, qname
from .report import Audit, add_output_args, build_report, emit, short_list, split_list

A_SPF = "SPF"
A_DMARC = "DMARC"
A_DKIM = "DKIM"
A_MX = "Mail servers"
A_TLS = "Transport security"

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$")
COMMON_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "k2", "dkim", "mail", "s1", "s2",
                    "mandrill", "mxvault", "smtp", "everlytickey1", "zoho", "protonmail", "cm", "scph1118")
MAX_SPF_LOOKUPS = 10
POLICY_URL = "https://mta-sts.%s/.well-known/mta-sts.txt"


def add_arguments(p: argparse.ArgumentParser) -> None:
    p.add_argument("domain", help="domain whose mail setup to check, for example example.com")
    p.add_argument("--dkim-selector", action="append", default=[], metavar="NAME",
                   help="DKIM selector to test (repeatable). Without it, 18 common selectors are tried")
    p.add_argument("--sends-no-mail", action="store_true", help="the domain never sends mail: expect a null SPF and p=reject DMARC")
    p.add_argument("--resolver", metavar="IP", help="recursive resolver to use (default: first in /etc/resolv.conf)")
    p.add_argument("--timeout", type=float, default=3.0, metavar="SEC", help="per-query timeout (default 3)")
    p.add_argument("--no-network", action="store_true", help="DNS only: do not fetch the MTA-STS policy over HTTPS")
    add_output_args(p)


def normalize_domain(text: str) -> str:
    d = text.strip().lower().rstrip(".")
    if "@" in d:
        d = d.rsplit("@", 1)[1]
    if "://" in d:
        d = d.split("://", 1)[1].split("/", 1)[0]
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("not a domain name: " + text)
    if not DOMAIN_RE.match(d):
        raise ValueError("not a domain name: " + text)
    return d


# ---------------------------------------------------------------------------- parsing

def parse_tags(text: str) -> Dict[str, str]:
    """'v=DMARC1; p=none; rua=mailto:a@b' -> {'v': 'DMARC1', 'p': 'none', ...} (keys lower-cased)."""
    out: Dict[str, str] = {}
    for part in text.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out.setdefault(k.strip().lower(), v.strip())
    return out


def parse_spf(record: str) -> List[Tuple[str, str, str]]:
    """[(qualifier, mechanism, argument)] for every term after v=spf1. Modifiers get qualifier '='."""
    terms = []
    for tok in record.split()[1:]:
        if re.match(r"^[a-zA-Z][\w.-]*=", tok):
            name, val = tok.split("=", 1)
            terms.append(("=", name.lower(), val))
            continue
        q = "+"
        if tok[0] in "+-~?":
            q, tok = tok[0], tok[1:]
        mech, _, arg = tok.partition(":")
        if "/" in mech:  # a/24, mx/24: dual-cidr with no domain
            mech, _, cidr = mech.partition("/")
            arg = "/" + cidr
        terms.append((q, mech.lower(), arg))
    return terms


def spf_records(texts: List[str]) -> List[str]:
    return [t for t in texts if t.lower().startswith("v=spf1")]


def count_spf_lookups(res: Resolver, domain: str, depth: int = 0, seen: Optional[Set[str]] = None
                      ) -> Tuple[int, List[str], List[str]]:
    """(lookups, problems, include_chain) following include and redirect. Void lookups are reported."""
    seen = seen if seen is not None else set()
    problems: List[str] = []
    chain: List[str] = []
    if domain in seen:
        return 0, ["loop at " + domain], chain
    seen.add(domain)
    if depth > 10:
        return 0, ["nesting deeper than 10 levels"], chain
    try:
        recs = spf_records([str(t) for t in res.values(domain, "TXT")])
    except DnsError:
        return 0, ["lookup of %s failed" % domain], chain
    if not recs:
        return 0, ["%s has no SPF record" % domain], chain
    if len(recs) > 1:
        problems.append("%s has %d SPF records" % (domain, len(recs)))
    lookups = 0
    for q, mech, arg in parse_spf(recs[0]):
        if mech in ("a", "mx", "ptr", "exists"):
            lookups += 1  # RFC 7208 4.6.4 counts the term, not the A lookups an mx term causes
        elif mech in ("include", "redirect"):
            lookups += 1
            if not arg:
                problems.append("empty %s in %s" % (mech, domain))
                continue
            sub, sub_problems, sub_chain = count_spf_lookups(res, arg.lower().rstrip("."), depth + 1, seen)
            lookups += sub
            problems += sub_problems
            chain += [arg] + sub_chain
    return lookups, problems, chain


def dmarc_policy_summary(tags: Dict[str, str]) -> str:
    return "p=%s%s%s" % (tags.get("p", "?"), (", sp=" + tags["sp"]) if "sp" in tags else "",
                         (", pct=" + tags["pct"]) if "pct" in tags else "")


def dkim_key_bits(tags: Dict[str, str]) -> Tuple[str, int]:
    """('rsa'|'ed25519'|'revoked'|'bad', bits) from a DKIM TXT record."""
    k = tags.get("k", "rsa").lower()
    p = re.sub(r"\s+", "", tags.get("p", ""))
    if not p:
        return "revoked", 0
    try:
        der = base64.b64decode(p, validate=True)
    except (binascii.Error, ValueError):
        return "bad", 0
    if k == "ed25519":
        return "ed25519", 256 if len(der) == 32 else 0
    ktype, bits = spki_info(der)
    if ktype != "RSA":
        return "bad", 0
    return "rsa", bits


# ---------------------------------------------------------------------------- checks

def check_spf(audit: Audit, res: Resolver, domain: str, args: argparse.Namespace, has_mx: bool) -> None:
    texts = [str(t) for t in res.values(domain, "TXT")]
    recs = spf_records(texts)
    if not recs:
        audit.fail(A_SPF, "SPF-001", "No SPF record",
                   "Anyone can send mail that claims to come from %s and receivers have no rule to reject it." % domain,
                   'Publish a TXT record on %s such as "v=spf1 mx -all" (list every server that sends your mail).' % domain)
        return
    if len(recs) > 1:
        audit.fail(A_SPF, "SPF-002", "%d SPF records on %s (only one is allowed)" % (len(recs), domain),
                   "Receivers treat several SPF records as a permanent error, so SPF fails for every message.",
                   "Merge them into a single v=spf1 record.")
        return
    rec = recs[0]
    terms = parse_spf(rec)
    audit.ok(A_SPF, "SPF-001", "SPF record found", rec if len(rec) < 160 else rec[:157] + "...")
    allmech = [(q, m) for q, m, _ in terms if m == "all"]
    redirect = [a for q, m, a in terms if q == "=" and m == "redirect"]
    if allmech:
        q = allmech[-1][0]
        if q == "+":
            audit.fail(A_SPF, "SPF-003", "SPF ends with +all: every server on the internet is allowed to send as you",
                       fix="Replace +all with -all (or ~all while you are still testing).")
        elif q == "?":
            audit.warn(A_SPF, "SPF-003", "SPF ends with ?all (neutral): it gives receivers no instruction",
                       fix="Use -all, or ~all while testing.")
        elif q == "~":
            audit.info(A_SPF, "SPF-003", "SPF ends with ~all (softfail)",
                       "Mail from unlisted servers is marked suspicious, not rejected.",
                       "Move to -all once you know every legitimate sender. DMARC p=reject does the enforcing either way.")
        else:
            audit.ok(A_SPF, "SPF-003", "SPF ends with -all (hard fail)")
        if allmech and terms[-1][1] != "all" and not (terms[-1][0] == "=" and terms[-1][1] in ("exp", "redirect")):
            audit.warn(A_SPF, "SPF-007", "Mechanisms after 'all' are never evaluated", fix="Move 'all' to the end of the record.")
    elif not redirect:
        audit.warn(A_SPF, "SPF-003", "SPF has no 'all' and no redirect",
                   "Unlisted senders get a neutral result.", "End the record with -all.")
    if any(m == "ptr" for _, m, _ in terms):
        audit.warn(A_SPF, "SPF-004", "SPF uses the 'ptr' mechanism",
                   "RFC 7208 says it must not be used: it is slow and unreliable.", "Replace it with ip4:, ip6: or include:.")
    lookups, problems, chain = count_spf_lookups(res, domain)
    if lookups > MAX_SPF_LOOKUPS:
        audit.fail(A_SPF, "SPF-005", "SPF needs %d DNS lookups (the limit is %d)" % (lookups, MAX_SPF_LOOKUPS),
                   "Past the limit receivers return a permanent error and SPF fails for every message.",
                   "Replace includes with ip4:/ip6: ranges, drop unused services, or use an SPF flattening service.")
    elif lookups >= 8:
        audit.warn(A_SPF, "SPF-005", "SPF uses %d of %d allowed DNS lookups" % (lookups, MAX_SPF_LOOKUPS),
                   "Adding one more service may push it over.", "Trim unused includes now.")
    else:
        audit.ok(A_SPF, "SPF-005", "SPF uses %d of %d allowed DNS lookups" % (lookups, MAX_SPF_LOOKUPS),
                 ("includes: " + short_list(chain, 6)) if chain else "")
    broken = [p for p in problems if "has no SPF record" in p or "failed" in p or "loop" in p or "empty" in p]
    if broken:
        audit.fail(A_SPF, "SPF-006", "SPF includes something that does not work", short_list(broken, 4),
                   "A missing include target makes the whole record return a permanent error.")
    for ip_arg in [a for _, m, a in terms if m in ("ip4", "ip6")]:
        try:
            net = ipaddress.ip_network(ip_arg, strict=False)
        except ValueError:
            audit.fail(A_SPF, "SPF-008", "Invalid address in SPF: " + ip_arg, fix="Fix the ip4:/ip6: value.")
            continue
        if net.prefixlen < (8 if net.version == 4 else 32):
            audit.warn(A_SPF, "SPF-008", "SPF authorises a huge range: " + ip_arg,
                       "That is a very large number of addresses.", "Use the narrowest range you actually send from.")
    authorises = [m for q, m, _ in terms if q != "=" and m != "all"]
    if args.sends_no_mail and (has_mx or authorises):
        audit.warn(A_SPF, "SPF-009", "Domain is marked as sending no mail but SPF authorises senders",
                   fix='Publish exactly "v=spf1 -all".')


def check_dmarc(audit: Audit, res: Resolver, domain: str, args: argparse.Namespace) -> Optional[Dict[str, str]]:
    texts = [str(t) for t in res.values("_dmarc." + domain, "TXT")]
    recs = [t for t in texts if t.lower().replace(" ", "").startswith("v=dmarc1")]
    if not recs:
        audit.fail(A_DMARC, "DMARC-001", "No DMARC record",
                   "Without DMARC receivers have no policy for mail that fails SPF and DKIM, and you get no reports.",
                   'Publish a TXT record on _dmarc.%s: "v=DMARC1; p=none; rua=mailto:dmarc@%s" and tighten it later.' % (domain, domain))
        return None
    if len(recs) > 1:
        audit.fail(A_DMARC, "DMARC-001", "%d DMARC records (only one is allowed)" % len(recs),
                   "Receivers ignore DMARC when there are several.", "Keep a single record.")
        return None
    tags = parse_tags(recs[0])
    policy = tags.get("p", "").lower()
    if policy not in ("none", "quarantine", "reject"):
        audit.fail(A_DMARC, "DMARC-002", "DMARC policy is missing or invalid: p=%s" % (tags.get("p") or "(none)"),
                   "A record without a valid p= tag is ignored.", "Set p=none, p=quarantine or p=reject.")
        return tags
    audit.ok(A_DMARC, "DMARC-001", "DMARC record found", dmarc_policy_summary(tags))
    if policy == "none":
        audit.warn(A_DMARC, "DMARC-002", "DMARC policy is p=none: spoofed mail is still delivered",
                   "p=none only collects reports.", "Read the reports, then move to p=quarantine and p=reject.")
    elif policy == "quarantine":
        audit.info(A_DMARC, "DMARC-002", "DMARC policy is p=quarantine", fix="Move to p=reject when the reports are clean.")
    else:
        audit.ok(A_DMARC, "DMARC-002", "DMARC policy is p=reject")
    pct = tags.get("pct")
    if pct is not None:
        try:
            pct_value = int(pct)
        except ValueError:
            pct_value = -1
        if not 0 <= pct_value <= 100:
            audit.warn(A_DMARC, "DMARC-003", "DMARC pct=%s is not a number from 0 to 100" % pct, fix="Use an integer 0-100 or remove it.")
        elif pct_value < 100 and policy != "none":
            audit.warn(A_DMARC, "DMARC-003", "DMARC applies the policy to only %d%% of mail" % pct_value,
                       "The rest is treated as p=none.", "Raise pct to 100.")
    sp = tags.get("sp", "").lower()
    if sp == "none" and policy != "none":
        audit.warn(A_DMARC, "DMARC-004", "Subdomains are unprotected: sp=none",
                   "Attackers can spoof anything@mail.%s." % domain, "Remove sp= or set it to quarantine/reject.")
    rua = tags.get("rua", "")
    if not rua:
        audit.info(A_DMARC, "DMARC-005", "No rua= address: you receive no aggregate reports",
                   fix="Add rua=mailto:dmarc@%s so you can see who sends as your domain." % domain)
    else:
        for addr in re.findall(r"mailto:([^,;\s!]+)", rua):
            host = addr.rsplit("@", 1)[-1].lower()
            if host != domain and not host.endswith("." + domain) and not domain.endswith("." + host):
                auth = "%s._report._dmarc.%s" % (domain, host)
                try:
                    ok = any(str(t).lower().replace(" ", "").startswith("v=dmarc1") for t in res.values(auth, "TXT"))
                except DnsError:
                    ok = False
                if not ok:
                    audit.warn(A_DMARC, "DMARC-006", "External report address %s has not agreed to receive your reports" % addr,
                               "Without a TXT record at %s most receivers will not send reports there." % auth,
                               "Ask the report host to publish that authorisation record, or use an address on your own domain.")
    for key in ("aspf", "adkim"):
        if tags.get(key, "r").lower() not in ("r", "s"):
            audit.warn(A_DMARC, "DMARC-007", "Invalid %s=%s" % (key, tags[key]), fix="Use r (relaxed) or s (strict).")
    if args.sends_no_mail and policy != "reject":
        audit.warn(A_DMARC, "DMARC-008", "Domain sends no mail but DMARC is not p=reject", fix="Publish p=reject.")
    return tags


def check_dkim(audit: Audit, res: Resolver, domain: str, selectors: List[str], explicit: bool) -> None:
    found = []
    for sel in selectors:
        name = "%s._domainkey.%s" % (sel, domain)
        try:
            answers = res.ask(name, "TXT")["answers"]
        except DnsError:
            continue
        txt = [str(a["data"]) for a in answers if a["type"] == "TXT"]
        cname = [a for a in answers if a["type"] == "CNAME"]
        if txt:
            found.append((sel, txt[0], bool(cname)))
        elif explicit:
            audit.fail(A_DKIM, "DKIM-001", "No DKIM key at selector '%s'" % sel,
                       "Mail signed with that selector cannot be verified.",
                       "Publish the public key your mail server gave you at %s." % name)
    if not found:
        if not explicit:
            audit.info(A_DKIM, "DKIM-001", "No DKIM key found at %d common selectors" % len(selectors),
                       "Your selector may have an unusual name. DKIM cannot be listed without knowing it.",
                       "Run again with --dkim-selector NAME (the s= value in a DKIM-Signature header of a mail you sent).")
        return
    for sel, text, via_cname in found:
        tags = parse_tags(text)
        kind, bits = dkim_key_bits(tags)
        fid = "DKIM-002"
        label = "selector '%s'" % sel
        if kind == "revoked":
            audit.warn(A_DKIM, fid, "DKIM key at %s is revoked (empty p=)" % label, fix="Remove the record, or publish a new key.")
        elif kind == "bad":
            audit.fail(A_DKIM, fid, "DKIM key at %s cannot be read" % label,
                       "The p= value is not a valid public key, so signatures cannot verify.", "Copy the key again without line breaks.")
        elif kind == "rsa" and bits < 1024:
            audit.fail(A_DKIM, fid, "DKIM key at %s is only %d bits" % (label, bits),
                       "Keys under 1024 bits can be factored.", "Generate a 2048-bit key.")
        elif kind == "rsa" and bits < 2048:
            audit.warn(A_DKIM, fid, "DKIM key at %s is %d bits" % (label, bits),
                       "1024-bit keys are still accepted but 2048 is the recommendation.", "Rotate to a 2048-bit key.")
        else:
            audit.ok(A_DKIM, fid, "DKIM key at %s is %s %d bits" % (label, kind.upper() if kind != "rsa" else "RSA", bits),
                     "via CNAME to the provider" if via_cname else "")
        if tags.get("t", "").lower().find("y") >= 0:
            audit.warn(A_DKIM, "DKIM-003", "DKIM key at %s is in test mode (t=y)" % label,
                       "Receivers may ignore failures for a key in test mode.", "Remove t=y once signing works.")


def check_mx(audit: Audit, res: Resolver, domain: str, args: argparse.Namespace) -> bool:
    mx = sorted(res.values(domain, "MX"))
    if not mx:
        audit.info(A_MX, "MX-001", "No MX records",
                   "Nobody can deliver mail to this domain." if args.sends_no_mail else
                   "Mail to this domain falls back to its A record, which is rarely what you want.",
                   "" if args.sends_no_mail else 'Add MX records, or publish a null MX ("0 .") if the domain takes no mail.')
        return False
    if len(mx) == 1 and mx[0][1] in ("", "."):
        audit.ok(A_MX, "MX-001", "Null MX: the domain says it accepts no mail")
        return False
    audit.ok(A_MX, "MX-001", "%d mail server(s)" % len(mx), ", ".join("%d %s" % (p, h) for p, h in mx))
    if len(mx) == 1:
        audit.info(A_MX, "MX-002", "Only one MX record", "If that server is down, senders queue and retry for days.",
                   "Add a backup MX at a different provider if mail must never wait.")
    bad_cname, dead, no_ptr, private = [], [], [], []
    for _pref, host in mx:
        reply = res.ask(host, "A")
        if any(a["type"] == "CNAME" for a in reply["answers"]):
            bad_cname.append(host)
        ips = [str(a["data"]) for a in reply["answers"] if a["type"] == "A"]
        ips += [str(a["data"]) for a in res.ask(host, "AAAA")["answers"] if a["type"] == "AAAA"]
        if not ips:
            dead.append(host)
            continue
        for ip in ips:
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.is_private or addr.is_loopback or addr.is_link_local:
                private.append("%s (%s)" % (host, ip))
        v4 = [i for i in ips if ":" not in i]
        if v4:
            from .dnsclient import reverse_name
            try:
                if not res.values(reverse_name(v4[0]), "PTR"):
                    no_ptr.append("%s (%s)" % (host, v4[0]))
            except DnsError:
                pass
    if dead:
        audit.fail(A_MX, "MX-003", "MX host(s) with no address: " + short_list(dead, 4),
                   "Mail for the domain will bounce or queue.", "Fix the MX target names.")
    if bad_cname:
        audit.warn(A_MX, "MX-004", "MX target is a CNAME: " + short_list(bad_cname, 4),
                   "RFC 2181 forbids it and some servers refuse to deliver.", "Point the MX at a host with an A record.")
    if private:
        audit.fail(A_MX, "MX-005", "MX host resolves to a private address: " + short_list(private, 4),
                   "Outside senders cannot reach a private address.", "Publish the public IP.")
    if no_ptr:
        audit.info(A_MX, "MX-006", "No reverse DNS (PTR) for " + short_list(no_ptr, 3),
                   "Receivers often score mail from servers without reverse DNS as spam.", "Ask the IP owner to set a PTR record.")
    return True


def fetch_mta_sts_policy(domain: str, timeout: float) -> Optional[str]:
    url = POLICY_URL % domain
    req = urllib.request.Request(url, headers={"User-Agent": "mail-guard/" + __version__})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as fh:
            return fh.read(20000).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError):
        return None


def check_transport(audit: Audit, res: Resolver, domain: str, args: argparse.Namespace, mx_hosts: List[str]) -> None:
    sts = [str(t) for t in res.values("_mta-sts." + domain, "TXT")]
    sts = [t for t in sts if t.lower().startswith("v=stsv1")]
    if not sts:
        audit.info(A_TLS, "TLS-001", "No MTA-STS record",
                   "Mail between servers can be downgraded to plain text by someone on the path.",
                   "Publish _mta-sts TXT and a policy at https://mta-sts.%s/.well-known/mta-sts.txt." % domain)
    else:
        audit.ok(A_TLS, "TLS-001", "MTA-STS record found", sts[0])
        if not args.no_network:
            policy = fetch_mta_sts_policy(domain, args.timeout)
            if policy is None:
                audit.fail(A_TLS, "TLS-002", "MTA-STS policy cannot be fetched",
                           "The TXT record points to " + (POLICY_URL % domain) + " but it did not answer over valid HTTPS.",
                           "Serve the policy file over HTTPS with a valid certificate, or remove the TXT record.")
            else:
                lines = dict(l.split(":", 1) for l in policy.replace("\r", "").split("\n") if ":" in l)
                mode = lines.get("mode", "").strip().lower()
                if mode == "enforce":
                    audit.ok(A_TLS, "TLS-002", "MTA-STS policy is in enforce mode")
                elif mode in ("testing", "none"):
                    audit.warn(A_TLS, "TLS-002", "MTA-STS policy mode is '%s': downgrade attacks are not blocked" % mode,
                               fix="Switch to mode: enforce when TLS-RPT reports are clean.")
                else:
                    audit.fail(A_TLS, "TLS-002", "MTA-STS policy has no valid mode", fix="Add 'mode: enforce'.")
                patterns = [v.strip().lower() for l in policy.splitlines() if l.lower().startswith("mx:") for v in [l.split(":", 1)[1]]]
                uncovered = [h for h in mx_hosts if not any(
                    h == p or (p.startswith("*.") and h.split(".", 1)[-1] == p[2:]) for p in patterns)]
                if patterns and uncovered:
                    audit.fail(A_TLS, "TLS-003", "MTA-STS policy does not list MX host(s): " + short_list(uncovered, 3),
                               "In enforce mode senders will refuse to deliver to unlisted MX hosts.", "Add them to the policy's mx: lines.")
    rpt = [str(t) for t in res.values("_smtp._tls." + domain, "TXT") if str(t).lower().startswith("v=tlsrptv1")]
    if not rpt:
        audit.info(A_TLS, "TLS-004", "No TLS-RPT record", "You will not hear about failed encrypted deliveries.",
                   'Publish a TXT on _smtp._tls.%s: "v=TLSRPTv1; rua=mailto:tls@%s".' % (domain, domain))
    else:
        audit.ok(A_TLS, "TLS-004", "TLS-RPT record found", rpt[0])


def run(args: argparse.Namespace) -> int:
    started = time.time()
    audit = Audit(split_list(args.ignore))
    try:
        domain = normalize_domain(args.domain)
    except ValueError as e:
        sys.stderr.write("mail-guard: %s\n" % e)
        return 64
    if args.resolver:
        try:
            ipaddress.ip_address(args.resolver.partition("#")[0])
        except ValueError:
            sys.stderr.write("mail-guard: --resolver must be an IP address\n")
            return 64
    res = Resolver(args.resolver, args.timeout)
    try:
        if res.ask(domain, "SOA")["rcode"] == "NXDOMAIN":
            audit.fail(A_MX, "MX-000", "%s does not exist (NXDOMAIN)" % domain, fix="Check the spelling.")
        else:
            has_mx = check_mx(audit, res, domain, args)
            mx_hosts = [h.lower().rstrip(".") for _, h in res.values(domain, "MX") if h not in ("", ".")]
            check_spf(audit, res, domain, args, has_mx)
            check_dmarc(audit, res, domain, args)
            explicit = bool(args.dkim_selector)
            if not (args.sends_no_mail and not explicit):
                check_dkim(audit, res, domain, args.dkim_selector or list(COMMON_SELECTORS), explicit)
            check_transport(audit, res, domain, args, mx_hosts)
    except DnsError as e:
        audit.fail(A_MX, "NET-001", "DNS lookup failed", str(e),
                   "Check this machine's network and /etc/resolv.conf, or pass --resolver 1.1.1.1.")
    report = build_report("mail-guard", __version__, audit, qname(domain), started)
    return emit(report, args)
