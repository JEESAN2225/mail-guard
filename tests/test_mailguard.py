import argparse
import base64
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from mailguard import audit, dnsclient
from fakedns import FakeDns, Zone

SOA = ("ns1.example.test", "h.example.test", 1, 7200, 3600, 1209600, 3600)
HAVE_OPENSSL = shutil.which("openssl") is not None


def rsa_public_der(bits):
    """Real DER SubjectPublicKeyInfo made by openssl, as a DKIM p= tag would carry (base64)."""
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["openssl", "genrsa", "-out", d + "/k", str(bits)], check=True, capture_output=True)
        r = subprocess.run(["openssl", "pkey", "-in", d + "/k", "-pubout", "-outform", "DER"],
                           check=True, capture_output=True)
        return base64.b64encode(r.stdout).decode()


class Records(dict):
    """dict with `a | b` so the tests also run on Python 3.8 (dict | dict needs 3.9)."""

    def __or__(self, other):
        merged = Records(self)
        merged.update(other)
        return merged


def zone():
    recs = Records({
        ("example.test", "SOA"): [(60, SOA)],
        ("example.test", "MX"): [(60, (10, "mail.example.test")), (60, (20, "mail2.example.test"))],
        ("mail.example.test", "A"): [(60, "93.184.216.20")],
        ("mail2.example.test", "A"): [(60, "93.184.216.21")],
        ("20.216.184.93.in-addr.arpa", "PTR"): [(60, "mail.example.test")],
        ("_dmarc.example.test", "TXT"): [(60, "v=DMARC1; p=reject; rua=mailto:dmarc@example.test")],
        ("example.test", "TXT"): [(60, "v=spf1 mx -all")],
        ("_smtp._tls.example.test", "TXT"): [(60, "v=TLSRPTv1; rua=mailto:tls@example.test")],
    })
    return recs


def run(recs, *argv, **zkw):
    p = argparse.ArgumentParser()
    audit.add_arguments(p)
    args = p.parse_args(["example.test", "--resolver", "127.0.0.1", "--timeout", "0.5", "--json",
                         "--no-network", *argv])
    z = Zone(recs, **zkw)
    old = dnsclient.PORT
    buf = io.StringIO()
    with FakeDns(z) as srv:
        dnsclient.PORT = srv.port
        try:
            with redirect_stdout(buf):
                code = audit.run(args)
        finally:
            dnsclient.PORT = old
    text = buf.getvalue()
    return code, (json.loads(text)["findings"] if text.startswith("{") else [])


def ids(findings):
    return {f["id"]: f for f in findings}


class Parsing(unittest.TestCase):
    def test_spf_terms(self):
        terms = audit.parse_spf("v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 a/24 mx:mail.x.test/24 -include:_s.x.test redirect=r.test ~all")
        self.assertIn(("+", "ip4", "192.0.2.0/24"), terms)
        self.assertIn(("+", "ip6", "2001:db8::/32"), terms)
        self.assertIn(("+", "a", "/24"), terms)
        self.assertIn(("+", "mx", "mail.x.test/24"), terms)
        self.assertIn(("-", "include", "_s.x.test"), terms)
        self.assertIn(("=", "redirect", "r.test"), terms)
        self.assertEqual(terms[-1], ("~", "all", ""))

    def test_dmarc_tags_are_case_insensitive_and_first_wins(self):
        self.assertEqual(audit.parse_tags("v=DMARC1; P=Reject; p=none ; rua = mailto:a@b")["p"], "Reject")
        self.assertEqual(audit.parse_tags("v=DMARC1;p=none;")["p"], "none")

    def test_domain_from_address(self):
        self.assertEqual(audit.normalize_domain("Bob@Example.COM"), "example.com")
        with self.assertRaises(ValueError):
            audit.normalize_domain("nodots")

    @unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
    def test_dkim_key_sizes_from_real_keys(self):
        for bits in (1024, 2048):
            kind, got = audit.dkim_key_bits({"p": rsa_public_der(bits)})
            self.assertEqual((kind, got), ("rsa", bits))

    def test_dkim_revoked_and_garbage(self):
        self.assertEqual(audit.dkim_key_bits({"p": ""}), ("revoked", 0))
        self.assertEqual(audit.dkim_key_bits({"p": "!!notbase64!!"}), ("bad", 0))
        self.assertEqual(audit.dkim_key_bits({"p": base64.b64encode(b"junk").decode()})[0], "bad")
        self.assertEqual(audit.dkim_key_bits({"k": "ed25519", "p": base64.b64encode(b"x" * 32).decode()}), ("ed25519", 256))


class Spf(unittest.TestCase):
    def test_good_domain_is_clean(self):
        code, f = run(zone())
        self.assertEqual([x for x in f if x["status"] in ("WARN", "FAIL")], [], f)
        self.assertEqual(code, 0)

    def test_missing_spf(self):
        code, f = run(zone() | {("example.test", "TXT"): [(60, "hello")]})
        self.assertEqual(ids(f)["SPF-001"]["status"], "FAIL")
        self.assertEqual(code, 2)

    def test_two_spf_records(self):
        _, f = run(zone() | {("example.test", "TXT"): [(60, "v=spf1 -all"), (60, "v=spf1 mx -all")]})
        self.assertEqual(ids(f)["SPF-002"]["status"], "FAIL")

    def test_all_qualifiers(self):
        for q, status in (("+all", "FAIL"), ("?all", "WARN"), ("~all", "INFO"), ("-all", "OK")):
            _, f = run(zone() | {("example.test", "TXT"): [(60, "v=spf1 mx " + q)]})
            self.assertEqual(ids(f)["SPF-003"]["status"], status, q)

    def test_ptr_mechanism(self):
        _, f = run(zone() | {("example.test", "TXT"): [(60, "v=spf1 ptr -all")]})
        self.assertEqual(ids(f)["SPF-004"]["status"], "WARN")

    def test_lookup_limit_counts_nested_includes(self):
        recs = zone()
        inc = " ".join("include:i%d.example.test" % i for i in range(1, 6))
        recs[("example.test", "TXT")] = [(60, "v=spf1 %s -all" % inc)]
        for i in range(1, 6):
            recs[("i%d.example.test" % i, "TXT")] = [(60, "v=spf1 a mx -all")]
        _, f = run(recs)
        d = ids(f)["SPF-005"]
        self.assertEqual(d["status"], "FAIL")
        self.assertIn("15 DNS lookups", d["title"])

    def test_lookup_count_just_under_limit_is_ok(self):
        # include + a + mx = 3 counted terms (RFC 7208 4.6.4); ip4 is free
        recs = zone()
        recs[("example.test", "TXT")] = [(60, "v=spf1 include:a.example.test a mx -all")]
        recs[("a.example.test", "TXT")] = [(60, "v=spf1 ip4:192.0.2.1 -all")]
        _, f = run(recs)
        d = ids(f)["SPF-005"]
        self.assertEqual(d["status"], "OK")
        self.assertIn("3 of 10", d["title"])

    def test_include_loop_and_missing_include(self):
        recs = zone()
        recs[("example.test", "TXT")] = [(60, "v=spf1 include:a.example.test include:gone.example.test -all")]
        recs[("a.example.test", "TXT")] = [(60, "v=spf1 include:a.example.test -all")]
        _, f = run(recs)
        d = ids(f)["SPF-006"]
        self.assertEqual(d["status"], "FAIL")
        self.assertIn("loop at a.example.test", d["detail"])
        self.assertIn("gone.example.test has no SPF record", d["detail"])

    def test_huge_and_invalid_ip_ranges(self):
        _, f = run(zone() | {("example.test", "TXT"): [(60, "v=spf1 ip4:10.0.0.0/4 ip4:999.1.1.1 -all")]})
        findings = [x for x in f if x["id"] == "SPF-008"]
        self.assertEqual(sorted(x["status"] for x in findings), ["FAIL", "WARN"])

    def test_mechanism_after_all(self):
        _, f = run(zone() | {("example.test", "TXT"): [(60, "v=spf1 -all mx")]})
        self.assertEqual(ids(f)["SPF-007"]["status"], "WARN")

    def test_redirect_is_followed(self):
        recs = zone() | {("example.test", "TXT"): [(60, "v=spf1 redirect=_spf.example.test")],
                         ("_spf.example.test", "TXT"): [(60, "v=spf1 ip4:192.0.2.1 -all")]}
        _, f = run(recs)
        d = ids(f)
        self.assertEqual(d["SPF-005"]["status"], "OK")
        self.assertIn("1", d["SPF-005"]["title"].split("uses")[1][:3])
        self.assertNotIn("WARN", [x["status"] for x in f if x["id"] == "SPF-003"])

    def test_sends_no_mail_flag(self):
        recs = zone() | {("example.test", "MX"): [(60, (0, "."))], ("example.test", "TXT"): [(60, "v=spf1 -all")]}
        code, f = run(recs, "--sends-no-mail")
        self.assertEqual([x for x in f if x["status"] in ("WARN", "FAIL")], [], f)
        _, f = run(zone(), "--sends-no-mail")
        self.assertEqual(ids(f)["SPF-009"]["status"], "WARN")


class Dmarc(unittest.TestCase):
    def dmarc(self, text):
        return run(zone() | {("_dmarc.example.test", "TXT"): [(60, text)]})[1]

    def test_missing(self):
        recs = zone()
        del recs[("_dmarc.example.test", "TXT")]
        code, f = run(recs)
        self.assertEqual(ids(f)["DMARC-001"]["status"], "FAIL")
        self.assertEqual(code, 2)

    def test_policies(self):
        self.assertEqual(ids(self.dmarc("v=DMARC1; p=none; rua=mailto:a@example.test"))["DMARC-002"]["status"], "WARN")
        self.assertEqual(ids(self.dmarc("v=DMARC1; p=quarantine; rua=mailto:a@example.test"))["DMARC-002"]["status"], "INFO")
        self.assertEqual(ids(self.dmarc("v=DMARC1; p=reject; rua=mailto:a@example.test"))["DMARC-002"]["status"], "OK")

    def test_invalid_policy(self):
        self.assertEqual(ids(self.dmarc("v=DMARC1; rua=mailto:a@example.test"))["DMARC-002"]["status"], "FAIL")
        self.assertEqual(ids(self.dmarc("v=DMARC1; p=block"))["DMARC-002"]["status"], "FAIL")

    def test_pct_and_subdomain_policy(self):
        f = ids(self.dmarc("v=DMARC1; p=reject; pct=25; sp=none; rua=mailto:a@example.test"))
        self.assertEqual(f["DMARC-003"]["status"], "WARN")
        self.assertEqual(f["DMARC-004"]["status"], "WARN")
        self.assertEqual(ids(self.dmarc("v=DMARC1; p=reject; pct=abc"))["DMARC-003"]["status"], "WARN")

    def test_no_report_address(self):
        self.assertEqual(ids(self.dmarc("v=DMARC1; p=reject"))["DMARC-005"]["status"], "INFO")

    def test_external_report_address_needs_authorisation(self):
        text = "v=DMARC1; p=reject; rua=mailto:r@reports.other.test"
        self.assertEqual(ids(self.dmarc(text))["DMARC-006"]["status"], "WARN")
        recs = zone() | {("_dmarc.example.test", "TXT"): [(60, text)],
                         ("example.test._report._dmarc.reports.other.test", "TXT"): [(60, "v=DMARC1")]}
        self.assertNotIn("DMARC-006", ids(run(recs)[1]))

    def test_two_records_and_bad_alignment(self):
        recs = zone() | {("_dmarc.example.test", "TXT"): [(60, "v=DMARC1; p=none"), (60, "v=DMARC1; p=reject")]}
        self.assertEqual(ids(run(recs)[1])["DMARC-001"]["status"], "FAIL")
        self.assertEqual(ids(self.dmarc("v=DMARC1; p=reject; aspf=x; rua=mailto:a@example.test"))["DMARC-007"]["status"], "WARN")


@unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
class Dkim(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.k1024, cls.k2048 = rsa_public_der(1024), rsa_public_der(2048)

    def selector(self, txt, *argv):
        recs = zone() | {("s1._domainkey.example.test", "TXT"): [(60, txt)]}
        return ids(run(recs, "--dkim-selector", "s1", *argv)[1])

    def test_2048_ok(self):
        d = self.selector("v=DKIM1; k=rsa; p=" + self.k2048)
        self.assertEqual(d["DKIM-002"]["status"], "OK")
        self.assertIn("2048", d["DKIM-002"]["title"])

    def test_1024_warns(self):
        self.assertEqual(self.selector("v=DKIM1; p=" + self.k1024)["DKIM-002"]["status"], "WARN")

    def test_revoked_garbage_and_test_mode(self):
        self.assertEqual(self.selector("v=DKIM1; p=")["DKIM-002"]["status"], "WARN")
        self.assertEqual(self.selector("v=DKIM1; p=AAAA")["DKIM-002"]["status"], "FAIL")
        self.assertEqual(self.selector("v=DKIM1; t=y; p=" + self.k2048)["DKIM-003"]["status"], "WARN")

    def test_explicit_selector_missing_fails_but_guessing_only_informs(self):
        recs = zone()
        self.assertEqual(ids(run(recs, "--dkim-selector", "nope")[1])["DKIM-001"]["status"], "FAIL")
        self.assertEqual(ids(run(recs)[1])["DKIM-001"]["status"], "INFO")

    def test_common_selectors_are_found(self):
        recs = zone() | {("google._domainkey.example.test", "TXT"): [(60, "v=DKIM1; k=rsa; p=" + self.k2048)]}
        d = ids(run(recs)[1])
        self.assertEqual(d["DKIM-002"]["status"], "OK")
        self.assertIn("'google'", d["DKIM-002"]["title"])

    def test_cname_to_provider_is_followed(self):
        recs = zone() | {("s1._domainkey.example.test", "CNAME"): [(60, "s1.provider.test")],
                         ("s1.provider.test", "TXT"): [(60, "v=DKIM1; p=" + self.k2048)]}
        d = ids(run(recs, "--dkim-selector", "s1")[1])
        self.assertEqual(d["DKIM-002"]["status"], "OK")
        self.assertIn("CNAME", d["DKIM-002"]["detail"])


class Mx(unittest.TestCase):
    def test_no_mx(self):
        recs = zone()
        del recs[("example.test", "MX")]
        self.assertEqual(ids(run(recs)[1])["MX-001"]["status"], "INFO")

    def test_null_mx_is_ok(self):
        self.assertEqual(ids(run(zone() | {("example.test", "MX"): [(60, (0, "."))]})[1])["MX-001"]["status"], "OK")

    def test_single_mx_info(self):
        self.assertEqual(ids(run(zone() | {("example.test", "MX"): [(60, (10, "mail.example.test"))]})[1])["MX-002"]["status"], "INFO")

    def test_dead_cname_and_private_hosts(self):
        recs = zone() | {("example.test", "MX"): [(60, (10, "ghost.example.test")), (60, (20, "alias.example.test")),
                                                  (60, (30, "lan.example.test"))],
                         ("alias.example.test", "CNAME"): [(60, "mail.example.test")],
                         ("lan.example.test", "A"): [(60, "10.1.1.1")]}
        d = ids(run(recs)[1])
        self.assertEqual(d["MX-003"]["status"], "FAIL")
        self.assertEqual(d["MX-004"]["status"], "WARN")
        self.assertEqual(d["MX-005"]["status"], "FAIL")

    def test_missing_ptr(self):
        recs = zone()
        del recs[("20.216.184.93.in-addr.arpa", "PTR")]
        self.assertEqual(ids(run(recs)[1])["MX-006"]["status"], "INFO")


class Transport(unittest.TestCase):
    def test_absent_and_present_records(self):
        recs = zone()
        del recs[("_smtp._tls.example.test", "TXT")]
        d = ids(run(recs)[1])
        self.assertEqual(d["TLS-001"]["status"], "INFO")
        self.assertEqual(d["TLS-004"]["status"], "INFO")
        d = ids(run(zone() | {("_mta-sts.example.test", "TXT"): [(60, "v=STSv1; id=1")]})[1])
        self.assertEqual(d["TLS-001"]["status"], "OK")
        self.assertEqual(d["TLS-004"]["status"], "OK")

    def policy_run(self, body):
        recs = zone() | {("_mta-sts.example.test", "TXT"): [(60, "v=STSv1; id=1")]}
        p = argparse.ArgumentParser()
        audit.add_arguments(p)
        args = p.parse_args(["example.test", "--resolver", "127.0.0.1", "--timeout", "0.5", "--json"])
        buf = io.StringIO()
        old = dnsclient.PORT
        with FakeDns(Zone(recs)) as srv, mock.patch.object(audit, "fetch_mta_sts_policy", return_value=body):
            dnsclient.PORT = srv.port
            try:
                with redirect_stdout(buf):
                    audit.run(args)
            finally:
                dnsclient.PORT = old
        return ids(json.loads(buf.getvalue())["findings"])

    def test_policy_modes(self):
        base = "version: STSv1\nmx: mail.example.test\nmx: *.example.test\nmax_age: 86400\n"
        self.assertEqual(self.policy_run(base + "mode: enforce\n")["TLS-002"]["status"], "OK")
        self.assertEqual(self.policy_run(base + "mode: testing\n")["TLS-002"]["status"], "WARN")
        self.assertEqual(self.policy_run(base)["TLS-002"]["status"], "FAIL")
        self.assertEqual(self.policy_run(None)["TLS-002"]["status"], "FAIL")

    def test_policy_must_cover_every_mx(self):
        body = "version: STSv1\nmode: enforce\nmx: mail.example.test\nmax_age: 1\n"
        d = self.policy_run(body)
        self.assertEqual(d["TLS-003"]["status"], "FAIL")
        self.assertIn("mail2.example.test", d["TLS-003"]["title"])


class WholeRun(unittest.TestCase):
    def test_nxdomain(self):
        p = argparse.ArgumentParser()
        audit.add_arguments(p)
        args = p.parse_args(["gone.test", "--resolver", "127.0.0.1", "--timeout", "0.5", "--json"])
        buf = io.StringIO()
        old = dnsclient.PORT
        with FakeDns(Zone(zone())) as srv:
            dnsclient.PORT = srv.port
            try:
                with redirect_stdout(buf):
                    code = audit.run(args)
            finally:
                dnsclient.PORT = old
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(buf.getvalue())["findings"][0]["id"], "MX-000")

    def test_ignore(self):
        recs = zone() | {("example.test", "TXT"): [(60, "v=spf1 ptr -all")]}
        self.assertNotIn("SPF-004", ids(run(recs, "--ignore", "SPF-004")[1]))

    def test_bad_input(self):
        p = argparse.ArgumentParser()
        audit.add_arguments(p)
        self.assertEqual(audit.run(p.parse_args(["nodots"])), 64)
        self.assertEqual(audit.run(p.parse_args(["example.test", "--resolver", "x"])), 64)

    def test_dns_down_is_a_finding(self):
        p = argparse.ArgumentParser()
        audit.add_arguments(p)
        args = p.parse_args(["example.test", "--resolver", "127.0.0.1", "--timeout", "0.2", "--json"])
        buf = io.StringIO()
        old = dnsclient.PORT
        dnsclient.PORT = 9  # nobody listens
        try:
            with redirect_stdout(buf):
                code = audit.run(args)
        finally:
            dnsclient.PORT = old
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(buf.getvalue())["findings"][0]["id"], "NET-001")


if __name__ == "__main__":
    unittest.main()
