# mail-guard

Email authentication check for a **domain**: SPF (including the 10-lookup limit), DMARC, DKIM key strength, MX hosts, MTA-STS and TLS-RPT. It tells you why your mail lands in spam or why someone can spoof your domain, and how to fix it.

![Tests](https://github.com/JEESAN2225/mail-guard/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-16A34A)
![License](https://img.shields.io/badge/License-MIT-16A34A)

- **Read-only.** DNS lookups, plus one HTTPS GET for the MTA-STS policy (turn that off with `--no-network`). It sends no mail.
- **No dependencies.** Python standard library only (3.8+). It has its own DNS client and reads DKIM keys itself, so it needs no `dig` or `openssl`.
- **Built for scripts.** Text, JSON or HTML output, `--quiet`, `--ignore`, and an exit code you can alert on.

## Install

```bash
pip install git+https://github.com/JEESAN2225/mail-guard.git
mail-guard --help
```

Or run it from a clone without installing:

```bash
git clone https://github.com/JEESAN2225/mail-guard.git && cd mail-guard
PYTHONPATH=src python3 -m mailguard --help
```

## Use

```bash
mail-guard example.com
mail-guard example.com --dkim-selector s1 --dkim-selector s2
mail-guard parked-domain.com --sends-no-mail     # expect "v=spf1 -all" and p=reject
```

## Example

Real output for a domain with no mail records at all (domain replaced):

```text
$ mail-guard example.com --quiet
mail-guard 1.0.0  example.com  2026-12-05 12:00:00

SPF
  FAIL [SPF-001] No SPF record
       Anyone can send mail that claims to come from example.com and receivers have no rule to reject it.
       fix: Publish a TXT record on example.com such as "v=spf1 mx -all" (list every server that sends your mail).
DMARC
  FAIL [DMARC-001] No DMARC record
       Without DMARC receivers have no policy for mail that fails SPF and DKIM, and you get no reports.
       fix: Publish a TXT record on _dmarc.example.com: "v=DMARC1; p=none; rua=mailto:dmarc@example.com" and tighten it later.

0 ok, 4 info, 0 warnings, 2 failures  (0.1s)
```

And a real, well-run domain. GitHub's SPF is at exactly 10 of 10 DNS lookups, which is one include away from breaking, so it is flagged:

```text
$ mail-guard github.com --dkim-selector google --quiet
mail-guard 1.0.0  github.com  2026-12-05 12:00:00

SPF
  WARN [SPF-005] SPF uses 10 of 10 allowed DNS lookups
       Adding one more service may push it over.
       fix: Trim unused includes now.

4 ok, 5 info, 1 warnings, 0 failures  (0.7s)
```

## Options

| Option | Meaning |
|---|---|
| `DOMAIN` | domain to check. `user@domain` and URLs are reduced to the domain |
| `--dkim-selector NAME` | DKIM selector to test, repeatable. Without it, 18 common selectors are tried and a miss is only `INFO` |
| `--sends-no-mail` | the domain never sends mail: expect a null SPF and `p=reject` |
| `--resolver IP` | recursive resolver to use (default: first one in `/etc/resolv.conf`) |
| `--timeout SEC` | per-query timeout (default 3) |
| `--no-network` | DNS only: do not fetch the MTA-STS policy over HTTPS |
| Option | Meaning |
|---|---|
| `--json` | print the report as JSON |
| `--html FILE` | also write a standalone HTML report |
| `--quiet` | show only warnings and failures |
| `--ignore IDS` | hide findings by id, for example `--ignore SPF-004,DKIM-001` |
| `--color auto\|always\|never` | colour in text output |

### Exit code

| Code | Meaning |
|---|---|
| 0 | no warnings or failures |
| 1 | one or more warnings |
| 2 | one or more failures |
| 64 | bad command line |

## What it checks

Every finding has a stable id, shown in brackets, so you can `--ignore` it.

- **Mail servers** (`MX`): no MX, null MX, single MX, MX with no address, MX that is a CNAME, MX on a private address, no reverse DNS on the MX.
- **SPF** (`SPF`): missing or duplicated record, `+all` / `?all` / `~all` / `-all`, `ptr`, mechanisms after `all`, DNS lookups against the limit of 10 (following `include` and `redirect`, with loop and missing-include detection), invalid or huge `ip4:`/`ip6:` ranges.
- **DMARC** (`DMARC`): missing, duplicated or invalid policy, `p=none`, `pct` under 100, `sp=none`, no `rua`, external report address that never agreed to receive reports, invalid alignment tags.
- **DKIM** (`DKIM`): key size read from the real public key (under 1024 fails, 1024 warns), revoked key, unreadable key, `t=y` test mode, CNAME to a provider is followed.
- **Transport security** (`TLS`): MTA-STS record and policy (mode, MX coverage), TLS-RPT.

## What it does not do

- DKIM cannot be listed from DNS. A selector has to be known, so a miss on the common selectors is only `INFO`. Pass `--dkim-selector` with the `s=` value from a real `DKIM-Signature` header.
- It checks what DNS says, not whether your mail server really signs with that key or really sends from the listed addresses. Send a test message to a mailbox that shows `Authentication-Results` to confirm.
- It does not connect to the MX hosts, so it cannot see whether they offer STARTTLS.
- An SPF include that returns only IP ranges still costs one lookup. The count follows RFC 7208, but a provider that changes its record can change your total.

## Tested how

`python -m unittest discover -s tests` runs the whole tool against scriptable fake DNS servers: a correct setup gives no warnings, and each fault gives its exact finding id. DKIM key sizes are tested with real RSA keys generated by `openssl`. It was also run for real against live domains.

## Related tools

Same author, same output format and exit codes:
[dns-doctor](https://github.com/JEESAN2225/dns-doctor) (DNS health of a domain),
[cert-watch](https://github.com/JEESAN2225/cert-watch) (TLS certificate expiry and quality),
[website-guard](https://github.com/JEESAN2225/website-guard) (live website security audit),
[cpanel-guard](https://github.com/JEESAN2225/cpanel-guard) (one cPanel account),
[whm-guard](https://github.com/JEESAN2225/whm-guard) (cPanel/WHM server),
[proxmox-guard](https://github.com/JEESAN2225/proxmox-guard) (Proxmox VE node).

## License

MIT
