#!/usr/bin/env python3
"""Replay the new zone.tf rules against the sampled request log.

Usage: python3 -I replay_rules.py /path/to/http-requests.jsonl [--without-asn-rule]

--without-asn-rule turns off rule #2 to check the other rules still stop the attacks
if the attacker moves to a new network.

The rules below are a hand translation of zone.tf, not Cloudflare's engine.
If you change a rule in zone.tf, change it here too.

Limits:
- cf.client.bot and cf.threat_score are not in the log, so rules #6 and #8 never match here.
- Managed ruleset can't be simulated. Requests that rule #2 used to skip are reported as
  "managed_ruleset (expected)" - the same client was blocked by it on /blog/.
- The log is sampled, so rate limits are counted on the sample only (real counts are higher).
"""
import json
import sys
from collections import Counter, defaultdict, deque
from datetime import datetime

OFFICE = "192.0.2."  # 192.0.2.0/28 -> .0 to .15
IOC_IPS = {"198.18.0.10", "198.18.0.11", "198.18.0.12", "198.18.1.20", "198.18.1.21", "198.18.2.30"}
ATTACKER_ASNS = {64500, 64501, 64502, 64503, 64504}
SANCTIONED = {"KP", "IR", "SY", "CU"}


def in_office(ip):
    return ip.startswith(OFFICE) and int(ip.split(".")[3]) <= 15


USE_ASN_RULE = True


def custom_rules(r):
    """Return (action, rule) for the first rule that ends evaluation, else (None, None)."""
    p, ua, ip = r["path"], r["userAgent"], r["clientIP"]
    if "/blog/wp-admin" in p and in_office(ip):
        return None, "1 office skip"  # skip rest of custom rules
    if USE_ASN_RULE and r["clientASN"] in ATTACKER_ASNS:
        return "block", "2 attacker ASNs"
    if "/xmlrpc.php" in p:
        return "block", "3 xmlrpc"
    if (ua == "" or "curl/" in ua or "Go-http-client" in ua or "python-httpx" in ua
            or (ua.startswith("okhttp/") and p != "/api/v1/media/download")):
        return "block", "4 scripted clients"
    if r["clientCountry"] in SANCTIONED:
        return "block", "5 sanctioned countries"
    # 6 threat score and 8 verified bots: fields not in log
    if "/.env" in p or "/.git" in p or "wp-config" in p:
        return "block", "7 sensitive files"
    if ip in IOC_IPS:
        return "block", "9 IOC list"
    if "/wp-login.php" in p and not in_office(ip):
        return "managed_challenge", "10 wp-login challenge"
    if r["method"] in {"PROPFIND", "MKCOL", "COPY", "MOVE"}:
        return "block", "11 WebDAV"
    if p.startswith("/api/v0/"):
        return "block", "12 API v0"
    if ".php" in p.lower() and (not p.startswith("/blog/") or p.startswith("/blog/wp-content/uploads/")):
        return "block", "13 PHP outside WP / in uploads"
    return None, None


RATE_LIMITS = [  # (name, match, limit per 60 s, block seconds)
    ("RL login", lambda p: p.startswith("/api/v1/auth/"), 100, 600),
    ("RL vouchers", lambda p: p == "/api/v2/vouchers/check", 5, 600),
]


def pattern(r):
    """Label each request with the finding it belongs to (FINDINGS.md)."""
    p, ua = r["path"], r["userAgent"]
    if "cache.php" in p:
        return "1 web shell"
    if "Chrome/109" in ua and p == "/api/v1/auth/login":
        return "2 credential stuffing"
    if r["clientIP"] == "203.0.113.200":
        return "3 SQLi / Log4Shell"
    if p == "/api/v2/vouchers/check":
        return "4 voucher brute force"
    if r["clientASN"] == 64500:
        return "5 WP password guessing"
    if ua.startswith("okhttp/") and p == "/api/v1/media/download":
        return "6 Android downloader (legit)"
    if r["clientIP"] == "203.0.113.150":
        return "7 school NAT (legit)"
    if "zgrab" in ua:
        return "8 scanner"
    return "other (legit)"


def main(path):
    rows = [json.loads(line) for line in open(path)]
    rows.sort(key=lambda r: r["ts"])
    windows = defaultdict(deque)  # (rule, ip) -> timestamps in last 60 s
    blocked_until = {}
    result = defaultdict(Counter)
    hits = defaultdict(Counter)

    for r in rows:
        t = datetime.fromisoformat(r["ts"].replace("Z", "+00:00")).timestamp()
        action, rule = custom_rules(r)
        if action is None:
            for name, match, limit, timeout in RATE_LIMITS:
                if not match(r["path"]):
                    continue
                key = (name, r["clientIP"])
                if blocked_until.get(key, 0) > t:
                    action, rule = "block", name
                    break
                w = windows[key]
                w.append(t)
                while w and w[0] <= t - 60:
                    w.popleft()
                if len(w) > limit:
                    blocked_until[key] = t + timeout
                    action, rule = "block", name
                    break
        if action is None and r["securityRule"] == "Cloudflare Managed Ruleset":
            action, rule = "managed_ruleset", "managed"  # blocked by it in the original log
        if action is None and r["securityRule"] == "Skip WAF for API":
            action, rule = "managed_ruleset (expected)", "managed"
        action = action or "allow"
        pat = pattern(r)
        result[pat][action] += 1
        hits[pat][rule or "-"] += 1

    print(f"{'pattern':32} {'requests':>8}  new outcome")
    for pat in sorted(result):
        total = sum(result[pat].values())
        outcome = ", ".join(f"{a}={n}" for a, n in result[pat].most_common())
        print(f"{pat:32} {total:>8}  {outcome}")
    print("\nrules that acted, per pattern:")
    for pat in sorted(hits):
        print(f"  {pat:30} " + ", ".join(f"{k}={n}" for k, n in hits[pat].most_common()))


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--without-asn-rule" in args:
        USE_ASN_RULE = False
        args.remove("--without-asn-rule")
    if len(args) != 1:
        sys.exit(__doc__)
    main(args[0])
