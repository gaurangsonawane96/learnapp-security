# Part 1 – Findings

## Summary

The WAF stops the noise but not the attacks that matter. In the 7-day sample:

- the WordPress blog server is **already compromised** (web shell, DB password and AWS keys read)
- **4 attacker logins succeeded** in credential stuffing (the log has no usernames, so up to 4 customer accounts)
- SQL injection reaches the database through `/api/v1/search`, because rule #2 turns off the managed rules for `/api/`
- **130 valid voucher codes** were brute-forced from one IP
- our own rules block real users (Android media downloads, a school behind NAT)

Items 1 and 2 need incident response today, not only WAF changes.

Data: `http-requests.jsonl`, 2,703 sampled requests, 7–13 Jul 2026 UTC. It is a sample, so counts are lower than real traffic and rates per minute can't be measured exactly. All queries were run with `jq` from the `part1-cloudflare/` folder.

## Overview

| # | Pattern | Stopped today? | Severity |
|---|---|---|---|
| 1 | Web shell on WordPress | No | High |
| 2 | Credential stuffing on API login | No | High |
| 3 | SQL injection / Log4Shell on API search | No | High |
| 4 | Voucher code brute force | No | High |
| 5 | WordPress password guessing (wp-login + xmlrpc) | Partly | Medium |
| 6 | Rule #4 blocks the Android media downloader | – (false positive) | High |
| 7 | Login rate limit blocks a school NAT | – (false positive) | Medium |
| 8 | Scanners probing for `.env`, `.git`, backups | Yes | Low |

Starting point used for every pattern:

```bash
jq -r '.securityAction' http-requests.jsonl | sort | uniq -c | sort -rn
jq -r '[.host, .path] | @tsv' http-requests.jsonl | sort | uniq -c | sort -rn | head -40
jq -r '.userAgent' http-requests.jsonl | sort | uniq -c | sort -rn | head -30
```

---

## 1. Web shell on the WordPress blog – High

**What:** `cache.php` in the WordPress uploads folder runs any command passed in `?c=`. The uploads folder should only hold images/PDFs.

**Evidence:** 16 requests, 7–13 Jul, from 198.51.100.210 and 198.51.100.211 (ASN 64504), UA `Chrome/120.0`. All `allow` / 200. Responses show `id` → `www-data`, `uname -a` → `blog-01`, 3 binary uploads, `cat wp-config.php` → `DB_PASSWORD`, `env` → `AWS_ACCESS_KEY_ID`.

```bash
jq -r 'select(.path|test("cache.php")) | [.ts,.clientIP,.clientASN,.method,.query,.status,.securityAction,.responseNote] | @tsv' http-requests.jsonl
```

**Stopped?** No. Rule #18 blocks `.php` except under `/blog/`, so this path is allowed.

**Why High:** the attacker already runs commands on the server and has read the DB password and AWS keys.

**Beyond the WAF:** treat as an incident. Isolate the VM (keep a disk snapshot for forensics), rotate the WordPress DB password and the AWS keys from `env`, check CloudTrail for use of those keys, rebuild the blog from a clean image with updated plugins. The shell was already there when the log starts (first seen 7 Jul 01:28, before the brute force in #5), so the entry point is unknown and needs investigation.

## 2. Credential stuffing on the API login – High

**What:** leaked username/password pairs tried against `/api/v1/auth/login`.

**Evidence:** 900 requests on 10 Jul 13:00–14:06, 60 IPs, all ASN 64501 but spread over BR, ID, IN, TR, US. Same UA `Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/109.0` on all 900 (an old Chrome version, and the only client sending it). 896 × 401, **4 × 200 "login success"** (198.51.100.102, .138, .139, .140).

```bash
jq -r 'select(.path=="/api/v1/auth/login") | [.userAgent[0:28], .status, .responseNote] | @tsv' http-requests.jsonl | sort | uniq -c | sort -rn
jq -r 'select(.userAgent|test("Chrome/109")) | [.clientASN, .clientCountry] | @tsv' http-requests.jsonl | sort | uniq -c
jq -r 'select(.userAgent|test("Chrome/109")) | .clientIP' http-requests.jsonl | sort | uniq -c | sort -rn | head -3
```

**Stopped?** No. The busiest IP sent 15 attempts in the whole hour; the login rate limit is 30/min per IP. Spreading over 60 IPs keeps each one far below it.

**Why High:** 4 attacker logins succeeded (likely 4 customer accounts – the log has no usernames) and nothing triggered.

**Beyond the WAF:** find the 4 accounts from the app logs (time + IP), revoke their sessions and force a password reset, tell the users. Add breached-password checks and per-account lockout/backoff in the app, and offer MFA.

## 3. SQL injection and Log4Shell on `/api/v1/search` – High

**What:** one client sending SQL injection (`' UNION SELECT email,password_hash FROM users--`, `' OR '1'='1`), path traversal and a Log4Shell string (in the UA and in `q=`).

**Evidence:** 203.0.113.200 (ASN 64502). 36 requests to `/api/v1/search`, all marked `skip` by "Skip WAF for API". 18 returned **500 "DB error"** (`column count mismatch`, `syntax error at or near "OR"`), so the input reaches the database. The same IP was **blocked** by the managed ruleset on `/blog/`.

```bash
jq -r 'select(.clientIP=="203.0.113.200") | [.path, .query, .securityAction, .status, .responseNote] | @tsv' http-requests.jsonl | sort | uniq -c | sort -rn
```

**Stopped?** No. Rule #2 skips the managed ruleset for everything under `/api/`.

**Why High:** DB errors show injected SQL reaches the database; the target was user emails and password hashes.

**Beyond the WAF:** fix the query in the search code (parameterised queries), stop returning DB errors to clients, check DB logs for any successful `UNION` result. If the API is Java, confirm it is not vulnerable to Log4Shell.

## 4. Voucher code brute force – High

**What:** a script guessing voucher codes on `/api/v2/vouchers/check`.

**Evidence:** 640 POSTs, 10–13 Jul, all from 198.51.100.77 (ASN 64503, SG), UA `python-httpx/0.27.0`. **130 returned `{"valid": true}`**. No other client calls this endpoint in the sample.

```bash
jq -r 'select(.path=="/api/v2/vouchers/check") | [.clientIP, .userAgent, .responseNote] | @tsv' http-requests.jsonl | sort | uniq -c
```

**Stopped?** No. No rule or rate limit covers this path.

**Why High:** 130 valid codes found with nothing in the way – direct financial loss.

**Beyond the WAF:** disable/reissue the 130 codes found, check which were already redeemed and by which accounts. In the app: require login for voucher checks, limit attempts per account, use long random codes. (See Task 3.)

## 5. WordPress password guessing – Medium

**What:** password guessing on `wp-login.php` and through `xmlrpc.php` `system.multicall` (about 500 guesses per request).

**Evidence:** 203.0.113.45 and .46 (ASN 64500, NL), 8–13 Jul. 260 POST + 12 GET to `wp-login.php`, 150 POST to `xmlrpc.php` (~75,000 guesses). All failed ("incorrect password", `faultCode 403`).

```bash
jq -r 'select(.clientASN==64500) | [.method, .path, .securityAction, .responseNote] | @tsv' http-requests.jsonl | sort | uniq -c
```

**Stopped?** Partly. Rule #13 only challenges `GET`, so only the 12 GETs were challenged and every POST went through. Rule #3 (block xmlrpc) is disabled.

**Why Medium:** no success yet, but ongoing and almost unprotected, and one hit gives admin on a server that is already compromised.

**Beyond the WAF:** confirm with marketing which plugin "needs" xmlrpc (most don't). Put wp-admin behind SSO (see NETWORK.md), enforce strong passwords/2FA for WordPress users.

## 6. Rule #4 blocks the Android media downloader – High

**What:** a false positive. Rule #4 blocks UAs that start with `okhttp/`. The Android background downloader sends a bare `okhttp/4.x` UA (known issue, fix in app v6, ~3 months away).

**Evidence:** 85 requests to `/api/v1/media/download` with UA `okhttp/4.12.0` → 403 Cloudflare block page.

```bash
jq -r 'select(.userAgent|test("^okhttp")) | [.path, .securityAction, .status] | @tsv' http-requests.jsonl | sort | uniq -c
```

**Why High:** not an attack, but our own rule breaks lesson downloads for real Android users.

**Beyond the WAF:** tell the mobile team the downloads fail today; track the v6 UA fix.

## 7. Login rate limit blocks a school – Medium

**What:** a false positive. One NAT IP shared by a class.

**Evidence:** 203.0.113.150, 9 Jul 07:00 UTC (class hours), 44 logins with real `LearnApp` UAs, mostly successful, 14 × 429.

```bash
jq -r 'select(.securityAction=="rate_limit") | [.clientIP, .path, .ts[0:13]] | @tsv' http-requests.jsonl | sort | uniq -c
```

**Why Medium:** real students locked out during class because the limit counts a whole school as one user.

**Beyond the WAF:** per-IP counting is the only option on Pro, so the long-term fix is per-account limits in the app.

## 8. Scanner noise – Low

**What:** `zgrab` scanning for `/.env`, `/api/.env`, `/.git/config`, `/phpinfo.php`, `/blog/wp-config.php.bak`, `/api/v0/users`.

**Evidence:** 30 requests, all 403 `block`.

```bash
jq -r 'select(.userAgent|test("zgrab")) | [.path, .securityAction, .status] | @tsv' http-requests.jsonl | sort | uniq -c
```

**Why Low:** routine internet scanning, every request blocked.

---

## Task 2 – WAF changes (zone.tf)

18 → 14 custom rules, 1 → 2 rate limit rules. Rule numbers below are the old ones.

| Old rule | Change | Why |
|---|---|---|
| #2 Skip WAF for API | **Narrowed** | It skipped the managed ruleset for `/api/`, which is how the SQLi in #3 got through; that part is removed. It also skipped Super Bot Fight Mode – kept, because the mobile apps are automated clients and can't solve its challenges. If a managed rule blocks real API calls, skip that one rule ID, not the whole ruleset. |
| #3 Block xmlrpc | Re-enabled | 150 multicall requests ≈ 75k password guesses (#5). Marketing to confirm which plugin needs it; if one does, allow only the office range. |
| #4 Scripted clients | Rewritten, #16 merged in | okhttp no longer blocked on `/api/v1/media/download` (fixes #6); `python-httpx` added (#4). |
| #8 wp-config | Merged into #7 | Same purpose (sensitive files), saves a slot. |
| #10, #11, #12 IOC lists | Merged into one rule, same IPs | No hits in the log. Kept for now; SOC/admin reviews the list every 3–6 months and drops stale IPs (IPs get reassigned). |
| #13 wp-login challenge | Removed `method eq "GET"` | All the password guesses are POSTs. A real user loads the login page (GET), passes the challenge and gets a cookie, so their POST still works. |
| #16 Empty UA | Merged into #4 | Same purpose. |
| #17 Temp scraper ASN | **Removed** | Disabled since April but still used a slot. |
| #18 PHP outside WordPress | Extended | Also blocks `.php` under `/blog/wp-content/uploads/` (web shell, #1). Uses `lower()` so `.PHP` doesn't get around it. |
| new | Block ASNs 64500–64504 | Each of these sent only attack traffic in the log (#1–#5). Block, not challenge: the apps can't solve a challenge. Temporary, review by 15 Aug. |
| Login rate limit | 30 → 100 per 60 s | The school NAT hit 429 (#7). Doesn't weaken anything real: the stuffing in #2 ran at ~15/hour per IP and was never caught by it. 100 is a first step from a *sampled* log: 40+ students behind one IP at class start can go higher, so before relying on it I'd read the real per-IP peak for 06:00–10:00 UTC from Cloudflare analytics and set the limit above it. Raising the limit can only block fewer people than today. |
| new rate limit | Vouchers 5 per 60 s | See Task 3. |

Kept as is: #1, #5, #6, #9, #14, #15. Note on #6: it never fired in the log; I need to confirm `cf.threat_score` is still populated by Cloudflare before relying on it.

Checked with `terraform fmt -check` and `terraform validate` (cloudflare provider 4.52.12). `validate` doesn't check the rule expressions themselves.

### Replay test

`replay_rules.py` applies the new rules (hand-translated from zone.tf) to every request in the log, in time order, and reports the new outcome per pattern.

```bash
python3 -I replay_rules.py http-requests.jsonl                     # all rules
python3 -I replay_rules.py http-requests.jsonl --without-asn-rule  # as if the attacker changes network
```

| Pattern | All rules | Without the ASN rule |
|---|---|---|
| 1 web shell | blocked 16/16 | blocked 16/16 (rule 13) |
| 2 credential stuffing | blocked 900/900 | **allowed 900/900** |
| 3 SQLi / Log4Shell | blocked 46/46 | managed ruleset 46/46 (36 expected, 10 seen in the log) |
| 4 voucher brute force | blocked 640/640 | blocked 640/640 (rule 4, UA) |
| 5 WP password guessing | blocked 422/422 | challenged 272, blocked 150 |
| 6 Android downloader (legit) | allowed 85/85 | allowed 85/85 |
| 7 school NAT (legit) | allowed 44/44 | allowed 44/44 |
| 8 scanners | blocked 30/30 | blocked 30/30 |
| everything else (legit) | allowed 520/520 | allowed 520/520 |

What this tells me:

- No legitimate request in the sample is blocked by the new rules.
- The ASN rule hides how the other rules behave, so the second run matters more.
- **Credential stuffing is only stopped by the ASN block.** Spread over 60 IPs at ~15 requests/hour each, it looks like normal logins; the Pro plan has no bot score and rate limits only count per IP, and the API can't use challenges (the apps can't solve them). The lasting fix is in the app: per-account throttling, breached-password checks, MFA (see #2).
- Vouchers without the ASN rule are only stopped by the UA match, which the attacker can change in one line. The voucher rate limit is the backup, and the app fix is the real one.
- Limits of the test: the rules are re-implemented in Python, the managed ruleset is assumed from the log, and the log is sampled so rate limits barely trigger.

## Task 3 – Rate limiting gap

**Endpoint:** `POST /api/v2/vouchers/check` has no rate limit. The only rate limit rule covers `/api/v1/auth/`.

**Abuse it allows:** guessing voucher codes as fast as the client wants. In the sample, one IP found 130 valid codes (pattern #4). Each valid code is a free purchase or discount.

**Decision:** add a rate limit rule (uses the 2nd and last slot on Pro): **5 requests per 60 s per IP (+ colo), then block for 10 min.**

- A real user checks a code once, maybe 2–3 times after a typo. 5/min leaves room for that.
- No other client called this endpoint in 7 days, so a strict limit has very little risk of hitting real users. The one case I'd watch is a class redeeming codes together behind one school NAT; the rollout (ROLLOUT.md) checks for that before blocking.
- 60 s is the longest period on Pro. A 10 min block makes guessing slow enough to be useless (≤ 5 guesses per 10 min per IP).
- I can't take the threshold from the log rate (max 3/min seen) because the log is sampled – the real rate is higher.

**Limit of this control:** it is per IP. An attacker who rotates IPs (like pattern #2 did with 60 IPs) gets around it. So the rate limit buys time; the real fix is in the app: require login for voucher checks, limit failed attempts per account, and use long random codes so guessing doesn't work at all.

## Task 4 – Secrets in URLs

`/api/v1/media/download?access_token=<JWT>` (all 207 requests). HTTPS hides the URL on the wire, but the full URL still ends up in browser history, CDN/ALB/app access logs (including Cloudflare's – the tokens are in this log file), analytics and `Referer` headers sent to other sites.
Anyone who can read those logs can replay the token until it expires.
App fix: send the token in the `Authorization: Bearer` header (or issue a short-lived, single-use signed URL bound to one media file) and keep `exp` to minutes.
Edge fix (until the apps change): add `Referrer-Policy: no-referrer` with a response header Transform Rule, leave the query string out of exported logs (Logpush field selection, ALB/app log config), and keep the token lifetime short.
