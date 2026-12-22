# Part 1 – Network path through the WAF

## Summary

Today the WAF is optional: the API's ALB and the blog VM both accept traffic from the whole internet, so anyone who finds them skips every rule in `zone.tf`. The admin tool sits on the same public ALB with local accounts and no MFA.

Target:

- **Public API:** keep the ALB, but only Cloudflare can reach it (security group = Cloudflare IP ranges) and only **our** zone gets through (secret `X-Origin-Verify` header checked by the ALB). SSL mode Full (strict).
- **Admin tool and blog:** no inbound ports at all. Cloudflare Tunnel (`cloudflared` connects out) plus Cloudflare Access with Google Workspace login and 2-step verification.

Terraform: `network/` (`terraform validate` passes with aws ~> 5.0, cloudflare ~> 4.52).

## Ways around Cloudflare today

| # | Path | Evidence |
|---|---|---|
| 1 | Direct to the ALB's AWS hostname | `alb-sg.tf`: `alb_public` 443 from `0.0.0.0/0` |
| 2 | The ALB is easy to find | `CURRENT.md`: it serves the `*.learnapp.example` certificate to any client; Censys/Shodan index certificates, so searching the domain finds the ALB IPs |
| 3 | QA mobile builds use the bypass on purpose | `CURRENT.md`: QA builds call the ALB hostname "to test without Cloudflare" |
| 4 | Direct to the blog VM | `wp_blog` 80/443 from `0.0.0.0/0`, public IP `198.51.100.40` |
| 5 | SSH to the blog VM from anywhere | `wp_blog` 22 from `0.0.0.0/0` |
| 6 | `app.learnapp.example` static hosting (assumption, not checked) | If it's an S3 website or other public endpoint, it can be fetched directly. Lower risk (static files, no API), but lock it the same way (bucket/origin only reachable from Cloudflare). |
| 7 | Other DNS records (assumption, not checked) | Grey-cloud records, mail records or old DNS history can reveal origin IPs. Check before calling this done. |

## Other things I would not accept

| Problem | Why |
|---|---|
| Admin tool on the public ALB, local accounts, no MFA | 12 support staff, mostly from home. One guessed or reused password = access to the customer admin tool, from anywhere. |
| SSL mode Full, not Full (strict) | Cloudflare encrypts to the origin but doesn't check its certificate. Anything in between can pose as the origin (and would see the secret header). |
| Unrestricted egress on both SGs | A compromised host (the blog already is) can download tools and connect anywhere. No evidence in the logs that it did, but nothing stops it. My SGs narrow it (ALB → VPC only; blog → 7844 and 443 only), but 443 to anywhere remains for updates – closing that needs an egress proxy with a domain allowlist, which I left for later. |
| Admin and public API share one ALB | A mistake on one (listener rule, SG, certificate) affects both. |

## Target design

```mermaid
flowchart LR
  subgraph Internet
    U[Customers<br/>apps + web]
    S[Support staff<br/>home / office]
    M[Marketing + agency]
    X[Anyone else]
  end

  subgraph CF[Cloudflare - learnapp.example zone]
    WAF[WAF + rate limits<br/>+ managed rules]
    HDR[Transform rule:<br/>set X-Origin-Verify]
    ACC[Access:<br/>Google Workspace + 2SV]
  end

  subgraph AWS[AWS VPC]
    ALB[Public ALB<br/>SG: Cloudflare IPs only<br/>rule: header must match, else 403]
    NGX[ingress-nginx<br/>strips X-Origin-Verify]
    API[api pods]
    CFDA[cloudflared<br/>admin tunnel, in EKS]
    ADM[admin-tool]
    CFDB[cloudflared<br/>blog tunnel, on VM]
    WP[WordPress VM<br/>no public IP, no inbound]
  end

  U -->|api.learnapp.example| WAF --> HDR -->|HTTPS, Full strict| ALB --> NGX --> API
  S -->|admin.learnapp.example| ACC
  M -->|/blog/wp-admin, wp-login| ACC
  U -->|www.learnapp.example/blog| WAF
  ACC -.tunnel.- CFDA --> ADM
  WAF -.tunnel.- CFDB --> WP
  ACC -.tunnel.- CFDB
  X -. blocked by SG .-x ALB
  X -. nothing listening .-x WP
```

Paths:

- **Public:** customer → Cloudflare WAF → header added → ALB (Cloudflare IPs + header) → ingress-nginx → api pods.
- **Staff / admin:** staff → Cloudflare Access (Google login, 2SV, staff email domain) → admin tunnel → admin-tool. The admin hostname is removed from the public ALB.
- **Blog:** readers → Cloudflare WAF → blog tunnel → WordPress. `/blog/wp-admin` and `wp-login.php` also need Access, which replaces the office-IP skip (WAF rule #1) and the wp-login challenge (#10). The agency's SSH goes through Access for SSH or AWS SSM; port 22 is closed.

## How the origins accept only Cloudflare

**Chosen:** a mix, sized to the risk of each path.

| Path | Method | Why |
|---|---|---|
| Public API | SG limited to Cloudflare IP ranges + secret header + Full (strict) | Busiest path, no downtime allowed. Smallest change that closes the bypass, no new component in the customer path, rollback is one SG rule. |
| Admin, blog | Cloudflare Tunnel + Access | Low traffic, staff only. Strongest option: no inbound ports, nothing to scan, and SSO/MFA in front for free (Zero Trust free tier, up to 50 users). |

**Why both SG and header for the API.** Cloudflare IPs are shared by every Cloudflare customer. Someone can point their own zone at our ALB and arrive from a Cloudflare IP without passing our WAF. The header proves the request went through our zone; the SG stops everyone else from even trying.

**Header details**

- Value: 256-bit random (`openssl rand -hex 32`), kept in AWS Secrets Manager, never in git or on app servers.
- Cloudflare **sets** it (overwrites anything a client sends), after the WAF.
- ALB listener rule forwards only when it matches; the listener's default action is a fixed 403.
- ingress-nginx removes it before the app, so the app can't log or echo it.
- If it leaks: the attacker still needs their own Cloudflare zone to use it, and the result is a WAF bypass – the same as today, not data access. You'd see it as ALB requests that Cloudflare never logged. Fix: rotate.
- Rotation: see below.

**Rotating the header (design, not built – no real environment to test it against)**

A scheduled job (CI with an OIDC role, every 90 days, and at once on any suspicion of a leak or when someone with Cloudflare access leaves). The ALB rule can hold two values, which makes it zero-downtime:

| Step | Action | Check before the next step |
|---|---|---|
| 1 | Read current value (OLD) from Secrets Manager | Cloudflare is really sending OLD (read back from the API) |
| 2 | Generate NEW, store it as `AWSPENDING` | Stored first, so NEW isn't lost if the job dies |
| 3 | ALB accepts OLD + NEW | Health checks through Cloudflare return 200 |
| 4 | Cloudflare sends NEW | Read back from the API; wait ~60 s for all data centres |
| 5 | ALB accepts only NEW | Health checks again – **this is the real test** |
| 6 | NEW becomes `AWSCURRENT` | Post success to Slack |

- The check in step 4 proves little: the ALB still accepts OLD, so requests pass either way. Only step 5 shows Cloudflare really switched.
- On any failure: put the ALB back to OLD + NEW (safe state), stop, post the failed step to Slack.
- Secrets never on a command line or in a Slack message; the Cloudflare token only has "Transform Rules: Edit" on this zone.

**Rejected alternative 1 – Cloudflare Tunnel for the API too.** Strongest, but it puts `cloudflared` in front of all customer traffic (sizing, HA, a new failure point) at the same time as the WAF changes. Revisit once the API path is stable.

**Rejected alternative 2 – Authenticated Origin Pulls (mTLS).** The zone-level version uses a Cloudflare certificate shared by all customers, so another zone presents the same certificate – same problem as IP allowlisting. Only per-hostname AOP with our own certificate fixes that, and it needs a certificate lifecycle plus ALB mTLS trust store. The header gives the same protection with less to run.

## What the Terraform covers

| File | What |
|---|---|
| `network/alb-sg.tf` | ALB: 443 only from Cloudflare ranges (read from the provider), egress only to the VPC. Blog VM: no inbound; egress only 7844 (tunnel) and 443. |
| `network/origin-header.tf` | Transform rule that sets the header, SSL Full (strict) + TLS 1.2 minimum, ALB listener rule that checks it. The header value is ignored after creation – the rotation job owns it. |
| `network/tunnel-access.tf` | Two tunnels (admin in EKS, blog on the VM – separate so a stolen blog token can't serve admin), DNS records, Access apps and policies. |

Not in Terraform here (owned elsewhere or a manual step):

- ALB listener default action → fixed 403 (listener defined outside this code).
- ingress-nginx: drop the header, e.g. `proxy_set_header X-Origin-Verify "";`.
- Blog VM: rebuild from a clean image (it is compromised), no public IP, `cloudflared` installed.
- Remove `admin.learnapp.example` from the public ingress once the tunnel works.
- QA builds: a staging hostname through Cloudflare, with an Access service token instead of the ALB hostname.

## Assumptions

- The blog database is local to the VM. If it is RDS, add egress 3306 to the VPC range.
- Google Workspace enforces 2-step verification for staff, and is already added as a login method in Cloudflare Zero Trust.
- IDs and ARNs in `variables.tf` are placeholders.
