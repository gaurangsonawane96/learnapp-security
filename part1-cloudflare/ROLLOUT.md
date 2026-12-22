# Part 1 – Rollout plan

Stop active attacks today, close the Cloudflare bypass next, then tighten rules that could hit real users. One change at a time, each with a rollback switch.

## Testing without a "log" action (Pro)

- **Replay:** `replay_rules.py` – no legitimate request blocked in 7 days.
- **Shadow rule:** copy of the new rule as the *last* rule, action `skip` + logging. Nothing follows it, so it changes nothing, but matches show in Security Events (*verify in a test zone first*). 7 slots free.
- **Header count mode:** requests without the header go to a second target group with the same pods; CloudWatch `RequestCount` shows who would be blocked.

## Phases

| Phase | Change | Rollback switch |
|---|---|---|
| **0 – today** | Fix false positives: okhttp exemption (rule 4), login limit 30 → 100. Block PHP in uploads (13), attacker ASNs (2). | Revert the single rule (Terraform revert or dashboard toggle). |
| **1 – days 1–5: network** | 1. Check ALB access logs for direct (non-Cloudflare) clients; move QA builds to a staging hostname behind Cloudflare. 2. SSL Full (strict). 3. Cloudflare sets the header + ALB in count mode. 4. Enforce: default action 403. 5. SG to Cloudflare ranges only. | 2: back to Full. 4: default action back to forward. 5: re-add `0.0.0.0/0`. |
| **2 – days 3–7: WAF rules with false-positive risk** | Shadow first, then enforce: managed rules on `/api/` (shrink the old skip one path at a time, `/api/v1/search` first), wp-login challenge on all methods, xmlrpc block (after marketing confirms), voucher rate limit. | Re-enable old rule #2 for the affected path, or disable the one rule. |
| **3 – weeks 2–3: admin and blog** | Rebuild the blog VM. Tunnel + Access on a temporary hostname, pilot with 2–3 support staff and marketing, then switch DNS. Remove admin from the public ingress last. | Point DNS back to the old record. |

Network first because every WAF rule can be bypassed until it is closed. Phase 1 steps 1–3 change nothing for customers, so phase 2 shadow rules can run alongside.

## What I measure

- Security Events per rule: any `LearnApp/` UA or office IP in a new rule's matches.
- 403 / 429 / 5xx per host vs the same hour last week; Cloudflare 526 (origin certificate) after Full (strict).
- Count target group: anything except scanners before enforcing the header.
- App team error dashboards (Android downloads, login) and support tickets.

## When to switch to blocking

After **48 hours** of shadow/count mode with zero legitimate matches, including **a weekday 06:00–10:00 UTC** (school logins). Enforce on a weekday morning with the owner watching for an hour, never on a Friday.

## People

Tell the mobile team (QA hostname), marketing (xmlrpc, wp-admin via Google) and support (admin via Google) before their change. Each change has one owner and its rollback switch in the ticket.
