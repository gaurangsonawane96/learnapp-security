# learnapp – security take-home

All five parts are done. Everything is fictional; nothing was applied to a real account.

## Where to look first

1. `part1-cloudflare/FINDINGS.md` – the request logs show the blog server is already compromised (web shell, DB password and AWS keys read), 4 attacker logins succeeded, SQLi reaching the DB.
2. `part2-incident/INCIDENT.md` – the leaked key was used 7 minutes after the push and user exports are still being taken every night; containment without stopping the job.
3. `part3-secrets/terraform/` – the key policy and trust policies, with a comment on every condition.

## What I did

**Part 1 – Cloudflare.** `jq` log analysis (queries in FINDINGS.md); `zone.tf` 18 → 14 rules plus a voucher rate limit. `replay_rules.py` replays the new rules against the log, also without the attacker-ASN rule – showing credential stuffing needs an app-side fix. Origins locked to Cloudflare (IP ranges + secret header); admin and blog behind Tunnel + Access.

**Part 2 – Leaked key.** Timeline, containment that cuts the attacker with an IP-conditioned Deny before touching the job's key, and `detection.sql`, tested hourly over the export (`detection-test.sh`).

**Part 3 – Secrets.** Secrets Manager + External Secrets per service, alternating-user DB rotation (the app's pools can't survive single-user), GitHub OIDC for one environment, Argo CD AppProject + RBAC, review of the AI draft.

**Part 4 – Scan.** Five scanners, 19 triaged rows, the two worst issues fixed; the new test fails against the old code, so it really detects the bug.

**Part 5 – Design.** Top 5 risks from Parts 1–4, a 6-month plan with owner and audit evidence.

## What I cut, and why

- Docker wasn't running, so the quote-service image wasn't built or scanned (Part 4 says so).
- The origin-header rotation is a design in NETWORK.md, not a script – I had no environment to test a script against.
- Terraform is validated, not planned against real accounts; IDs and ARNs are placeholders.
- I couldn't confirm two Cloudflare details (whether `cf.threat_score` is still populated; whether a last-position `skip` rule shows in Security Events). Both are marked "verify first".

## Checks

`.github/workflows/checks.yml` runs `scripts/check.sh` on every push: gitleaks (full history), `terraform fmt` + `validate`, kubeconform (with CRD schemas), actionlint, shellcheck, Python syntax.

```bash
./scripts/check.sh
```

## Fictional secrets

No allowlist was needed. The only key IDs in the repo are AWS's documentation examples (`…EXAMPLE`), which gitleaks ignores by default. In Part 4 I shortened the two key IDs from the scanned repo (`AKIAQ4…XJK3M`) instead of quoting them, and `fixes.diff` doesn't touch the fixture file.

## Not in this repo

The provided logs, `leaked-commit.diff`, `platform-gitops/`, `ai-draft/`, the bundle and its clone (`.gitignore` blocks them). Line numbers in my answers refer to those files.

## AI

See `AI-USAGE.md`, including the places where the AI was wrong, how each was caught, and what an independent review found after I thought I was done.
