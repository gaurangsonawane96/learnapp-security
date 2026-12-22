# Part 5 – Security design for learnapp

**In one line:** close the paths attackers already use (origins that skip the WAF, CI with AWS power, keys that never expire), then make every control produce its own audit evidence, so SOC 2 is a by-product.

## 1. Target

```mermaid
flowchart LR
  subgraph STAFF[Trust boundary: staff identity]
    GW[Google Workspace<br/>SSO + enforced 2SV / passkeys]
    BG[Break-glass<br/>hardware keys, alert on use]
  end
  subgraph DELIVERY[Trust boundary: delivery]
    GH[GitHub<br/>SSO, branch protection, push protection]
    CI[GitHub Actions<br/>OIDC per environment, scanners]
    ECR[ECR<br/>immutable tags, scan]
    ARGO[Argo CD<br/>AppProject per team, SSO RBAC]
  end
  subgraph EDGE[Trust boundary: Cloudflare]
    CF[Cloudflare<br/>WAF, rate limits, Access]
  end
  subgraph RUNTIME[Trust boundary: production AWS account]
    ALB[ALB: Cloudflare IPs + origin header]
    EKS[EKS<br/>IRSA per service]
    SM[Secrets Manager + KMS<br/>ESO, rotation]
    DATA[(RDS / S3<br/>KMS, no public access)]
  end
  subgraph LOGS[Trust boundary: log archive account]
    LA[(S3 Object Lock<br/>CloudTrail, EKS audit, Logpush, GuardDuty)]
    AL[Alerts to on-call]
  end
  CAP[Compliance platform<br/>pulls evidence]

  GW -- SAML/OIDC --> GH & ARGO & CF
  GW -- Identity Center --> RUNTIME
  GH --> CI -- push by digest --> ECR --> ARGO --> EKS
  Users((Users)) --> CF --> ALB --> EKS
  EKS --> SM
  EKS --> DATA
  RUNTIME -. logs .-> LA --> AL
  CAP -. read-only API .-> GW & GH & RUNTIME & LA
```

**Boundaries:** staff identity is the only way in (no IAM users, no shared passwords). Code reaches production only via Git → CI → ECR → Argo CD. Production accepts traffic only from Cloudflare. Logs go to an account production can't change.

## 2. Top 5 risks today

| # | Risk | Evidence | Control |
|---|---|---|---|
| 1 | **Long-lived keys that leak and keep working** | Part 2: used 7 min after the push, second key created; Part 3: PSP key in Git; Part 4: key in history | No IAM users (SCP denies `CreateAccessKey`); Secrets Manager + rotation; push protection; leak alerts to on-call |
| 2 | **CI and PRs can act on AWS** | Part 3: PRs deploy with a key that reads every secret; Part 4: `pull_request_target` + admin role | OIDC per repo **and** environment, no `*`; PRs get no credentials |
| 3 | **Controls that can be walked around** | Part 1: origins reachable without Cloudflare; admin tool without MFA; `/api/` skipped managed rules | Origins accept only Cloudflare; staff apps behind Access + Google SSO |
| 4 | **Unreviewed, unpatched apps** | Part 1: compromised WordPress, SQLi; Part 4: unauthenticated RCE about to ship | CI gates, nightly image scans, owner per service, WordPress patched or replaced |
| 5 | **Attacks go unnoticed for days** | Part 1: web shell for 7 days, 4 attacker logins unnoticed; Part 2: noticed after 2 days | Central logs, GuardDuty, a few high-signal alerts (new key/IP, root use, WAF spikes), runbook, on-call |

## 3. Plan

| Months | Ships (owner) | Evidence for the auditor | Left for later |
|---|---|---|---|
| **0–2** | Incident clean-up from Parts 1–2, OIDC for CI, PR rules, push protection (**me**). Google SSO + 2SV, Identity Center, break-glass (**me**; deleting IAM users **with platform**). Cloudflare-only origins, Access for admin/blog (**with platform**). CloudTrail org trail, GuardDuty, log archive account (**with platform**). Compliance platform connected (**hand-off** to its owner; I map controls) | SSO/MFA reports, credential report with zero IAM users, branch protection, CloudTrail/GuardDuty in every account | Full SIEM – GuardDuty + Athena alerts are enough at this size |
| **2–4** | Secrets Manager + ESO for all services, rotation (**with platform**). AppProjects per team (**with platform**). CI gates in every repo (**me**). Quarterly access reviews (**me**). Incident runbook + tabletop (**me**) | Secret inventory with rotation dates, CI results per PR, signed access reviews, tabletop notes | Vault – Secrets Manager covers SOC 2 |
| **4–6** | Vulnerability SLAs with tickets (**me**). Backups + restore test (**hand-off** to platform, they own the databases). Policies, risk register, vendors (**hand-off** to platform templates; I review). Awareness training (**hand-off** to HR). External pen test (**hand-off**) | SLA reports, restore record, approved policies, training completion, pen test report and fixes | Bug bounty, bot management – after pen test fixes |

ISO 27001 (month 12) reuses this; months 6–12 add ISMS scope, Statement of Applicability and internal audit (hand-off, I own the risks).

**Budget (~$40k, my estimates):** pen test ~$15k, GuardDuty/Security Hub/CloudTrail data events ~$8–10k, Zero Trust seats if staff exceed 50, the rest for pen-test fixes. Scanners are open source.

**My first 30 days, by hand:** Part 1 WAF and origin lockdown; Part 2 containment and detection; GitHub OIDC roles and PR workflow fix (Parts 3–4); the SCP denying IAM user keys; three alerts; the secrets module for the first service.

## 4. Developer friction

**CI security gates.** A gate that fails on noise gets disabled. Only high-signal checks block (secrets, critical/high with a fix, a short IaC list); the rest comments. Results appear on the PR in under 3 minutes; a false positive is suppressed in code with a reason, reviewed by me within a day – no ticket.

**No direct production access.** Developers lose prod `kubectl` and secret values. In return: Argo CD shows logs and status, staging allows sync and restart, a new secret is one PR the team approves itself, and on-call gets one hour of logged elevated access through Identity Center. Make the safe way the fastest.
