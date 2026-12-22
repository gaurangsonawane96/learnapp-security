# Part 5 – Security design for learnapp

**In one line:** first close the paths attackers are already using (origins that skip the WAF, CI that hands out AWS power, keys that never expire), then make every control produce its own audit evidence, so SOC 2 in month 6 is a by-product, not a project.

## 1. Target

```mermaid
flowchart LR
  subgraph STAFF[Trust boundary: staff identity]
    GW[Google Workspace<br/>SSO + enforced 2SV / passkeys]
    BG[Break-glass: 2 AWS root/admin creds<br/>hardware keys, sealed, alert on use]
  end
  subgraph DELIVERY[Trust boundary: delivery]
    GH[GitHub<br/>SSO, branch protection, CODEOWNERS,<br/>push protection]
    CI[GitHub Actions<br/>OIDC per repo + environment<br/>gitleaks, semgrep, trivy, checkov]
    ECR[ECR<br/>immutable tags, scan]
    ARGO[Argo CD<br/>AppProject per team, SSO RBAC]
  end
  subgraph RUNTIME[Trust boundary: production AWS account]
    CF[Cloudflare<br/>WAF, rate limits, Access]
    ALB[ALB: Cloudflare IPs + origin header]
    EKS[EKS<br/>IRSA per service, PSS restricted]
    SM[Secrets Manager + KMS<br/>ESO, rotation]
    DATA[(RDS / S3<br/>KMS, no public access)]
  end
  subgraph LOGS[Trust boundary: log archive account]
    LA[(S3 Object Lock<br/>CloudTrail org trail, EKS audit,<br/>Cloudflare Logpush, GuardDuty)]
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

**Boundaries:** staff identity is the only way in (no IAM users, no shared passwords). Code reaches production only through Git → CI → ECR → Argo CD. Production accepts traffic only from Cloudflare. Logs leave production for an account nobody in production can change.

## 2. Top 5 risks today

| # | Risk | Evidence | Control |
|---|---|---|---|
| 1 | **Long-lived keys that leak and keep working** | Part 2: key used 7 minutes after the push, attacker made a second key; Part 3: live PSP key in Git; Part 4: AWS key in history | No IAM users (SCP denies `CreateAccessKey`); Secrets Manager + ESO with rotation; GitHub push protection; leak alerts to on-call, not a mailbox |
| 2 | **CI and PRs can act on AWS** | Part 3: PRs deploy with a key that reads every secret; Part 4: `pull_request_target` + admin OIDC role | OIDC per repo **and** environment, no `*`; PRs run without credentials |
| 3 | **Controls that can be walked around** | Part 1: ALB and blog reachable without Cloudflare; admin tool with local accounts, no MFA; `/api/` skipped managed rules | Origins accept only Cloudflare; staff apps behind Access + Google SSO |
| 4 | **Unreviewed, unpatched apps in production** | Part 1: compromised WordPress, SQLi on `/search`; Part 4: unauthenticated RCE about to ship | CI gates on PRs, nightly image scans, owner per service, WordPress patched or replaced |
| 5 | **Attacks go unnoticed for days** | Part 1: web shell for 7 days; Part 2: noticed after 2 days; Part 1: 4 accounts taken over silently | Central logs + GuardDuty + a few high-signal alerts (new key/IP, root use, WAF spikes) with a runbook and on-call |

## 3. Plan

| Months | Ships (owner) | Evidence for the auditor | Left for later |
|---|---|---|---|
| **0–2** | Incident clean-up from Parts 1–2 (**me**). Google SSO + 2SV everywhere, Identity Center, delete IAM users, break-glass (**me**). Cloudflare-only origins, Access for admin/blog (**with platform**). OIDC for CI, PR rules, push protection (**me**). CloudTrail org trail, GuardDuty, log archive account (**me**). Connect compliance platform (**me**) | SSO/MFA reports, IAM credential report with zero users, branch protection settings, CloudTrail/GuardDuty enabled across accounts | Full SIEM – alerts from GuardDuty and Athena are enough at this size |
| **2–4** | Secrets Manager + ESO for all services, rotation (**with platform**). AppProjects per team (**with platform**). CI gates in every repo (**me**). Access reviews, quarterly (**me**, run by managers). Incident runbook + one tabletop exercise (**me**) | Secret inventory with rotation dates, CI gate results per PR, signed access reviews, tabletop notes | Vault / dynamic DB credentials – Secrets Manager covers SOC 2 |
| **4–6** | Vulnerability SLA process with tickets (**me**). Backups + restore test (**hand-off** to platform: they own the databases). Policies, risk register, vendor list (**hand-off** to compliance platform templates; I review). Security awareness training (**hand-off** to People/HR, platform tool). External pen test (**hand-off**, ~$15k of the budget) | SLA reports, restore test record, approved policies, training completion, pen test report and fixes | Bug bounty, bot management upgrade – after the pen test findings are closed |

ISO 27001 (month 12) reuses all of this; months 6–12 add the ISMS scope, Statement of Applicability and internal audit (hand-off to the compliance lead with me as risk owner).

**Budget (~$40k):** pen test ~$15k, GuardDuty/Security Hub/CloudTrail data events ~$8–10k, Cloudflare Zero Trust seats above 50 users if needed, the rest kept for the post-pen-test fixes. Scanners are open source.

**My first 30 days, by hand:** WAF and origin lockdown from Part 1; leaked-key containment and the detection rule from Part 2; GitHub OIDC roles and the PR workflow fix (Parts 3–4); SCP denying IAM user keys; CloudTrail org trail + GuardDuty + three alerts; the secrets Terraform module for the first service.

## 4. Developer friction

**CI security gates.** A gate that fails on noise gets disabled. So: only high-signal checks block (secrets, critical/high with a fix, a short IaC list), the rest comments; results show inline on the PR in under 3 minutes; a false positive is suppressed in the code with a reason and reviewed by me within a day – no ticket.

**No direct production access.** Developers lose `kubectl` on prod and secret values. In return: Argo CD shows logs and status, staging allows sync and restart, adding a secret is one PR the team approves itself (DEV-GUIDE.md), and on-call gets just-in-time elevated access through Identity Center for an hour, logged. If the safe way is the fastest way, nobody routes around it.
