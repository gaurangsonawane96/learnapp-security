# Part 3 – Findings in the current setup

## Summary

Two things need action today, before any redesign:

1. A **live payment-provider key is in git** (`payments/values.yaml`). Revoke it at the provider; deleting the line doesn't help, it stays in history.
2. **Any pull request runs the deploy with an AWS key that can read every secret in the account.** Remove the `pull_request` trigger and cut the IAM user down now, then replace it with OIDC.

The rest comes from one habit: secrets are handled by hand, by people, with no identity per service and no rotation. That is what the target design fixes.

Files are in `platform-gitops/` (provided, not committed here). Line numbers refer to those files.

## Assumption: the database is an Aurora cluster

`terraform/variables.tf` names it `rds_instance_identifier = "orders-db"`, but the app connects to `orders-db.cluster-xyz.eu-west-1.rds.amazonaws.com` (`apps/orders-api/deployment.yaml:20`). `.cluster-` is an Aurora cluster endpoint. I trust the connection string over the variable name and treat `orders-db` as an **Aurora PostgreSQL cluster**. If it is a single RDS instance, only the resource type in the Terraform changes; the design stays the same.

## Findings

| # | Severity | Finding | Evidence | Why it matters |
|---|---|---|---|---|
| A | **Critical** | Live payment-provider key committed to git | `apps/payments/values.yaml:8-9` | Anyone with repo read access can charge or refund as us. Stays in git history after removal. |
| B | **Critical** | Pull requests run the deploy with the prod AWS key | `.github/workflows/deploy.yml:5`, `:15-16`, `:21` | Code in any PR branch runs with the key: print it, read all secrets (C), push images (D). PRs also deploy. |
| C | **Critical** | CI can read and delete every secret | `iam/gha-deploy-policy.json:5` (`secretsmanager:*` on `*`) | The deploy needs no secrets at all. Together with B, one PR = every secret in the account. |
| D | High | CI has full control of every ECR repository | `iam/gha-deploy-policy.json:4` (`ecr:*` on `*`) | Can overwrite or delete any service's images – a supply-chain path into prod. |
| E | High | Long-lived IAM user key, never rotated | `deploy.yml:14` ("created 2023-02, never rotated"), CONTEXT | Almost 4 years valid. A leak would go unnoticed and keep working. |
| F | High | Secret values sent in direct chat | `docs/secrets-runbook.md:6` | Prod secrets live in chat history, outside any access control we own. |
| G | High | Secrets created from laptops with cluster-admin | `docs/secrets-runbook.md:7-10` | Every platform engineer's laptop is full control of prod. No audit of who changed which secret. |
| H | High | Every engineer can read every prod secret | `docs/secrets-runbook.md:13` | No least privilege; nobody rotates when someone leaves. |
| I | High | No rotation and no inventory | `docs/secrets-runbook.md:16`, CONTEXT | A leaked secret stays valid forever, and we can't even list what we have. |
| J | High | Rotating the DB password today causes an outage | `deployment.yaml:23` + CONTEXT (password read once at start, pool of 20 held for hours, no retry) | After a change, every new connection fails until pods restart. That is why nobody rotates. |
| K | Medium | Pods run as the `default` service account | `deployment.yaml:14` | No per-service identity, so no per-service AWS access (IRSA). |
| L | Medium | All apps in the Argo CD `default` project | `argocd/application-orders-api.yaml:7` | No limit on source repo, cluster or namespace; no per-team RBAC. |
| M | Medium | Merge to `main` goes straight to prod | `argocd/application-orders-api.yaml:10`, `:16` | Auto-sync from `main`, no staging step or approval. |
| N | Medium | Image by tag, not digest | `deployment.yaml:17` | With D, someone can replace the image behind `2.41.0` without a Git change. |
| O | Medium | Actions pinned to tags, not commit SHAs | `deploy.yml:11`, `:12`, `:19` | A hijacked action tag runs with the AWS key. |
| P | Low | No `permissions:` block | `deploy.yml` (missing) | `GITHUB_TOKEN` gets the repo default, possibly write. |
| Q | Low | Runbook not maintained | `docs/secrets-runbook.md:3` (March 2024) | The documented process is the insecure one, and nobody owns it. |

## What fixes what

| Fix | Findings |
|---|---|
| Revoke PSP key, move it to Secrets Manager | A |
| GitHub OIDC role per repo/branch, no IAM user, no secrets permissions | B, C, D, E, P |
| Secrets Manager + External Secrets, IRSA per service, no human handling values | F, G, H, K |
| Rotation with two DB users (ROTATION.md) | I, J |
| AppProject per team, staging before prod, pinned images and actions | L, M, N, O |
