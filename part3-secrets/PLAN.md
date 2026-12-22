# Part 3 – Rollout plan

`orders-api` first, then the other ~25 services in small waves. No big bang: each service is migrated with its **current** values (nothing changes for the app), and rotated later, on its own day.

## Phase 0 – this week (stop the bleeding)

| Do | Check / measure | Rollback |
|---|---|---|
| Revoke the PSP live key at the provider, issue a new one into Secrets Manager, remove it from `payments/values.yaml` (FINDINGS A) | Old key rejected by the provider; payments still work with the new one | Provider keeps the old key until we confirm – revoke only after the new one works |
| Remove `pull_request` from `deploy.yml`; cut `gha-deploy` to ECR push on the needed repos, drop `secretsmanager:*` (B, C, D) | Next main deploy still works | Re-attach the old policy (kept in Git) |
| EKS envelope encryption check: `aws eks describe-cluster --query cluster.encryptionConfig`; enable with our KMS key if empty, then rewrite existing Secrets | Command shows our key ARN | One-way; test on staging first |
| Inventory: list every Kubernetes Secret (names and keys only, `kubectl get secret -A -o custom-columns=...`, no values), owner, where it came from | A list with an owner per secret | – |
| Install ESO (≥ 0.17) and Reloader, no stores yet | Pods healthy | Uninstall – nothing uses them yet |

## Phase 1 – weeks 2–3: orders-api

1. `terraform apply` of `terraform/` (staging first, then prod). Bootstrap and first rotation as in ROTATION.md.
2. CI: add the OIDC role, switch `deploy.yml` (ci/), run both for a few days. Then disable the `gha-deploy` key, wait a week watching CloudTrail for any use of it, then delete the user (E).
3. Move orders-api to the `orders` AppProject (argocd/).
4. Turn `terraform/` into the `service-secret` module and create the write-only `secrets-writer-<team>` SSO roles that DEV-GUIDE.md relies on.

Measure: ESO `Ready`, Aurora auth failures (0), rotation Lambda errors (0), deploys still green.
Rollback: Deployment back to `orders-api-secrets` (kept until step 7 of the bootstrap); CI back to the key (disabled, not deleted, for one week).

## Phase 2 – weeks 4–8: other services, waves of 3–5

Order by risk: services with live third-party keys and databases first (payments next), internal ones last. Per service, with the same Terraform module and manifests:

1. Create the secret and roles; copy the **current** value from the existing Kubernetes Secret (same pipe as ROTATION.md, nobody sees it).
2. Switch the Deployment to the ESO Secret – same value, so a restart changes nothing.
3. Rotate on a separate day: databases through the rotation Lambda (two users), third-party keys through the provider by the owning team.

Measure per wave: services migrated, secrets with rotation on, oldest "last rotated" date, ESO sync errors, auth failures.
Rollback per service: point the Deployment back at the old Secret (kept until the first rotation succeeded).

## Phase 3 – after the last wave: remove the old way

- Rotate every value that was in the shared "prod secrets" note (all engineers have seen them), then delete the note (H).
- Remove cluster-admin kubeconfigs from laptops; humans use read-only SSO roles, break-glass for emergencies (G).
- Lock the Argo CD `default` project (no destinations).
- Replace the runbook with DEV-GUIDE.md (Q).

Done when: no hand-made Secrets left in the inventory, every secret has an owner and a rotation date, the `gha-deploy` user no longer exists.
