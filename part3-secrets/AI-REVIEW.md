# Part 3 – Review of the AI-generated design (`ai-draft/`)

**Verdict: request changes. Don't merge.** It validates and reads well, but two trust policies let the wrong identities in, one role can read every prod secret, and the rotation causes the outage it promises to avoid. Line numbers are in `ai-draft/`.

## Blocking

### 1. IRSA trust policy has no `sub` – any pod can assume the role
`terraform/main.tf:45-49` only checks `:aud = sts.amazonaws.com`. Any pod can mount a projected service-account token with that audience (that's all IRSA does), so **any pod in any namespace** can assume `orders-api-irsa` – only the service-account name in `sub` tells them apart.
Attacker: compromise any pod (e.g. a vulnerable side service) → assume the role → read secrets (see 2).

```diff
           StringEquals = {
             "${local.eks_issuer}:aud" = "sts.amazonaws.com"
+            "${local.eks_issuer}:sub" = "system:serviceaccount:orders:orders-api"
           }
```

### 2. Pod role reads every prod secret
`terraform/main.tf:65`: `secret:prod/*`. With 1, any pod reads every service's prod secrets (payments included).

```diff
-        Resource = "arn:aws:secretsmanager:eu-west-1:${local.account_id}:secret:prod/*"
+        Resource = aws_secretsmanager_secret.orders_db.arn
```

### 3. GitHub trust allows any branch and any pull request
`terraform/main.tf:97-99`: `sub` `StringLike "repo:learnapp/platform-gitops:*"`. That matches `ref:refs/heads/<any branch>` and `pull_request`, i.e. the same problem as today's `deploy.yml` (FINDINGS.md B), just without a static key.
Attacker with write access to any branch (or a malicious PR workflow change) → push an image to the prod `orders-api` repository.

```diff
-          StringLike = {
-            "token.actions.githubusercontent.com:sub" = "repo:${local.github_repo}:*"
-          }
+            "token.actions.githubusercontent.com:sub" = "repo:${local.github_repo}:environment:production"
```
(moved into the existing `StringEquals` block; the `production` environment is limited to `main` by a deployment branch policy)

### 4. One cluster-wide store with one identity
`k8s/external-secrets.yaml:3-15`: `ClusterSecretStore` authenticating as `external-secrets/external-secrets`. The Terraform defines no role for that service account; it only "works" because of 1 (the ESO service account can assume `orders-api-irsa`). Result: **anyone who can create an `ExternalSecret` in any namespace** can reference this store and pull any `prod/*` secret into their namespace.
Fix: namespaced `SecretStore` per service that authenticates as the service's own service account (`k8s/secretstore.yaml` in my version).

### 5. Single-user rotation causes an outage
`ROTATION.md:3`. The app reads the password once at start, keeps a pool of 20 for hours, and opens new connections with the old password, no retry (CONTEXT). After a single-user rotation every **new** connection from a pod that hasn't restarted fails. With `refreshInterval: 1h` (`k8s/external-secrets.yaml:23`, `ROTATION.md:4`) that is up to an hour before Reloader even starts.
Fix: multi-user (alternating users) rotation; ESO refresh 5 min; `DB_USER` from the secret too (`ROTATION.md` and `k8s/` in my version).

### 6. "maxUnavailable: 0 = zero downtime" is wrong
`ROTATION.md:6`. Pods being *Ready* doesn't mean they can open DB connections – the old pods are ready and failing. Also no Deployment in the draft sets `maxUnavailable`, and the Deployment isn't changed at all: the ExternalSecret writes `orders-db` (`k8s/external-secrets.yaml:28`) but the app reads `orders-api-secrets`, so nothing would ever pick up a rotated value.

### 7. The rollback doesn't work
`ROTATION.md:7`. With single-user rotation the DB password has already changed; moving `AWSPREVIOUS` back to `AWSCURRENT` only changes a label in Secrets Manager and gives pods a password the DB no longer accepts. (With alternating users this rollback does work, because the previous user's password is unchanged.)

### 8. Rotation is described but not built
`ROTATION.md:3` enables rotation, but `terraform/main.tf` has no rotation Lambda and no `aws_secretsmanager_secret_rotation`. Merging this as "the starting point" ships a secret that never rotates.

### 9. Key policy gives decrypt to the whole account
`terraform/main.tf:19-24`: the only statement is `root` → `kms:*`. That is the AWS default and not wrong on its own, but it means any principal in the account whose IAM policy allows `kms:Decrypt` on `*` (plus `secretsmanager:GetSecretValue`) can read the secret – the key policy adds no limit of its own. For a design sold as least privilege, I block it.
Fix: key admin role without decrypt; decrypt only for named roles with `kms:ViaService = secretsmanager` and the `SecretARN` encryption context (`terraform/kms.tf` in my version).

## Should fix, not blocking

- `k8s/external-secrets.yaml:2,17`: `external-secrets.io/v1beta1` is deprecated; use `v1` (ESO ≥ 0.17).
- `terraform/main.tf:68-70`: `kms:Decrypt` without `kms:ViaService` – the role can call KMS directly, not only through Secrets Manager.
- `terraform/main.tf:4-7`: account ID and issuer hard-coded in `locals`; the repo already has variables for them.
- `terraform/main.tf:29-32`: no secret resource policy – any admin with broad Secrets Manager and KMS permissions can still read it.

## Looks suspicious, but is fine

- `terraform/main.tf:115-116` `ecr:GetAuthorizationToken` on `"*"` – this action has no resource-level permissions; `*` is required. The push actions below it are correctly limited to one repository.
- `terraform/main.tf:80` hard-coded `thumbprint_list` – AWS no longer relies on it for GitHub's OIDC provider; harmless (my version leaves it out).
- `terraform/main.tf:23` `Resource = "*"` in a key policy – means "this key", not all keys.
- `terraform/main.tf:13` `enable_key_rotation` – that rotates the KMS key material, not the secret; correct and cheap.
- `ROTATION.md:5` Stakater Reloader – a normal, widely used choice; pin its chart version.
- `terraform/main.tf:84` role name `gha-deploy` – same name as the existing IAM user is allowed (users and roles are separate namespaces), but rename it to avoid confusion during the migration.

## How the team should use AI for security work

Treat AI output like a PR from an unknown contributor: CI runs IAM/Terraform policy checks (Access Analyzer `validate-policy`, checkov), and the reviewer must show the **negative test** – a different service account, a PR branch – being refused in staging before merge.
