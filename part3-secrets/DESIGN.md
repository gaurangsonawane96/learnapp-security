# Part 3 – Target design

## Choice

**AWS Secrets Manager + External Secrets Operator (ESO)**, with a separate identity per service and alternating-user rotation for databases.

Why it fits a three-person platform team:

- Nothing to run except one operator (ESO). Storage, encryption (KMS), audit (CloudTrail) and RDS/Aurora rotation are managed by AWS.
- Access is plain IAM, which the team already uses for everything else.
- Apps don't change: ESO writes a normal Kubernetes Secret, the Deployment keeps using `secretKeyRef`.

Rejected:

- **Vault** – dynamic DB credentials are better, but running Vault highly available, unsealing and upgrading it is close to a full-time job for a team of three.
- **SOPS + KMS** – good for config, weak for rotation: every rotation is a commit, and developers need KMS decrypt to work with it.
- **Sealed Secrets** – no rotation, no central inventory, tied to one cluster.

## Before → after

```mermaid
flowchart LR
  subgraph Today
    D1[Developer] -- value in chat --> P1[Platform engineer laptop<br/>cluster-admin]
    P1 -- kubectl create secret --> K1[K8s Secret]
    P1 -- copy --> PW[Password manager note<br/>all engineers]
    GH1[GitHub Actions<br/>IAM user key since 2023<br/>runs on every PR] -- secretsmanager:* / ecr:* on * --> AWS1[(AWS)]
  end

  subgraph Target
    direction LR
    TF[Terraform PR<br/>secret definition, no value] --> SM[(Secrets Manager<br/>prod/orders-api/*<br/>KMS key per service)]
    ROT[Rotation Lambda<br/>alternating users] -- every 30 days --> SM
    ROT -- ALTER ROLE --> DB[(Aurora orders-db)]
    SM -- GetSecretValue<br/>as orders-api role only --> ESO[ESO<br/>SecretStore in ns orders]
    ESO -- writes --> KS[K8s Secret orders-db]
    KS -- secretKeyRef --> POD[orders-api pods<br/>SA orders-api]
    REL[Reloader] -- rolling restart on change --> POD
    POD -- new user/password --> DB
    GH2[GitHub Actions<br/>OIDC, env production only] -- ECR push orders-api only --> ECR[(ECR)]
    ARGO[Argo CD<br/>AppProject orders] -- sync from Git --> POD
  end
```

## How a secret reaches a pod

1. The secret is defined in Terraform (name, KMS key, rotation). No value in Git. Generated values (DB passwords) are created by the rotation Lambda; nobody sees them.
2. A namespaced `SecretStore` in `orders` authenticates to AWS **as the `orders-api` service account** (IRSA). That role can read only its own secret, `prod/orders-api/db` (KMS is limited to the `prod/orders-api/*` prefix).
3. ESO copies the value into the Kubernetes Secret `orders-db` and re-checks every 5 minutes.
4. Pods read it through `secretKeyRef` at start. When the Secret changes, Reloader does a rolling restart (details in ROTATION.md).

## Who can read what

| Identity | Can do | Can't do |
|---|---|---|
| `orders-api` service account (used by ESO for this namespace) | Read `prod/orders-api/db`, decrypt with the orders key via Secrets Manager only | Read any other service's secrets |
| ESO controller | Request tokens for service accounts in namespaces where a `SecretStore` exists | Has no AWS permissions of its own |
| Rotation Lambda | Read/update the orders DB secret and read the DB master secret; reach the DB | Anything else |
| GitHub Actions (OIDC) | Push images to the `orders-api` ECR repo, only from the `production` environment of the allowed repo | Read secrets, touch EKS, run from PRs or other branches |
| Developers | Create the secret (Terraform PR); write a third-party value with a write-only role (`PutSecretValue`, no `GetSecretValue`) | Read prod values |
| Platform engineers | Everything in Terraform via PR | Read prod values day to day. Break-glass role with MFA, every use logged and reviewed |

**Kubernetes Secrets at rest:** ESO still writes the value into a Kubernetes Secret. Depending on the cluster version, EKS may encrypt it only with an AWS-owned key, or (older setups) not envelope-encrypt it at all. The design requires envelope encryption with **our own** KMS key, so we control and audit who can decrypt. I don't know what the cluster has, so it is the first check in PLAN.md (`aws eks describe-cluster --name <cluster> --query cluster.encryptionConfig`); if empty, enable it (`aws eks associate-encryption-config`, one-way, existing Secrets must be rewritten to be encrypted).

## Why per-service identity and not one ESO role

A `ClusterSecretStore` with one ESO role that can read everything means anyone who can create an `ExternalSecret` in any namespace can pull any secret. With a `SecretStore` per namespace using the service's own role, AWS itself refuses a wrong request, so a mistake in one team's manifest can't leak another team's secrets.
