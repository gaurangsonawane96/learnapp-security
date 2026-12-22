# Part 3 – Zero-downtime rotation of the orders-api DB password

## Approach

**Alternating users** (Secrets Manager multi-user rotation for PostgreSQL). Two DB users with the same grants: `orders_app` and `orders_app_clone`. Each rotation changes the password of the user **not** in use and makes it current. The user the pods are using keeps working until the **next** rotation, 30 days later.

Why not single-user (one user, password changed in place): pods read the password once at start, keep a pool of 20 open for hours and open new connections with the old password, with no retry. Postgres keeps existing sessions after a password change, but every **new** connection from a pod that hasn't restarted fails. During a rolling restart that is an outage for the pods not yet restarted. Alternating users removes the race: the old login stays valid while pods move over.

## How pods pick up the new value

1. Secrets Manager rotates (every 30 days). `AWSCURRENT` now points to the other user.
2. ESO refreshes every 5 minutes and updates the Kubernetes Secret `orders-db` (`DB_USER` + `DB_PASSWORD`).
3. Reloader sees the change and starts a rolling restart: one new pod at a time (`maxSurge: 1`, `maxUnavailable: 0`), new pod must pass readiness (can log in) before an old one stops.
4. Old pods keep their connections with the old user until they stop – that user is still valid.

So all pods are on the new user within roughly 10–15 minutes, and the old user stays valid for 30 days.

The username is part of the secret (`deployment.yaml` reads `DB_USER` from it). It used to be a fixed value; with alternating users that would pair the clone's password with the wrong user.

## Manifests (`k8s/`)

| File | Why |
|---|---|
| `serviceaccount.yaml` | Own identity, IRSA to the `orders-api` role |
| `secretstore.yaml` | Namespaced store, authenticates as `orders-api` |
| `externalsecret.yaml` | `orders-db` Secret with `DB_USER` + `DB_PASSWORD`, refresh 5 min |
| `deployment.yaml` | Reads both from `orders-db`, Reloader annotation, safe rolling update, readiness |
| `pdb.yaml` | Node drains can't remove more than one pod during a restart |

## One-off bootstrap (exact order)

1. `terraform apply` (KMS key, secret without value, roles, rotation Lambda with `rotate_immediately = false`). Nothing changes for the app.
2. Install Reloader. Apply `serviceaccount.yaml`, `secretstore.yaml`. Check the store is `Ready`.
3. Put the **current** value in Secrets Manager through break-glass, read straight from the existing Kubernetes Secret so nobody sees it:
   `kubectl -n orders get secret orders-api-secrets -o jsonpath='{.data.DB_PASSWORD}' | base64 -d` → build the JSON (`username: orders_app`, host, port, dbname, `masterarn`) in a pipe → `aws secretsmanager put-secret-value --secret-string file:///dev/stdin`.
4. Apply `externalsecret.yaml`. Check `orders-db` holds the same user and password as `orders-api-secrets`.
5. Apply `deployment.yaml` + `pdb.yaml` (one rolling restart, same credentials, nothing can fail).
6. Run the first rotation by hand in a quiet hour: `aws secretsmanager rotate-secret --secret-id prod/orders-api/db`. The Lambda creates `orders_app_clone` with the same grants. Watch steps 1–4 above.
7. After all pods run as `orders_app_clone` (checks below), delete the old hand-made Secret `orders-api-secrets`.

## What I check before the old credential stops working

The old user's password changes at the **next** rotation. Before that (a scheduled check 2 days before, which alerts on failure):

| Check | How | Must be |
|---|---|---|
| ESO synced the new value | `kubectl -n orders get externalsecret orders-db` | `SecretSynced`, `Ready=True` |
| Rollout finished | `kubectl -n orders rollout status deploy/orders-api` | 3/3 updated and ready |
| Every pod started after the last rotation | pod `startTime` vs `LastRotatedDate` from `aws secretsmanager describe-secret` | all later |
| Nobody still uses the previous user | `SELECT usename, count(*) FROM pg_stat_activity WHERE usename LIKE 'orders_app%' GROUP BY 1;` | 0 connections for the previous user |
| No login errors | Aurora log `password authentication failed` for `orders_app%` | none |
| DB has room for the surge | `max_connections` vs (3 + 1) × 20 + others | headroom left |

If a check fails, postpone the rotation (move the schedule, or `aws secretsmanager cancel-rotate-secret` to pause it) and fix the cause first. The old user is still valid, so nothing breaks while you wait.

## Rollback

- During a rotation, if the new user fails: move `AWSCURRENT` back to the previous version (`update-secret-version-stage`). That user's password hasn't changed, so ESO + Reloader put pods back on a working login. (This works with alternating users; with single-user the previous password no longer exists in the DB, which is why the AI draft's rollback in `ai-draft/ROTATION.md` doesn't work.)
- Reloader misbehaves: remove the annotation; pods keep running on the old user, which is valid for 30 days.

## Monitoring

Alerts on: rotation Lambda errors (CloudWatch), `ExternalSecret` not `Ready` for > 15 min, Aurora authentication failures for `orders_app%`, the pre-rotation check failing.
