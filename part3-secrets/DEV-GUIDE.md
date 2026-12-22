# Add a new secret in 3 steps

Same day, no ticket. You never need to see a production value, and you never put one in Git, chat or a ticket.

## 1. Declare it (pull request)

In `platform-gitops/terraform/secrets/<your-service>.tf`, add an entry:

```hcl
module "orders_api_stripe_key" {
  source    = "../modules/service-secret"
  service   = "orders-api"
  name      = "stripe-key"      # -> prod/orders-api/stripe-key, staging/orders-api/stripe-key
  generated = false            # true = random value created for you (internal tokens)
}
```

Open a PR. Your team's CODEOWNERS approve it; the platform team doesn't need to, as long as you only use the module. The PR shows the Terraform plan. On merge the secret exists in staging and production, encrypted with your service's key, and only your service account can read it.

## 2. Set the value

- **`generated = true`:** nothing to do. Database passwords are created and rotated for you.
- **Staging:** you can write and read it:
  `aws secretsmanager put-secret-value --secret-id staging/orders-api/stripe-key --secret-string file:///dev/stdin` (paste, then Ctrl-D – keeps it out of your shell history).
- **Production:** same command with the `prod/` name, using the SSO role `secrets-writer-<team>`. That role can **write** values for your service but can't read them back. Get the value directly from the provider's dashboard and paste it in; don't copy it anywhere else.

## 3. Use it

Add it to your service's `ExternalSecret` (target Secret `orders-api` here) and your Deployment. The staging overlay uses the `staging/` name.

```yaml
# externalsecret.yaml
  target:
    name: orders-api
  data:
    - secretKey: STRIPE_KEY
      remoteRef:
        key: prod/orders-api/stripe-key

# deployment.yaml
          env:
            - name: STRIPE_KEY
              valueFrom:
                secretKeyRef: {name: orders-api, key: STRIPE_KEY}
```

Make sure the Deployment's `secret.reloader.stakater.com/reload` annotation lists that Secret. Merge. Argo CD syncs, External Secrets creates the value in the cluster within 5 minutes, and Reloader restarts your pods.

## Check it worked

`kubectl -n <ns> get externalsecret` shows `SecretSynced`. If not, the event tells you why (usually a typo in `key`).

## Changing or rotating a value

Run step 2 again with the new value. Pods restart by themselves. For a third-party key, create the new key at the provider first, put it in, check your service works, then revoke the old key at the provider.

## Don'ts

- No `kind: Secret` in Git – Argo CD refuses it.
- No values in env files, Helm values, Slack or tickets. If one leaks, tell #security and rotate it – no blame.

Questions: #platform.
