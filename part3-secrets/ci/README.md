# From pull request to production

1. **PR:** the `verify` job runs gitleaks on the PR's new commits (full history nightly) and kubeconform on the manifests, with no AWS credentials – a leaked secret stops here (and GitHub push protection catches known key formats before the push).
2. **Review and merge:** branch protection + CODEOWNERS; the AppProject refuses `Secret` objects from Git and anything outside the `orders` namespace, so a plaintext Secret can't be deployed even if it slips through.
3. **Publish (main only, `production` environment limited to `main`):** OIDC role that can only push to the `orders-api` ECR repo; Trivy blocks fixable critical/high CVEs **before** the push – a bad image stops here; tags are the commit SHA and ECR tags are immutable.
4. **Staging:** the bump PR updates the staging overlay by **digest**; Argo CD syncs it and the team checks it.
5. **Production:** a promotion PR (CODEOWNERS approval) copies the same digest to the production overlay; Argo CD syncs outside the Friday–Monday window; rollback is `git revert`.
