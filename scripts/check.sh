#!/usr/bin/env bash
# Runs every check the CI workflow runs (.github/workflows/checks.yml), locally.
#
# Needs: terraform, gitleaks, kubeconform, actionlint, shellcheck, python3
#   macOS: brew install terraform gitleaks kubeconform actionlint shellcheck
#
# Usage: ./scripts/check.sh   (from anywhere inside the repo)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

for tool in terraform gitleaks kubeconform actionlint shellcheck python3; do
  command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 2; }
done

step() { printf '\n== %s\n' "$*"; }

step "Secret scan: full git history (gitleaks)"
gitleaks git . --redact --no-banner

step "Terraform format (all files)"
terraform fmt -check -recursive -diff .

for dir in part1-cloudflare part1-cloudflare/network part3-secrets/terraform; do
  step "Terraform validate: $dir"
  terraform -chdir="$dir" init -backend=false -input=false -lockfile=readonly >/dev/null
  terraform -chdir="$dir" validate
done

step "Kubernetes and Argo CD manifests (kubeconform, CRD schemas from the datree catalog)"
kubeconform -strict -summary \
  -schema-location default \
  -schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json' \
  part3-secrets/k8s part3-secrets/argocd

step "GitHub Actions workflows (actionlint)"
actionlint .github/workflows/*.yml part3-secrets/ci/deploy.yml

step "Shell scripts (shellcheck)"
shellcheck scripts/check.sh part2-incident/detection-test.sh

step "Python (syntax)"
python3 -m py_compile part1-cloudflare/replay_rules.py

printf '\nAll checks passed.\n'
