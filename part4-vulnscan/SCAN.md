# Part 4 – quote-service scan, triage and fixes

## Summary

Not releasable as is. Three critical problems:

1. **CI gives AWS admin to anyone who opens a PR** – `pull_request_target` checks out the PR's code with an OIDC role trusted for `repo:learnapp/*` that has `Action: "*"`.
2. **An AWS access key is in git history** (`config.py`, added `9452476`, "removed" in `e4bba21`).
3. **Unauthenticated remote code execution** – `/api/quotes/import` uses `yaml.load(FullLoader)` with PyYAML 5.3.1 (CVE-2020-14343).

I fixed 1 and 3 in code (`fixes.diff`). 2 needs the key revoked, not a code change.

## 1. Scans

Clone: `git clone quote-service.bundle` (outside this repo). Docker Desktop wasn't running, so the image was **not built or scanned**; Dockerfile findings come from reading it and from IaC scanners.

| Kind | Tool / version | Command |
|---|---|---|
| Secrets, full git history | gitleaks 8.30.1 | `gitleaks git . --report-format json --report-path gitleaks.json --redact` |
| Dependencies + secrets + misconfig (current files) | trivy 0.71.1 | `trivy fs --scanners vuln,secret,misconfig --format json --output trivy-fs.json .` |
| SAST (Python) | bandit 1.9.4 | `bandit -r . -x ./tests -f json -o bandit.json` |
| SAST (Python, GitHub Actions, Dockerfile, Terraform) | semgrep 1.190.0 | `semgrep scan --config p/python --config p/github-actions --config p/dockerfile --config p/terraform --metrics=off --json -o semgrep.json .` |
| IaC (Terraform, Dockerfile, Actions) | checkov 3.4.15 | `checkov -d . --compact --quiet -o json` |

Note: semgrep failed on the first run with `CERTIFICATE_VERIFY_FAILED` (my network inspects TLS). Instead of turning verification off I pointed it at the macOS trust store: `SSL_CERT_FILE=system-ca.pem REQUESTS_CA_BUNDLE=system-ca.pem semgrep ...`, with the PEM from `security find-certificate -a -p` on the system keychains.

## 2. Triage

TP = true positive, FP = false positive. Severity is for this service, now (SQLite, quotes are public content).

| # | Finding | Where | Tool(s) | TP/FP | Severity | Why |
|---|---|---|---|---|---|---|
| 1 | `pull_request_target` + checkout of PR head + `id-token: write` + role trusted for `repo:learnapp/*` with `Action "*"` | `.github/workflows/ci.yml:3,16,7`; `infra/main.tf:107-111,120-131` | semgrep (trigger + checkout), checkov (`*` policy: CKV_AWS_62/63/286…) | TP | **Critical** | Each tool sees one piece; none connects them. Together: a fork PR runs its own code (pytest, `pip install` from the PR) with credentials for an admin role on the account. |
| 2 | AWS key `AKIAQ4…XJK3M` + secret in history | `config.py:2-3` @ `9452476` | gitleaks (`aws-access-token`, `generic-api-key`) | TP (assume live) | **Critical** | Deleting it from the file in `e4bba21` doesn't remove it from history. trivy and checkov only look at current files and miss it. |
| 3 | `yaml.load(..., FullLoader)` + PyYAML 5.3.1 on an unauthenticated POST | `app.py:87`, `requirements.txt:4` | bandit B506, trivy CVE-2020-14343 (critical) | TP | **Critical** | Verified: the CVE payload runs `eval` on 5.3.1 FullLoader. semgrep didn't flag it. |
| 4 | `/api/quotes/import` has no authentication | `app.py:84` | none | TP | High | Anyone can insert quotes shown on lesson screens to students. |
| 5 | Image copies `.env` and the whole build context (no `.dockerignore`) – incl. `.git` with the key from #2 | `Dockerfile:6-7` | none | TP | High | Secrets end up in image layers; anyone who can pull the image gets them. |
| 6 | SQL injection in author search | `app.py:79-80` | bandit B608, semgrep `tainted-sql-string` | TP | Medium | Real injection, but the DB only holds public quotes and `sqlite3.execute` refuses stacked statements. High after the planned Postgres move. |
| 7 | Postgres SG `5432` from `0.0.0.0/0`, attached to the app instance | `infra/main.tf:53-59,73` | **none** (trivy and checkov only flag the egress rule) | TP | Medium | Nothing listens on 5432 yet (SQLite); becomes an internet-exposed DB next quarter. The app SG also doesn't allow 8080, so the SG choice looks like a mistake. |
| 8 | Bucket policy `Principal "*"` `s3:GetObject` | `infra/main.tf:32-44` | checkov CKV_AWS_70, trivy AWS-0086/87/91/93 | TP | Medium | Quotes are public content, so it may be intended – confirm with the owner before anything else is exported there. |
| 9 | IMDSv1 allowed | `infra/main.tf:75-78` | trivy AWS-0028, checkov CKV_AWS_79, semgrep | TP | Medium | No SSRF in the app today; cheap defence in depth. |
| 10 | Runs as root; `python:3.8` base is end of life (Oct 2024) | `Dockerfile:1,10` | trivy DS-0002, checkov CKV_DOCKER_3, semgrep (root); none (EOL) | TP | Medium | EOL base gets no security fixes. |
| 11 | paramiko 2.4.0: CVE-2018-7750, CVE-2018-1000805 (auth bypass) | `requirements.txt:5` | trivy | TP vuln, not reachable | Low | Not imported anywhere (`grep -rn paramiko app.py config.py tests/` → nothing). Server-side auth bypass; we don't run an SSH server. Remove the dependency. |
| 12 | Werkzeug `safe_join` Windows device-name CVEs; Flask caching CVE-2026-27205 | `requirements.txt:1-2` | trivy | TP vuln, not exploitable here | Low | Linux container, `safe_join` not used; no session-dependent caching. Upgrade with the next bump. |
| 13 | `requests==2.19.1` (old) | `requirements-dev.txt:3` | **none** (trivy didn't parse the dev file) | TP | Low | Dev/test only, not in the image. |
| 14 | AWS key `AKIAZ7…TESTX2` | `tests/fixtures/fake_credentials.json:2-3` | gitleaks, checkov CKV_SECRET_2/6 | **FP** | – | Test fixture; values literally say `FIXTURE`/`NotARealSecret`; test only checks the keys' names. Allowlist by gitleaks fingerprint. |
| 15 | MD5 for cache key | `app.py:50` | bandit B324 (HIGH), semgrep | **FP** | – | Not a security use (in-memory cache key). `usedforsecurity=False` silences it. |
| 16 | `subprocess` with fixed args (`git rev-parse`) | `app.py:61-63` | bandit B404/B603/B607 | **FP** | – | No user input. (It also returns "unknown" in the image: no git there.) |
| 17 | Bind `0.0.0.0` | `app.py:103` | bandit B104, semgrep | **FP** | – | Needed in a container; prod uses gunicorn anyway. |
| 18 | Mutable action tags | `ci.yml:14,17` | semgrep | TP | Low | Fixed in passing (pinned to SHAs). |
| 19 | No HEALTHCHECK, S3 logging/versioning/KMS/replication/lifecycle/events, EBS encryption/optimised, detailed monitoring, SG descriptions, open egress | various | trivy, checkov | TP hardening | Low | Good practice, no direct risk for this service. Not release blockers. |

Not looked at: the built image (no Docker), runtime behaviour beyond the YAML check, licence issues.

## 3. Fixes (`fixes.diff`, branch `fix/ci-oidc-and-yaml-rce`)

**Why these two:** both are critical, both can be exploited by anyone on the internet today without credentials (open a PR / send one POST), and both are fixed fully in code. #2 (the leaked key) is the worst, but a code change can't fix it.

**Fix 1 – CI → AWS admin**

- `ci.yml`: `pull_request` instead of `pull_request_target`; no AWS credentials step and no `id-token` (tests don't need AWS); actions pinned to SHAs; tests run in the `python:3.8` container, the same Python as the Dockerfile.
- `infra/main.tf`: trust requires `aud = sts.amazonaws.com` and `sub = repo:learnapp/quote-service:ref:refs/heads/main` exactly; the `Action "*"` policy is removed (CI needs no AWS access yet).
- Checked: `terraform validate` and `fmt -check` pass; the workflow no longer has a credentials step, so a PR can't get a token.
- Also needed: CloudTrail search for `AssumeRoleWithWebIdentity` on `quote-service-ci` since the role was created, to see if any PR already used it.

**Fix 2 – YAML RCE**

- `app.py`: `yaml.safe_load`, `YAMLError` → 400, items must be mappings. `requirements.txt`: PyYAML 6.0.2 – the newest that still supports Python 3.8 (6.0.5 needs ≥ 3.10 and would break the `python:3.8` image build). Checked with `pip download -r requirements.txt --python-version 3.8 --platform manylinux2014_x86_64 --only-binary=:all:`.
- New tests: a normal import works; the CVE-2020-14343 payload (`eval` that creates a file) is refused **and the file is not created**.
- Checked: on the fix branch 6/6 tests pass (PyYAML 6.0.2). The same new test against the **old** `app.py` + PyYAML 5.3.1 fails with `payload code ran on the server` – so the test really detects the bug. Not checked: running the tests on Python 3.8 itself (no Docker locally); the PR's CI job does that.

**#2, the leaked key – order:** (1) find the owner and deactivate the key in IAM today; (2) CloudTrail search for its access key ID since 9 Nov (first commit) – treat any use from unknown IPs as an incident; (3) move the export job to an IAM role (the `config.py` comment already says it should); (4) delete the key; (5) only then clean history (`git filter-repo`) and add `.dockerignore` – cleaning history first would hide nothing, the key is already copied wherever the repo was cloned.

## 4. Release note to the developers

Blocks release (must be merged/done before next Wed 23 Dec): revoke the old AWS key from `config.py` history (today), merge `fix/ci-oidc-and-yaml-rce`, add auth to `/api/quotes/import` (or keep it internal-only), add `.dockerignore` and stop copying `.env` into the image.
Can wait until **Fri 8 Jan**: parameterised query in `/search`, drop `paramiko`, upgrade Werkzeug/Flask, non-root user and `python:3.12-slim` base, IMDSv2 required.
Can wait until **Fri 15 Jan**: confirm the public export bucket is intended (or make it private); fix the DB security group (VPC-only, not on the app instance) before any Postgres work starts.
False positives (MD5 cache key, fixed `git` subprocess, fixture key) are suppressed with a reason – no code change needed.
Questions or disagreement with a rating: talk to security before Fri 18 Dec so we can plan the week.

## 5. CI gate

**On every PR (blocking):**

- **gitleaks** on the PR's commits – any finding blocks.
- **semgrep** `p/python` + `p/github-actions` – `ERROR` severity blocks, `WARNING` is a PR comment only.
- **trivy fs** (dependencies) – blocks on CRITICAL/HIGH **with a fix available** (`--ignore-unfixed`); others reported.
- **checkov** on `infra/` – blocks only on a short list that matters here: public S3 (CKV_AWS_70, CKV2_AWS_6), IAM `*` (CKV_AWS_62/63/355, CKV2_AWS_40), IMDSv1 (CKV_AWS_79), plus a custom rule for SG ingress from `0.0.0.0/0` on non-80/443 ports (neither tool caught #7). The rest is soft-fail.

This keeps the noise rows (#11–19) from failing PRs: they are reported, not blocking.

**On a schedule (nightly, report + ticket, not blocking):** gitleaks on the full history, trivy on the **built image** in ECR (new CVEs appear without code changes), checkov with all checks, semgrep full rule set. A new CRITICAL opens a ticket for the owning team.

**Suppressing a false positive:** in the code, next to the finding, with a reason – `# nosemgrep: <rule-id> - <reason>`, `#checkov:skip=CKV_AWS_xx: <reason>`, gitleaks fingerprint in `.gitleaksignore`, `.trivyignore` with the CVE and an expiry date. Never by disabling the scanner or a whole path. `.gitleaksignore`, `.trivyignore` and `.semgrepignore` are owned by security in CODEOWNERS, so every suppression is reviewed by the security owner; inline suppressions are listed in the weekly report.
