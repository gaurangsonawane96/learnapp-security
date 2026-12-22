# Part 2 – Leaked AWS key (`svc-report-export`)

## Summary

The key pushed to a public repo on 7 Jul 09:12 was used by an attacker **7 minutes later**. They downloaded the user-account exports (name, email, country, subscription status – likely the whole user base, ~48 MB compressed per file) for **6, 7, 8 and 9 Jul**, and created a **second access key** that they still use every night after the export job runs. Attempts to get admin, create a user, change the bucket policy and start GPU instances failed because the policy is narrow. As of 9 Jul 06:00 the attacker **still has access**, through two keys. EU and UK users are affected, so legal/DPO must assess GDPR / UK GDPR notification within 72 hours of awareness. We learned on 9 Jul 06:00 (→ **12 Jul 06:00 UTC**), but GitHub's alert reached a company mailbox on 7 Jul; a regulator may count awareness from then, so treat it as **already late and notify as soon as possible**, explaining the delay.

Source: `cloudtrail.jsonl` (40 events, 4 Jul – 9 Jul 06:00).

```bash
jq -r '[.eventTime, .sourceIPAddress, .eventName, .userIdentity.accessKeyId, (.errorCode//"OK"), (.requestParameters|tostring)] | @tsv' cloudtrail.jsonl
```

## 1. Timeline (UTC)

| Time | Actor | Event | Result |
|---|---|---|---|
| 4–9 Jul, 02:00–02:07 daily | report-exporter job | ListObjects, PutObject report + user export | OK (legitimate) |
| 7 Jul 09:12 | developer | Key pushed to public repo | – |
| 7 Jul 09:19:44 | **A** `198.51.100.23`, aws-cli | GetCallerIdentity | OK |
| 09:20–09:22 | A | ListUsers ✗, GetUser ✓, ListAttachedUserPolicies ✗, ListAccessKeys ✓, ListBuckets ✓, DescribeRegions ✗, RunInstances 4× p3.2xlarge ✗ ×2 | recon; mining attempt failed |
| 09:23:34–09:24:14 | A | ListObjects `learnapp-user-exports`, **GetObject users-2026-07-06 and -07** (48.2 MB, 48.3 MB) | **OK – data stolen** |
| 09:24:44 | A | ListObjects `learnapp-reports-prod` | OK |
| **09:25:24** | A | **CreateAccessKey → `AKIAI44QH8DHBEXAMPLE`** | **OK – persistence** |
| 09:25:56–09:26:25 | A | AttachUserPolicy AdministratorAccess ✗, CreateUser `support-backup` ✗, PutBucketPolicy on user-exports ✗ | blocked |
| 7 Jul 09:35:02 | **B** `203.0.113.99`, Boto3 | GetCallerIdentity only | OK – probably a key-harvesting bot |
| 8 Jul 03:10 | **A2** `203.0.113.201`, Boto3, **new key** | GetCallerIdentity, ListObjects, **GetObject users-2026-07-08** (48.4 MB) | **OK** |
| 9 Jul 03:12 | A2, new key | **GetObject users-2026-07-09** (48.5 MB) | **OK** |

**Legitimate vs attacker:** the job always calls from its NAT IP `192.0.2.200`, with UA `aws-sdk-go-v2 … app/report-exporter#2.3.1`, between 02:00 and 02:08, and only lists and writes. Everything else is from other IPs, with `aws-cli` or Boto3, at other times, reads the user exports or touches IAM/EC2. The second key is used only by the attacker. I treat A and A2 as one actor (A2 uses the key A created); B is unknown but had the key.

**What remains a risk**

- The attacker's key is active and the leaked key works from anywhere. Tonight's export (10 Jul 02:07) will be taken at ~03:10 unless we act.
- The leaked key is public for good (forks, caches, B already has it). Only revoking it helps.
- Personal data of probably all users is out: phishing risk for users, regulatory and contractual exposure (two enterprise customers' users are likely in the export).
- This export covers one IAM user only. Whether the attacker has anything else is unknown until we search account-wide (step 3).
- The company baseline lets every IAM user create its own keys – that is how persistence worked, and it applies to other users too.

## 2. Containment and rotation

Job runs nightly at 02:00 from `192.0.2.200`; it must not fail. Its S3 calls show `sourceIPAddress = 192.0.2.200` in CloudTrail, so it goes through the NAT (no S3 VPC endpoint) and an IP condition works.

1. **Open the incident** (owner, channel, timeline doc). Preserve evidence: export CloudTrail for the account since 7 Jul, S3 server access logs, a copy of the GitHub commit. Don't delete anything yet.
2. **Cut access (09 Jul, now).** Attach an inline **Deny** to `svc-report-export`:
   - `Deny *` when `aws:SourceIp` is not `192.0.2.200/32` (applies to both keys);
   - `Deny iam:*` always (the job never calls IAM – CloudTrail shows only S3).
   *Check before:* every job event in CloudTrail comes from `192.0.2.200`; the job makes no IAM calls. **This is the step at which the attacker's access is cut.**
3. **Deactivate the attacker's key** `AKIAI44QH8DHBEXAMPLE` (`update-access-key --status Inactive`, not delete – keep it for the investigation). *Check before:* it has only ever been used from `203.0.113.201`, never from the job.
4. **Verify and hunt.** CloudTrail account-wide for `198.51.100.23`, `203.0.113.201`, `203.0.113.99` and both key IDs, all regions; S3 access logs for other reads; confirm no other users/keys/roles were created. Tonight: job at 02:00 succeeds, and the attacker's ~03:10 attempt shows `AccessDenied`.
5. **Move the job to an EC2 instance role** `report-exporter` (only the S3 actions it uses, on the two buckets; no IAM). Remove the key from the VM config file (keys in config win over the instance role). Run the job once by hand to a test prefix. *Check:* CloudTrail shows the job as `assumed-role/report-exporter`.
6. After one successful **nightly** run on the role: **deactivate the leaked key** `AKIAIOSFODNN7EXAMPLE`. *Check before:* no use of the leaked key since step 5 except `AccessDenied` attempts from other IPs.
7. After 7 quiet days: **delete both keys and the IAM user** `svc-report-export`. *Check before:* nothing legitimate used them in those 7 days (CloudTrail, `get-access-key-last-used`). **This is the step at which credentials are deleted.** End state: no long-lived key for this job.
8. **Fix the causes:** remove `iam:CreateAccessKey`/`UpdateAccessKey`/`DeleteAccessKey` from the company baseline for service users (and add an SCP that denies them for `svc-*`); route GitHub secret-scanning alerts to the security on-call channel, enable push protection org-wide; remove the file from the repo and rewrite history (the key is already dead, this is hygiene); add the detection rule.
9. **People:** legal/DPO today for the GDPR / UK GDPR assessment (12 Jul 06:00 UTC at the latest – possibly already late, see summary); customer comms prepared with them; account managers for the two enterprise customers; blameless review with the developer.

## 3. Detection

`detection.sql` (Athena, hourly): an IAM user access key used from an IP it hasn't used in the last 14 days. `detection-test.sh` replays it hourly over the export:

| Run at | Key | IP | First seen |
|---|---|---|---|
| 4 Jul 03:00 | AKIAIOSFODNN7EXAMPLE | 192.0.2.200 | 4 Jul 02:00 (start of the export – no history; noise only on first run) |
| **7 Jul 10:00** | AKIAIOSFODNN7EXAMPLE | 198.51.100.23 | 09:19:44 – **the attacker, 40 min after first use** |
| 7 Jul 10:00 | AKIAIOSFODNN7EXAMPLE | 203.0.113.99 | 09:35:02 |
| 8 Jul 04:00 | AKIAI44QH8DHBEXAMPLE | 203.0.113.201 | 03:10:05 |

Hourly would have caught it on 7 Jul instead of 9 Jul, but after the key was created (09:25). The rule looks back 75 minutes and the alert is deduplicated per key + IP, so events CloudTrail delivers late (5–15 min) aren't missed. Running it every 15 minutes, or an EventBridge rule on `CreateAccessKey` by a user on itself, closes that gap.

## 4. Update to my manager

A prod AWS key was pushed to a public GitHub repo on 7 Jul; an attacker used it within 7 minutes and downloaded our daily user-account exports (names, emails, country, subscription status – likely all users) on 7, 8 and 9 Jul.
Their attempts to get admin rights or start servers failed, but they created a second key and were still taking each night's export.
Done: their access is now blocked without stopping the job (we confirm at tonight's 02:00 run); we are moving the job off keys entirely and deleting both keys within a week.
Pending: account-wide check for anything else they touched, and a fix so no service user can create its own keys.
Legal/DPO need to decide today on GDPR/UK GDPR notification (12 Jul 06:00 UTC at the latest, possibly already late because the GitHub alert arrived on 7 Jul); support, the two enterprise customers' account managers and the developer's team lead should also be informed.
