-- Detection: a long-lived IAM user access key is used from a source IP it has not
-- used in the previous 14 days.
--
-- Athena over the standard CloudTrail table (cloudtrail_logs), scheduled every hour;
-- any row = alert to the security channel.
--
-- Why this rule: the attacker's first call (GetCallerIdentity, 7 Jul 09:19:44, from
-- 198.51.100.23) came 7 minutes after the push and was the first time this key was
-- seen outside the job's NAT IP (192.0.2.200). The hourly run at 10:00 flags it,
-- 40 minutes later - after the second key was created (09:25), but two days before
-- it was really noticed. Every call with the attacker's new key is flagged too (a new
-- key has no history). A 15-minute schedule narrows the gap.
--
-- The window is 75 minutes for an hourly run: CloudTrail delivers events 5-15 minutes
-- late, so a strict 60-minute window could miss some. The overlap means the same pair
-- can match twice - the alerting side deduplicates on (access_key_id, source_ip).
--
-- Tested against the provided export with detection-test.sh (same logic in SQLite).
-- Known noise: a developer's own key from a new network, the first run after a key is
-- created. For service users (svc-*) that should never happen, so start with them.

WITH key_ip AS (
  SELECT
    useridentity.username                    AS user_name,
    useridentity.accesskeyid                 AS access_key_id,
    sourceipaddress                          AS source_ip,
    min(from_iso8601_timestamp(eventtime))   AS first_seen,
    count(*)                                 AS calls,
    array_agg(DISTINCT eventname)            AS events,
    array_agg(DISTINCT useragent)            AS user_agents
  FROM cloudtrail_logs
  WHERE useridentity.type = 'IAMUser'
    AND useridentity.accesskeyid LIKE 'AKIA%'            -- long-lived keys only
    AND sourceipaddress NOT LIKE '%.amazonaws.com'       -- calls made by AWS services
    AND from_iso8601_timestamp(eventtime) > current_timestamp - INTERVAL '14' DAY
    -- With a partitioned table (partition projection on date), also filter the
    -- partition column to the last 14 days so each run doesn't scan everything.
  GROUP BY 1, 2, 3
)
SELECT *
FROM key_ip
WHERE first_seen > current_timestamp - INTERVAL '75' MINUTE  -- new since the last run, with overlap
ORDER BY first_seen;
