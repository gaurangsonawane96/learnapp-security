#!/usr/bin/env bash
# Replays detection.sql against a CloudTrail JSONL export, using SQLite instead of
# Athena (same logic). It runs the rule "every hour" across the export and prints
# each alert with the hour of the run that would have raised it.
#
# Usage: ./detection-test.sh /path/to/cloudtrail.jsonl
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 cloudtrail.jsonl" >&2; exit 2; }

sqlite3 :memory: <<SQL
CREATE TABLE raw(j TEXT);
.mode line
.import '$1' raw
.mode column
.headers on
CREATE TABLE ev AS SELECT
  json_extract(j,'$.userIdentity.type')        AS id_type,
  json_extract(j,'$.userIdentity.userName')    AS user_name,
  json_extract(j,'$.userIdentity.accessKeyId') AS access_key_id,
  json_extract(j,'$.sourceIPAddress')          AS source_ip,
  json_extract(j,'$.eventName')                AS event_name,
  datetime(json_extract(j,'$.eventTime'))      AS t
FROM raw;

-- Hourly runs covering the export
WITH RECURSIVE runs(now) AS (
  SELECT datetime(strftime('%Y-%m-%d %H:00:00', min(t)), '+1 hour') FROM ev
  UNION ALL SELECT datetime(now, '+1 hour') FROM runs WHERE now <= (SELECT max(t) FROM ev)
),
key_ip AS (
  SELECT r.now, e.user_name, e.access_key_id, e.source_ip,
         min(e.t) AS first_seen, count(*) AS calls, group_concat(DISTINCT e.event_name) AS events
  FROM runs r JOIN ev e
    ON e.t <= r.now AND e.t > datetime(r.now, '-14 days')
  WHERE e.id_type = 'IAMUser' AND e.access_key_id LIKE 'AKIA%'
    AND e.source_ip NOT LIKE '%.amazonaws.com'
  GROUP BY 1, 2, 3, 4
)
-- 75-minute look-back (late CloudTrail delivery); dedupe: report each (key, IP) once,
-- at the first run that saw it - as the alerting side would.
SELECT min(now) AS run_at, access_key_id, source_ip, first_seen,
       max(calls) AS calls, substr(max(events),1,60) AS events
FROM key_ip
WHERE first_seen > datetime(now, '-75 minutes')
GROUP BY access_key_id, source_ip, first_seen
ORDER BY run_at;
SQL
