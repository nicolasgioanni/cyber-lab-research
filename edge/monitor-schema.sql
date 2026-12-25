-- The private scheduler and the owner dashboard evaluate the same rules.
-- Rolling windows count recorded events. Samples indicate affected minutes.
CREATE TABLE IF NOT EXISTS monitor_test (
  singleton INTEGER PRIMARY KEY CHECK (singleton=1),
  requested_at INTEGER NOT NULL
);
-- D1 allows only five terms per compound SELECT.
CREATE VIEW IF NOT EXISTS monitor_owner_signals AS
WITH recent AS (
  SELECT at,event,path,ip FROM access_events WHERE at>unixepoch()-900 AND at<=unixepoch()
), failures AS (
  SELECT max(at) AS at FROM recent
   WHERE path='/api/accounts/login/verify' AND event IN ('login_denied','account_denied')
     AND ip IS NOT NULL AND ip<>'' GROUP BY ip HAVING count(*)>=5
)
SELECT event,'critical' AS severity,max(at) AS at,count(*) AS count FROM recent
 WHERE event IN ('owner_role_changed','owner_network_changed','owner_device_enrolled',
   'owner_device_revoked','owner_device_policy_changed','owner_device_denied')
 GROUP BY event
UNION ALL
SELECT 'repeated_owner_denials','critical',max(at),count(*) FROM recent
 WHERE event='owner_confirmation_failed' HAVING count(*)>=3
UNION ALL
SELECT 'repeated_login_denials','critical',max(at),count(*) FROM failures HAVING count(*)>0;
CREATE VIEW IF NOT EXISTS monitor_signals AS
SELECT event,severity,at,count FROM monitor_owner_signals
UNION ALL
SELECT 'verification_outage','critical',max(at),count(DISTINCT at) FROM security_samples
 WHERE at>unixepoch()-600 AND event IN ('service_unavailable','limiter_unavailable','provider_unavailable')
 HAVING count(DISTINCT at)>=3
UNION ALL
SELECT 'telemetry_gap','warning',max(at),count(DISTINCT at) FROM security_samples
 WHERE at>unixepoch()-900 AND event IN ('telemetry_unavailable','denial_log_limited','visit_unavailable')
 HAVING count(*)>0
UNION ALL
SELECT CASE WHEN last_success IS NULL THEN 'cleanup_unknown' ELSE 'cleanup_stale' END,
   CASE WHEN last_success IS NULL THEN 'warning' ELSE 'critical' END,
   coalesce(last_success+7200,unixepoch()),1
 FROM (SELECT (SELECT last_success FROM retention_health WHERE singleton=1) AS last_success)
 WHERE last_success IS NULL OR last_success<=unixepoch()-7200
UNION ALL
SELECT 'delivery_test','critical',requested_at,1 FROM monitor_test
 WHERE requested_at>unixepoch()-900 AND requested_at<=unixepoch();

-- One row per rule. Neither the incident state nor the delivery heartbeat
-- contains a recipient, visitor identifier or the provider's error text.
CREATE TABLE IF NOT EXISTS monitor_incidents (
  event TEXT PRIMARY KEY,
  started INTEGER NOT NULL, last_event INTEGER NOT NULL, resolved INTEGER,
  sent INTEGER, attempts INTEGER NOT NULL DEFAULT 0, retry_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS monitor_delivery (
  singleton INTEGER PRIMARY KEY CHECK (singleton=1),
  checked_at INTEGER NOT NULL, configured INTEGER NOT NULL, last_sent INTEGER, last_failure INTEGER
);

-- A separate capability. No user accounts, interactive sessions or mail access.
-- The second owner-controlled switch is a Pages secret containing the same digest.
CREATE TABLE IF NOT EXISTS monitor_collector (
  singleton INTEGER PRIMARY KEY CHECK (singleton=1),
  token_hash TEXT NOT NULL CHECK(length(token_hash)=64),
  expires_at INTEGER NOT NULL
);
-- Index pointers only while collection is enabled. No second copy of IP data.
-- AUTOINCREMENT prevents cursor reuse after the final source record is purged.
CREATE TABLE IF NOT EXISTS monitor_stream (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  detail INTEGER REFERENCES access_events(id) ON DELETE CASCADE,
  sample_at INTEGER, sample_event TEXT, sample_route TEXT,
  FOREIGN KEY(sample_at,sample_event,sample_route) REFERENCES security_samples(at,event,route) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS monitor_detail ON monitor_stream(detail) WHERE detail IS NOT NULL;
CREATE INDEX IF NOT EXISTS monitor_sample ON monitor_stream(sample_at,sample_event,sample_route) WHERE sample_at IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS monitor_detail_insert AFTER INSERT ON access_events
WHEN EXISTS(SELECT 1 FROM monitor_collector WHERE expires_at>unixepoch())
BEGIN
  INSERT INTO monitor_stream(detail) VALUES(NEW.id);
END;
CREATE TRIGGER IF NOT EXISTS monitor_sample_insert AFTER INSERT ON security_samples
WHEN EXISTS(SELECT 1 FROM monitor_collector WHERE expires_at>unixepoch())
BEGIN
  INSERT INTO monitor_stream(sample_at,sample_event,sample_route) VALUES(NEW.at,NEW.event,NEW.route);
END;

-- One shared refresh clock for the public site check, independent of owner sessions.
-- Only the projected run summary can be retained, never the GitHub response.
CREATE TABLE IF NOT EXISTS site_check_feed (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  refresh_after INTEGER NOT NULL DEFAULT 0,
  valid_until INTEGER NOT NULL DEFAULT 0,
  lease_until INTEGER NOT NULL DEFAULT 0,
  issue TEXT CHECK(issue IN ('busy','limit','denied','invalid','empty')),
  report TEXT CHECK(length(report)<=256)
);
INSERT OR IGNORE INTO site_check_feed(singleton) VALUES(1);
