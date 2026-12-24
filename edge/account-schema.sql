CREATE TABLE IF NOT EXISTS account_requests (
  id TEXT PRIMARY KEY NOT NULL,
  label TEXT NOT NULL CHECK (length(label) BETWEEN 2 AND 64),
  user_handle TEXT NOT NULL UNIQUE,
  credential_id TEXT NOT NULL UNIQUE,
  public_key TEXT NOT NULL,
  counter INTEGER NOT NULL CHECK (counter >= 0),
  policy_revision TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','denied','revoked')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  decided_at INTEGER
);
CREATE INDEX IF NOT EXISTS account_requests_status ON account_requests(status,expires_at);
CREATE TABLE IF NOT EXISTS account_challenges (
  challenge TEXT PRIMARY KEY NOT NULL,
  cookie_hash TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  consumed INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0,1)),
  kind TEXT NOT NULL CHECK (kind IN ('register','login')),
  label TEXT,
  user_handle TEXT,
  policy_revision TEXT,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS account_challenges_expiry ON account_challenges(expires_at);
CREATE INDEX IF NOT EXISTS account_challenges_kind ON account_challenges(kind);
CREATE TABLE IF NOT EXISTS account_sessions (
  digest TEXT PRIMARY KEY NOT NULL,
  account_id TEXT NOT NULL REFERENCES account_requests(id) ON DELETE CASCADE,
  authenticated_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS account_sessions_expiry ON account_sessions(expires_at);
CREATE INDEX IF NOT EXISTS account_sessions_user ON account_sessions(account_id,authenticated_at);
CREATE TABLE IF NOT EXISTS account_decisions (
  id INTEGER PRIMARY KEY,
  request_id TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('active','denied','revoked')),
  at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS account_decisions_at ON account_decisions(at);
-- These two tables precede the one-time migration from single-use tickets.
CREATE TABLE IF NOT EXISTS account_owner (
  account_id TEXT PRIMARY KEY REFERENCES account_requests(id) ON DELETE CASCADE,
  singleton INTEGER NOT NULL UNIQUE CHECK (singleton = 1)
);
CREATE TABLE IF NOT EXISTS account_review_log (
  id TEXT PRIMARY KEY,
  at INTEGER NOT NULL,
  actor TEXT NOT NULL,
  target TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('approve', 'deny', 'revoke'))
);
CREATE TABLE IF NOT EXISTS guest_session_tickets (
  account_id TEXT PRIMARY KEY NOT NULL REFERENCES account_requests(id) ON DELETE CASCADE
);

-- Rollback stops new guest logins independently of the owner and passkey tables.
CREATE TABLE IF NOT EXISTS guest_login_policy (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  enabled INTEGER NOT NULL CHECK(enabled IN (0,1))
);
CREATE TABLE IF NOT EXISTS guest_grants (
  account_id TEXT PRIMARY KEY NOT NULL REFERENCES account_requests(id) ON DELETE CASCADE,
  grant_id TEXT NOT NULL UNIQUE,
  approved_at INTEGER NOT NULL CHECK(typeof(approved_at)='integer'),
  mode TEXT NOT NULL CHECK(mode IN ('immediate','scheduled','first')),
  starts_at INTEGER,
  activate_by INTEGER,
  duration_seconds INTEGER NOT NULL CHECK(typeof(duration_seconds)='integer' AND duration_seconds BETWEEN 60 AND 604800),
  expires_at INTEGER NOT NULL CHECK(typeof(expires_at)='integer' AND expires_at>approved_at AND expires_at<=approved_at+604800),
  max_uses INTEGER NOT NULL CHECK(typeof(max_uses)='integer' AND max_uses BETWEEN 1 AND 20),
  used INTEGER NOT NULL DEFAULT 0 CHECK(typeof(used)='integer' AND used BETWEEN 0 AND max_uses),
  CHECK((mode='first' AND typeof(activate_by)='integer' AND activate_by>approved_at
      AND activate_by<=approved_at+604800 AND
      ((starts_at IS NULL AND used=0 AND activate_by<=expires_at) OR
       (starts_at IS NOT NULL AND used>0 AND starts_at<activate_by)))
    OR (mode<>'first' AND starts_at IS NOT NULL AND activate_by IS NULL)),
  CHECK(starts_at IS NULL OR (typeof(starts_at)='integer' AND starts_at>=approved_at AND starts_at<expires_at
    AND expires_at<=starts_at+duration_seconds))
);
CREATE TABLE IF NOT EXISTS guest_session_bindings (
  digest TEXT PRIMARY KEY NOT NULL REFERENCES account_sessions(digest) ON DELETE CASCADE,
  grant_id TEXT NOT NULL REFERENCES guest_grants(grant_id) ON DELETE CASCADE,
  signing_out INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS guest_binding_grant ON guest_session_bindings(grant_id);
CREATE TABLE IF NOT EXISTS guest_session_events (
  id INTEGER PRIMARY KEY,
  account_id TEXT NOT NULL,
  at INTEGER NOT NULL,
  event TEXT NOT NULL CHECK(event IN ('sign_in','sign_out','idle_expiry','session_expiry','grant_expiry'))
);
CREATE INDEX IF NOT EXISTS guest_event_account ON guest_session_events(account_id,at);
CREATE INDEX IF NOT EXISTS guest_event_time ON guest_session_events(at);

-- Import only an unused ticket with a matching, recent owner receipt. An active
-- registration alone, a spent ticket or a second schema run cannot grant access.
INSERT OR IGNORE INTO guest_grants(account_id,grant_id,approved_at,mode,starts_at,duration_seconds,expires_at,max_uses)
  SELECT r.id,lower(hex(randomblob(16))),r.decided_at,'immediate',r.decided_at,604800,r.decided_at+604800,1
  FROM guest_session_tickets t JOIN account_requests r ON r.id=t.account_id
  WHERE NOT EXISTS (SELECT 1 FROM guest_login_policy) AND r.status='active'
    AND r.decided_at>unixepoch()-604800 AND r.decided_at<=unixepoch()
    AND EXISTS(SELECT 1 FROM account_review_log WHERE target=r.id AND decision='approve' AND at=r.decided_at)
    AND NOT EXISTS(SELECT 1 FROM account_owner WHERE account_id=r.id);
DELETE FROM guest_session_tickets;
INSERT OR IGNORE INTO guest_login_policy(singleton,enabled) VALUES(1,1);
CREATE TRIGGER IF NOT EXISTS prevent_legacy_guest_tickets
BEFORE INSERT ON guest_session_tickets BEGIN SELECT RAISE(IGNORE); END;

-- Keep the v2 guard names so older Workers cannot reinstall ticket issuance.
DROP TRIGGER IF EXISTS account_status_guard;
DROP TRIGGER IF EXISTS account_status_changed;
DROP TRIGGER IF EXISTS account_status_guard_v2;
DROP TRIGGER IF EXISTS account_status_changed_v2;
CREATE TRIGGER account_status_guard_v2
BEFORE UPDATE OF status ON account_requests
WHEN NEW.status <> OLD.status AND NOT (
  (OLD.status = 'pending' AND OLD.expires_at > unixepoch() AND NEW.status IN ('active','denied'))
  OR (OLD.status = 'active' AND NEW.status = 'revoked')
  OR (OLD.status = 'active' AND NEW.status = 'pending'
    AND NOT EXISTS(SELECT 1 FROM account_owner WHERE account_id=OLD.id)
    AND NOT EXISTS(SELECT 1 FROM guest_grants WHERE account_id=OLD.id AND used<max_uses
      AND expires_at>unixepoch() AND (starts_at IS NOT NULL OR activate_by>unixepoch()))
    AND NOT EXISTS(SELECT 1 FROM active_browser_sessions WHERE account_id=OLD.id))
)
BEGIN
  SELECT RAISE(ABORT, 'Invalid account status change');
END;
CREATE TRIGGER account_status_changed_v2
AFTER UPDATE OF status ON account_requests
WHEN NEW.status <> OLD.status
BEGIN
  INSERT INTO account_decisions(request_id,decision,at)
    SELECT NEW.id,NEW.status,unixepoch() WHERE NEW.status<>'pending';
  UPDATE account_requests SET decided_at=unixepoch() WHERE id=NEW.id AND NEW.status<>'pending';
  DELETE FROM account_sessions WHERE account_id=NEW.id;
  DELETE FROM guest_grants WHERE account_id=NEW.id;
END;
CREATE TRIGGER IF NOT EXISTS account_pending_renewal
AFTER UPDATE OF status ON account_requests
WHEN OLD.status='active' AND NEW.status='pending'
BEGIN
  DELETE FROM account_review_challenges WHERE target=NEW.id;
  DELETE FROM account_sessions WHERE account_id=NEW.id;
END;
CREATE TRIGGER IF NOT EXISTS guest_owner_assigned AFTER INSERT ON account_owner
BEGIN
  DELETE FROM guest_grants WHERE account_id=NEW.account_id;
END;
CREATE TRIGGER IF NOT EXISTS guest_owner_transferred AFTER UPDATE OF account_id ON account_owner
WHEN OLD.account_id<>NEW.account_id
BEGIN
  DELETE FROM guest_grants WHERE account_id IN (OLD.account_id,NEW.account_id);
END;
CREATE TRIGGER IF NOT EXISTS guest_owner_removed AFTER DELETE ON account_owner
BEGIN
  DELETE FROM guest_grants WHERE account_id=OLD.account_id;
END;

-- Companion records leave earlier sessions and in-flight login ceremonies unbound.
-- They must complete a new passkey sign-in before using a private route.
CREATE TABLE IF NOT EXISTS account_login_keys (
  challenge TEXT PRIMARY KEY REFERENCES account_challenges(challenge) ON DELETE CASCADE,
  public_key TEXT NOT NULL,
  key_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS account_session_keys (
  session_digest TEXT PRIMARY KEY REFERENCES account_sessions(digest) ON DELETE CASCADE,
  public_key TEXT NOT NULL,
  key_id TEXT NOT NULL,
  challenge_key TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS account_used_proofs (
  session_digest TEXT NOT NULL REFERENCES account_sessions(digest) ON DELETE CASCADE,
  nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (session_digest,nonce)
) WITHOUT ROWID;

-- Only an authenticated activity request writes this timestamp. Older bound
-- sessions start from their original sign-in, including across a rollout.
CREATE TABLE IF NOT EXISTS account_session_activity (
  session_digest TEXT PRIMARY KEY NOT NULL REFERENCES account_sessions(digest) ON DELETE CASCADE,
  last_active_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS account_session_revision (
  session_digest TEXT PRIMARY KEY NOT NULL REFERENCES account_sessions(digest) ON DELETE CASCADE,
  policy_revision TEXT NOT NULL
);

-- A discoverable passkey names the account only at verification. Sequence the
-- anonymous challenges so even same-second changes invalidate earlier prompts
-- for the affected grant, without interrupting other users' sign-ins.
CREATE TABLE IF NOT EXISTS guest_login_attempts (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  challenge TEXT UNIQUE NOT NULL REFERENCES account_login_keys(challenge) ON DELETE CASCADE,
  issued_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS guest_login_cutoffs (
  grant_id TEXT PRIMARY KEY NOT NULL REFERENCES guest_grants(grant_id) ON DELETE CASCADE,
  after_seq INTEGER NOT NULL,
  ended_at INTEGER NOT NULL DEFAULT 0
);
CREATE TRIGGER IF NOT EXISTS sequence_login_attempt AFTER INSERT ON account_login_keys
BEGIN
  INSERT INTO guest_login_attempts(challenge,issued_at) VALUES(NEW.challenge,unixepoch());
END;
CREATE TRIGGER IF NOT EXISTS start_guest_login_window AFTER INSERT ON guest_grants
BEGIN
  INSERT INTO guest_login_cutoffs(grant_id,after_seq)
    SELECT NEW.grant_id,coalesce(max(seq),0) FROM guest_login_attempts;
END;
-- Backfill the migrated approvals once. Never reset an existing cutoff.
INSERT OR IGNORE INTO guest_login_cutoffs(grant_id,after_seq)
  SELECT grant_id,(SELECT coalesce(max(seq),0) FROM guest_login_attempts) FROM guest_grants;

-- A session remains valid on the last use until its own deadline. A guest must
-- still have the very grant that authorized this session, regardless of cleanup.
DROP VIEW IF EXISTS active_browser_sessions;
CREATE VIEW active_browser_sessions AS
  SELECT live.*, live.valid_until - unixepoch() AS remaining
  FROM (
    SELECT s.digest,s.account_id,s.authenticated_at,k.public_key,k.key_id,k.challenge_key,
           min(s.expires_at,coalesce(a.last_active_at,s.authenticated_at) + 300) AS valid_until
    FROM account_sessions s
    JOIN account_session_keys k ON k.session_digest=s.digest
    JOIN account_session_revision v ON v.session_digest=s.digest
    JOIN account_requests r ON r.id=s.account_id AND r.status='active'
    LEFT JOIN account_session_activity a ON a.session_digest=s.digest
    WHERE EXISTS (SELECT 1 FROM account_owner WHERE account_id=s.account_id)
      OR EXISTS (SELECT 1 FROM guest_session_bindings b JOIN guest_grants g ON g.grant_id=b.grant_id
        WHERE b.digest=s.digest AND g.account_id=s.account_id AND g.starts_at<=unixepoch() AND g.expires_at>unixepoch())
  ) live
  WHERE live.valid_until > unixepoch();

-- The session INSERT and its trigger execute as one statement. A simultaneous
-- second sign-in sees the committed winner and cannot decrement the allowance.
CREATE TRIGGER IF NOT EXISTS claim_guest_session AFTER INSERT ON account_sessions
WHEN NOT EXISTS(SELECT 1 FROM account_owner WHERE account_id=NEW.account_id)
  AND EXISTS(SELECT 1 FROM account_requests WHERE id=NEW.account_id AND status='active')
BEGIN
  UPDATE guest_grants SET used=used+1,
    starts_at=coalesce(starts_at,NEW.authenticated_at),
    expires_at=min(expires_at,coalesce(starts_at,NEW.authenticated_at)+duration_seconds)
    WHERE account_id=NEW.account_id AND used<max_uses AND expires_at>NEW.authenticated_at
      AND approved_at<=NEW.authenticated_at
      AND (starts_at<=NEW.authenticated_at OR (starts_at IS NULL AND activate_by>NEW.authenticated_at))
      AND EXISTS (SELECT 1 FROM guest_login_policy WHERE enabled=1)
      AND NOT EXISTS (SELECT 1 FROM active_browser_sessions WHERE account_id=NEW.account_id);
  SELECT RAISE(ABORT, 'Guest session unavailable') WHERE changes()<>1;
  UPDATE account_sessions SET expires_at=min(NEW.expires_at,NEW.authenticated_at+3600,
    (SELECT expires_at FROM guest_grants WHERE account_id=NEW.account_id)) WHERE digest=NEW.digest;
  INSERT INTO guest_session_bindings(digest,grant_id)
    SELECT NEW.digest,grant_id FROM guest_grants WHERE account_id=NEW.account_id;
  UPDATE guest_login_cutoffs SET after_seq=(SELECT max(seq) FROM guest_login_attempts)
    WHERE grant_id=(SELECT grant_id FROM guest_session_bindings WHERE digest=NEW.digest)
      AND EXISTS(SELECT 1 FROM guest_login_attempts);
  INSERT INTO guest_session_events(account_id,at,event) VALUES(NEW.account_id,NEW.authenticated_at,'sign_in');
END;

-- Compute expiry when it happens. The owner can read elapsed deadlines even
-- before cleanup persists them, without disclosing a session digest.
CREATE VIEW IF NOT EXISTS guest_session_deadlines AS
  SELECT s.account_id,s.digest,
    min(s.expires_at,coalesce(a.last_active_at,s.authenticated_at)+300) AS valid_until,
    CASE WHEN coalesce(a.last_active_at,s.authenticated_at)+300<s.expires_at THEN 'idle_expiry'
      WHEN s.expires_at=g.expires_at THEN 'grant_expiry' ELSE 'session_expiry' END AS event
  FROM account_sessions s JOIN guest_session_bindings b ON b.digest=s.digest
  JOIN guest_grants g ON g.grant_id=b.grant_id AND g.account_id=s.account_id
  LEFT JOIN account_session_activity a ON a.session_digest=s.digest;
CREATE TRIGGER IF NOT EXISTS record_guest_end BEFORE DELETE ON account_sessions
BEGIN
  -- An owner ending a session or an explicit logout closes all outstanding
  -- prompts. A delayed cleanup preserves the actual deadline instead.
  UPDATE guest_login_cutoffs SET
    after_seq=CASE WHEN (SELECT valid_until FROM guest_session_deadlines WHERE digest=OLD.digest)>unixepoch()
      THEN (SELECT coalesce(max(seq),0) FROM guest_login_attempts) ELSE after_seq END,
    ended_at=max(ended_at,min(unixepoch(),(SELECT valid_until FROM guest_session_deadlines WHERE digest=OLD.digest)))
    WHERE grant_id=(SELECT grant_id FROM guest_session_bindings WHERE digest=OLD.digest);
  INSERT INTO guest_session_events(account_id,at,event)
    SELECT account_id,min(valid_until,unixepoch()),CASE WHEN valid_until<=unixepoch() THEN event ELSE 'sign_out' END
    FROM guest_session_deadlines
    WHERE digest=OLD.digest AND valid_until>unixepoch()-604800 AND
      (valid_until<=unixepoch() OR EXISTS(SELECT 1 FROM guest_session_bindings WHERE digest=OLD.digest AND signing_out=1));
END;

-- Staging preserves existing owner access while the administrator verifies
-- real devices. A missing policy fails closed. The lab has no enrollment API.
CREATE TABLE IF NOT EXISTS owner_device_policy (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  mode TEXT NOT NULL CHECK(mode IN ('staged','enforced'))
);
INSERT OR IGNORE INTO owner_device_policy(singleton, mode) VALUES(1,'staged');
CREATE TABLE IF NOT EXISTS owner_devices (
  slot TEXT PRIMARY KEY NOT NULL CHECK(slot IN ('mac','iphone')),
  fingerprint TEXT NOT NULL UNIQUE CHECK(length(fingerprint)=64 AND fingerprint NOT GLOB '*[^0-9a-f]*'),
  verified_at INTEGER
);
CREATE TABLE IF NOT EXISTS account_login_context (
  challenge TEXT PRIMARY KEY NOT NULL REFERENCES account_challenges(challenge) ON DELETE CASCADE,
  fingerprint TEXT,
  network TEXT
);
CREATE TABLE IF NOT EXISTS owner_session_context (
  session_digest TEXT PRIMARY KEY NOT NULL REFERENCES account_sessions(digest) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL REFERENCES owner_devices(fingerprint) ON DELETE CASCADE,
  network TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS owner_revoke_challenges (
  challenge TEXT PRIMARY KEY NOT NULL,
  session_digest TEXT NOT NULL REFERENCES account_sessions(digest) ON DELETE CASCADE,
  target TEXT NOT NULL REFERENCES owner_devices(fingerprint) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS owner_device_verified_rollout
BEFORE UPDATE OF mode ON owner_device_policy
WHEN NEW.mode='enforced' AND OLD.mode<>'enforced'
BEGIN
  SELECT RAISE(ABORT, 'Verify both devices before activation')
    WHERE (SELECT count(*) FROM owner_devices WHERE verified_at>unixepoch()-3600)<>2;
END;
CREATE TRIGGER IF NOT EXISTS owner_device_policy_changed
AFTER UPDATE OF mode ON owner_device_policy
WHEN NEW.mode<>OLD.mode
BEGIN
  DELETE FROM account_sessions WHERE account_id IN (SELECT account_id FROM account_owner);
  DELETE FROM account_login_context WHERE fingerprint IS NOT NULL;
  UPDATE owner_devices SET verified_at=NULL;
  INSERT INTO access_events(at,event,path) VALUES(unixepoch(),'owner_device_policy_changed','/owner-device');
END;
CREATE TRIGGER IF NOT EXISTS owner_device_no_policy_delete
BEFORE DELETE ON owner_device_policy
BEGIN
  SELECT RAISE(ABORT, 'Change the device policy explicitly');
END;
CREATE TRIGGER IF NOT EXISTS owner_device_no_overwrite
BEFORE UPDATE OF slot,fingerprint ON owner_devices
BEGIN
  SELECT RAISE(ABORT, 'Revoke the old device first');
END;
CREATE TRIGGER IF NOT EXISTS owner_device_enrolled
AFTER INSERT ON owner_devices
BEGIN
  DELETE FROM account_login_context WHERE fingerprint=NEW.fingerprint;
  INSERT INTO access_events(at,event,path) VALUES(unixepoch(),'owner_device_enrolled','/owner-device');
END;
CREATE TRIGGER IF NOT EXISTS owner_device_revoke
BEFORE DELETE ON owner_devices
BEGIN
  DELETE FROM account_login_context WHERE fingerprint=OLD.fingerprint;
  DELETE FROM account_sessions WHERE digest IN (
    SELECT session_digest FROM owner_session_context WHERE fingerprint=OLD.fingerprint
  );
  INSERT INTO access_events(at,event,path) VALUES(unixepoch(),'owner_device_revoked','/owner-device');
END;

-- Created last in the same batch as the grant migration and session view.
CREATE TABLE IF NOT EXISTS guest_access_v3 (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  installed_at INTEGER NOT NULL
);
INSERT OR IGNORE INTO guest_access_v3 VALUES(1,unixepoch());
