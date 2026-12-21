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
-- An explicit approval mints a ticket. Historical guests with active
-- registrations must request a fresh approval. Owners never use guest tickets.
CREATE TABLE IF NOT EXISTS guest_session_tickets (
  account_id TEXT PRIMARY KEY NOT NULL REFERENCES account_requests(id) ON DELETE CASCADE
);
-- The original triggers rejected re-requests and attempted to log a pending
-- status as a decision. Replace only v1 inside the atomic schema batch.
DROP TRIGGER IF EXISTS account_status_guard;
DROP TRIGGER IF EXISTS account_status_changed;
CREATE TRIGGER IF NOT EXISTS account_status_guard_v2
BEFORE UPDATE OF status ON account_requests
WHEN NEW.status <> OLD.status AND NOT (
  (OLD.status = 'pending' AND OLD.expires_at > unixepoch() AND NEW.status IN ('active','denied'))
  OR (OLD.status = 'active' AND NEW.status = 'revoked')
  OR (OLD.status = 'active' AND NEW.status = 'pending'
    AND NOT EXISTS(SELECT 1 FROM account_owner WHERE account_id=OLD.id)
    AND NOT EXISTS(SELECT 1 FROM guest_session_tickets WHERE account_id=OLD.id)
    AND NOT EXISTS(SELECT 1 FROM active_browser_sessions s JOIN account_session_revision v
      ON v.session_digest=s.digest WHERE s.account_id=OLD.id AND v.policy_revision=NEW.policy_revision))
)
BEGIN
  SELECT RAISE(ABORT, 'Invalid account status change');
END;
CREATE TRIGGER IF NOT EXISTS account_status_changed_v2
AFTER UPDATE OF status ON account_requests
WHEN NEW.status <> OLD.status AND NEW.status<>'pending'
BEGIN
  INSERT INTO account_decisions(request_id,decision,at) VALUES(NEW.id,NEW.status,unixepoch());
  UPDATE account_requests SET decided_at = unixepoch() WHERE id = NEW.id;
  DELETE FROM account_sessions WHERE account_id = NEW.id AND NEW.status = 'revoked';
  DELETE FROM guest_session_tickets WHERE account_id=NEW.id;
  INSERT INTO guest_session_tickets(account_id)
    SELECT NEW.id WHERE NEW.status='active'
    AND NOT EXISTS(SELECT 1 FROM account_owner WHERE account_id=NEW.id);
END;
CREATE TRIGGER IF NOT EXISTS account_pending_renewal
AFTER UPDATE OF status ON account_requests
WHEN OLD.status='active' AND NEW.status='pending'
BEGIN
  DELETE FROM account_review_challenges WHERE target=NEW.id;
  DELETE FROM account_sessions WHERE account_id=NEW.id;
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
CREATE VIEW IF NOT EXISTS active_browser_sessions AS
  SELECT live.*, live.valid_until - unixepoch() AS remaining
  FROM (
    SELECT s.digest,s.account_id,s.authenticated_at,k.public_key,k.key_id,k.challenge_key,
           min(s.expires_at,coalesce(a.last_active_at,s.authenticated_at) + 300) AS valid_until
    FROM account_sessions s
    JOIN account_session_keys k ON k.session_digest=s.digest
    JOIN account_requests r ON r.id=s.account_id AND r.status='active'
    LEFT JOIN account_session_activity a ON a.session_digest=s.digest
  ) live
  WHERE live.valid_until > unixepoch();

-- Only sessions bound to the current admission revision can read private data.
CREATE TABLE IF NOT EXISTS account_session_revision (
  session_digest TEXT PRIMARY KEY NOT NULL REFERENCES account_sessions(digest) ON DELETE CASCADE,
  policy_revision TEXT NOT NULL
);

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
