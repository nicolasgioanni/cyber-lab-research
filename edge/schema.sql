CREATE TABLE IF NOT EXISTS access_events (
  id INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  event TEXT NOT NULL,
  path TEXT NOT NULL,
  ip TEXT,
  country TEXT,
  user_agent TEXT,
  policy_revision TEXT
);
CREATE INDEX IF NOT EXISTS access_events_at ON access_events(at);
-- One anonymous observation per minute, route class and outcome across all isolates.
CREATE TABLE IF NOT EXISTS security_samples (
  at INTEGER NOT NULL,
  event TEXT NOT NULL,
  route TEXT NOT NULL,
  PRIMARY KEY (at,event,route)
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS security_samples_expire AFTER INSERT ON security_samples
BEGIN
  DELETE FROM security_samples WHERE at<=NEW.at-604800;
END;
CREATE TABLE IF NOT EXISTS retention_health (
  singleton INTEGER PRIMARY KEY CHECK (singleton=1),
  last_success INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS admission_keys (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  secret TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS admission_grants (
  id INTEGER PRIMARY KEY,
  digest TEXT NOT NULL UNIQUE,
  stage TEXT NOT NULL CHECK (stage IN ('bot', 'notice', 'accepted')),
  expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS admission_expires ON admission_grants(expires);
CREATE TABLE IF NOT EXISTS admission_proofs (
  grant_digest TEXT PRIMARY KEY REFERENCES admission_grants(digest) ON DELETE CASCADE,
  key_id TEXT NOT NULL UNIQUE,
  public_key TEXT NOT NULL,
  nonce TEXT NOT NULL
);

-- Owner recovery can also occur in the Cloudflare console. Record a category
-- without inventing an actor identity or copying account IDs into visitor logs.
CREATE TRIGGER IF NOT EXISTS observe_owner_assignment AFTER INSERT ON account_owner
BEGIN
  INSERT INTO access_events(at,event,path) VALUES(unixepoch(),'owner_role_changed','/owner-role');
END;
CREATE TRIGGER IF NOT EXISTS observe_owner_transfer AFTER UPDATE OF account_id ON account_owner
WHEN OLD.account_id<>NEW.account_id
BEGIN
  INSERT INTO access_events(at,event,path) VALUES(unixepoch(),'owner_role_changed','/owner-role');
END;
CREATE TRIGGER IF NOT EXISTS observe_owner_removal AFTER DELETE ON account_owner
BEGIN
  INSERT INTO access_events(at,event,path) VALUES(unixepoch(),'owner_role_changed','/owner-role');
END;
CREATE TRIGGER IF NOT EXISTS account_owner_activate
AFTER INSERT ON account_owner
BEGIN
  UPDATE account_requests SET status = 'active'
  WHERE id = NEW.account_id AND status = 'pending' AND expires_at > unixepoch();
  SELECT RAISE(ABORT, 'Owner registration is unavailable')
  WHERE NOT EXISTS (
    SELECT 1 FROM account_requests WHERE id = NEW.account_id AND status = 'active'
  );
END;
CREATE TRIGGER IF NOT EXISTS account_owner_new_session
AFTER INSERT ON account_owner
BEGIN
  DELETE FROM account_sessions WHERE account_id=NEW.account_id;
END;
CREATE TRIGGER IF NOT EXISTS account_owner_transfer_session
AFTER UPDATE OF account_id ON account_owner
WHEN OLD.account_id<>NEW.account_id
BEGIN
  SELECT RAISE(ABORT, 'Transfer requires an active account')
  WHERE NOT EXISTS (
    SELECT 1 FROM account_requests WHERE id=NEW.account_id AND status='active'
  );
  DELETE FROM account_sessions WHERE account_id IN (OLD.account_id,NEW.account_id);
END;
CREATE INDEX IF NOT EXISTS account_review_log_at ON account_review_log(at);

CREATE TABLE IF NOT EXISTS account_review_challenges (
  challenge TEXT PRIMARY KEY NOT NULL,
  session_digest TEXT NOT NULL REFERENCES account_sessions(digest) ON DELETE CASCADE,
  actor TEXT NOT NULL REFERENCES account_requests(id) ON DELETE CASCADE,
  target TEXT NOT NULL REFERENCES account_requests(id) ON DELETE CASCADE,
  decision TEXT NOT NULL CHECK (decision IN ('approve','deny','revoke')),
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS account_review_challenges_expiry ON account_review_challenges(expires_at);
CREATE INDEX IF NOT EXISTS account_review_challenges_session ON account_review_challenges(session_digest);

-- Only new acceptances have a revision-bound reusable browser proof.
CREATE TABLE IF NOT EXISTS visit_bindings (
  grant_digest TEXT PRIMARY KEY REFERENCES admission_grants(digest) ON DELETE CASCADE,
  secret_hash TEXT NOT NULL UNIQUE,
  revision TEXT NOT NULL,
  challenge_key TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS visit_used_proofs (
  grant_digest TEXT NOT NULL REFERENCES visit_bindings(grant_digest) ON DELETE CASCADE,
  nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY(grant_digest, nonce)
) WITHOUT ROWID;

-- Administrative owner changes invalidate any guest approval first. Express
-- this separately so installations with existing role triggers also upgrade.
CREATE TRIGGER IF NOT EXISTS drop_guest_ticket_on_assignment AFTER INSERT ON account_owner
BEGIN
  DELETE FROM guest_session_tickets WHERE account_id=NEW.account_id;
END;
CREATE TRIGGER IF NOT EXISTS drop_guest_ticket_on_transfer AFTER UPDATE OF account_id ON account_owner
WHEN OLD.account_id<>NEW.account_id
BEGIN
  DELETE FROM guest_session_tickets WHERE account_id IN (OLD.account_id,NEW.account_id);
END;
CREATE TRIGGER IF NOT EXISTS drop_owner_access_on_removal AFTER DELETE ON account_owner
BEGIN
  DELETE FROM account_sessions WHERE account_id=OLD.account_id;
  DELETE FROM guest_session_tickets WHERE account_id=OLD.account_id;
END;

-- Existing installations retain their original role and rollout triggers.
-- Add guards separately so a schema refresh preserves current enrollments.
-- A new owner must prove both devices again, starting fresh ceremonies.
CREATE TRIGGER IF NOT EXISTS reset_owner_preflight_on_assignment AFTER INSERT ON account_owner
BEGIN
  UPDATE owner_devices SET verified_at=NULL;
  DELETE FROM account_login_context WHERE fingerprint IS NOT NULL;
END;
CREATE TRIGGER IF NOT EXISTS reset_owner_preflight_on_transfer AFTER UPDATE OF account_id ON account_owner
WHEN OLD.account_id<>NEW.account_id
BEGIN
  UPDATE owner_devices SET verified_at=NULL;
  DELETE FROM account_login_context WHERE fingerprint IS NOT NULL;
END;
CREATE TRIGGER IF NOT EXISTS reset_owner_preflight_on_removal AFTER DELETE ON account_owner
BEGIN
  UPDATE owner_devices SET verified_at=NULL;
  DELETE FROM account_login_context WHERE fingerprint IS NOT NULL;
END;
CREATE TRIGGER IF NOT EXISTS owner_preflight_time_guard BEFORE UPDATE OF mode ON owner_device_policy
WHEN NEW.mode='enforced' AND OLD.mode<>'enforced'
BEGIN
  SELECT RAISE(ABORT, 'Verify both devices before activation')
    WHERE EXISTS (SELECT 1 FROM owner_devices
                  WHERE typeof(verified_at)<>'integer' OR verified_at>unixepoch());
END;

-- Versioned separately from the original three-action audit. A confirmation
-- is valid only for the displayed account state and the selected terms.
CREATE TABLE IF NOT EXISTS guest_review_challenges (
  challenge TEXT PRIMARY KEY,
  session_digest TEXT NOT NULL REFERENCES account_sessions(digest) ON DELETE CASCADE,
  actor TEXT NOT NULL, target TEXT NOT NULL REFERENCES account_requests(id) ON DELETE CASCADE,
  decision TEXT NOT NULL CHECK(decision IN ('approve','deny','revoke','end','replace')),
  snapshot TEXT NOT NULL, terms TEXT NOT NULL, expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS guest_confirm_session ON guest_review_challenges(session_digest);
CREATE INDEX IF NOT EXISTS guest_confirm_expiry ON guest_review_challenges(expires_at);
CREATE TABLE IF NOT EXISTS guest_review_log (
  id TEXT PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL, target TEXT NOT NULL,
  decision TEXT NOT NULL CHECK(decision IN ('approve','deny','revoke','end','replace')),
  terms TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS guest_actions_at ON guest_review_log(at);
CREATE INDEX IF NOT EXISTS guest_actions_target ON guest_review_log(target,at);
CREATE INDEX IF NOT EXISTS legacy_actions_target ON account_review_log(target,at);

-- The scheduled job already writes its heartbeat only after cleanup. Couple
-- the new purges to that same write, including on older scheduled Workers.
CREATE TRIGGER IF NOT EXISTS guest_retention_insert AFTER INSERT ON retention_health
BEGIN
  DELETE FROM guest_review_challenges WHERE expires_at<=NEW.last_success;
  DELETE FROM guest_session_events WHERE at<=NEW.last_success-604800;
  DELETE FROM guest_review_log WHERE at<=NEW.last_success-7776000;
END;
CREATE TRIGGER IF NOT EXISTS guest_retention_update AFTER UPDATE OF last_success ON retention_health
BEGIN
  DELETE FROM guest_review_challenges WHERE expires_at<=NEW.last_success;
  DELETE FROM guest_session_events WHERE at<=NEW.last_success-604800;
  DELETE FROM guest_review_log WHERE at<=NEW.last_success-7776000;
END;
