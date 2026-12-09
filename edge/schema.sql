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

CREATE TABLE IF NOT EXISTS account_owner (
  account_id TEXT PRIMARY KEY REFERENCES account_requests(id) ON DELETE CASCADE,
  singleton INTEGER NOT NULL UNIQUE CHECK (singleton = 1)
);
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
CREATE TABLE IF NOT EXISTS account_review_log (
  id TEXT PRIMARY KEY,
  at INTEGER NOT NULL,
  actor TEXT NOT NULL,
  target TEXT NOT NULL,
  decision TEXT NOT NULL CHECK (decision IN ('approve', 'deny', 'revoke'))
);
CREATE INDEX IF NOT EXISTS account_review_log_at ON account_review_log(at);
