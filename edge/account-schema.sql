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
CREATE TRIGGER IF NOT EXISTS account_status_guard
BEFORE UPDATE OF status ON account_requests
WHEN NEW.status <> OLD.status AND NOT (
  (OLD.status = 'pending' AND OLD.expires_at > unixepoch() AND NEW.status IN ('active','denied'))
  OR (OLD.status = 'active' AND NEW.status = 'revoked')
)
BEGIN
  SELECT RAISE(ABORT, 'Invalid account status change');
END;
CREATE TRIGGER IF NOT EXISTS account_status_changed
AFTER UPDATE OF status ON account_requests
WHEN NEW.status <> OLD.status
BEGIN
  INSERT INTO account_decisions(request_id,decision,at) VALUES(NEW.id,NEW.status,unixepoch());
  UPDATE account_requests SET decided_at = unixepoch() WHERE id = NEW.id;
  DELETE FROM account_sessions WHERE account_id = NEW.id AND NEW.status = 'revoked';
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
