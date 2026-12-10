-- Single-use origin-bound Ed25519 wallet login challenges (replaces TOTP/passphrase)
CREATE TABLE IF NOT EXISTS admin_challenges (
  nonce_hash TEXT PRIMARY KEY,
  message TEXT NOT NULL,
  origin TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0 CHECK(used IN (0, 1)),
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_admin_challenges_exp
  ON admin_challenges(expires_at);
