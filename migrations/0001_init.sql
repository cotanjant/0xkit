-- 0xkit D1 schema (zero PII columns, strict constraints, replay-locked tx signatures)

CREATE TABLE IF NOT EXISTS kits (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  summary TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '1.0.0',
  stack_tags TEXT NOT NULL DEFAULT '[]',
  license_note TEXT NOT NULL DEFAULT 'Single buyer license, delivered as-is, all sales final.',
  price_atomic INTEGER NOT NULL CHECK(price_atomic > 0),
  accepted_tokens TEXT NOT NULL DEFAULT 'USDC,USDT',
  stock INTEGER CHECK(stock IS NULL OR stock >= 0),
  active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
  delivery_mode TEXT NOT NULL DEFAULT 'payload' CHECK(delivery_mode IN ('archive', 'payload', 'both')),
  delivery_payload_enc TEXT,
  archive_filename TEXT,
  archive_size INTEGER NOT NULL DEFAULT 0,
  archive_sha256 TEXT,
  archive_chunk_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kit_file_chunks (
  kit_id TEXT NOT NULL REFERENCES kits(id) ON DELETE CASCADE,
  chunk_index INTEGER NOT NULL,
  ciphertext TEXT NOT NULL,
  PRIMARY KEY (kit_id, chunk_index)
);

CREATE TABLE IF NOT EXISTS orders (
  id TEXT PRIMARY KEY,
  reference TEXT NOT NULL UNIQUE,
  claim_token_hash TEXT NOT NULL,
  kit_id TEXT NOT NULL REFERENCES kits(id),
  token TEXT NOT NULL CHECK(token IN ('USDC', 'USDT')),
  mint TEXT NOT NULL,
  amount_atomic INTEGER NOT NULL CHECK(amount_atomic > 0),
  recipient TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'paid', 'expired', 'failed')),
  tx_signature TEXT,
  verified_slot INTEGER,
  paid_at INTEGER,
  expires_at INTEGER NOT NULL,
  download_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_tx_sig
  ON orders(tx_signature)
  WHERE tx_signature IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_orders_status_exp
  ON orders(status, expires_at);

CREATE TABLE IF NOT EXISTS payment_audits (
  id TEXT PRIMARY KEY,
  order_id TEXT,
  reference TEXT,
  tx_signature TEXT,
  event TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK(outcome IN ('ok', 'reject', 'warn', 'error')),
  details_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audits_created
  ON payment_audits(created_at DESC);

CREATE TABLE IF NOT EXISTS admin_sessions (
  id_hash TEXT PRIMARY KEY,
  csrf_token TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS totp_used_steps (
  step INTEGER PRIMARY KEY,
  used_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket_key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  reset_at INTEGER NOT NULL
);
