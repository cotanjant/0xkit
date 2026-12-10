-- Optional local development catalog seed (no live demo snippets, local test metadata only)
INSERT OR IGNORE INTO kits (
  id, slug, name, summary, version, stack_tags, license_note,
  price_atomic, accepted_tokens, stock, active, delivery_mode,
  delivery_payload_enc, created_at, updated_at
) VALUES
  (
    'kit_edge_auth',
    'edge-auth-kit',
    'Edge Auth Kit',
    'Stateless session, PBKDF2, TOTP, and CSRF guard boilerplate for Cloudflare Workers and D1.',
    '1.4.0',
    '["Cloudflare Workers","D1 SQL","Web Crypto"]',
    'Single buyer license, delivered as-is, all sales final.',
    79000000,
    'USDC,USDT',
    25,
    1,
    'payload',
    NULL,
    1765380000,
    1765380000
  ),
  (
    'kit_solana_checkout',
    'solana-checkout-kit',
    'Solana Checkout Kit',
    'SPL stablecoin verifier, reference key generator, and replay-locked order state machine.',
    '2.1.0',
    '["Solana Pay","USDC / USDT","BigInt Audit"]',
    'Single buyer license, delivered as-is, all sales final.',
    129000000,
    'USDC,USDT',
    15,
    1,
    'payload',
    NULL,
    1765380000,
    1765380000
  ),
  (
    'kit_d1_ledger',
    'd1-ledger-kit',
    'D1 Vault Ledger Kit',
    'Encrypted chunk storage, hashed rate-limit buckets, and append-only audit log schema for D1.',
    '1.2.0',
    '["Cloudflare D1","AES-256-GCM","Zero PII"]',
    'Single buyer license, delivered as-is, all sales final.',
    99000000,
    'USDC,USDT',
    NULL,
    1,
    'payload',
    NULL,
    1765380000,
    1765380000
  );
