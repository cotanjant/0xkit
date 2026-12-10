# AGENTS.md

Engineering handoff for agents working in `/home/deniz/0xkit`. Read this file first before modifying frontend, backend, database, or deployment files.

## 1. Product goals and hard constraints

0xkit is a non-profit, MIT-licensed open-source reference demo for an anonymous digital store settled via Solana Pay (`USDC` and `USDT`) on Cloudflare Pages and D1.

Keep these rules intact across all changes:
- **Non-profit open-source demo warnings**: Keep clear "non-profit demo / do not send real money / zero responsibility" notices on public pages (`public/index.html`, `public/terms.html`, `public/privacy.html`) and in `README.md`.
- **Zero demo code snippets**: Never publish code previews, sample snippets, or source previews on public storefront pages. Source code stays encrypted at rest in D1 until payment settles.
- **Anonymous checkout**: Zero accounts, zero emails, zero tracking cookies, zero third-party analytics, and zero external QR APIs. QR codes render locally as SVG via `public/app/qr.js`.
- **Zero raw IP logging**: Rate limits in `worker/src/security.ts` hash `cf-connecting-ip` with `RATE_LIMIT_SALT` and the time window via HMAC-SHA256 before writing to D1. Never log raw IPs in `rate_limits` or `payment_audits`.
- **No Cloudflare R2**: Kit archives (up to 4 MB) are chunked into 256 KB AES-256-GCM slices in `kit_file_chunks` in D1, paired with optional encrypted text delivery notes in `kits.delivery_payload_enc`.

## 2. Installed skills and repository hygiene

Three local skills exist in `.agents/skills/` (gitignored alongside `.taste-skill/`, `.wrangler/`, and `skills-lock.json` so the public Git repo stays clean):
- `design-taste-frontend`: Unused `public/assets/` was removed to keep the open-source repo lightweight (~200 KB). Run `copy-lint.mjs` directly for static copy checks.
- `humanizer` (`.agents/skills/humanizer/SKILL.md`): Write plain, direct prose. Do not use em dashes, en dashes, `not X, but Y` staging, forced triads, or slop words (`seamless`, `robust`, `elevate`, `crucial`, `pivotal`, `showcase`, `delve`, `honest`, `calm`, `quiet`, `actually`, `simply`).
- `ponytail` (`.agents/skills/ponytail/SKILL.md`): Keep runtime dependencies at zero, avoid speculative abstractions, and leave tests covering security, money math, and auth boundaries.

## 3. Repository map

- `public/index.html`: Storefront demo page, live kit catalog grid, search/filter toolbar (hidden when empty), Solana Pay checkout/recovery modal, 3-step process overview, FAQ, and legal footer.
- `public/app/storefront.css`: Standalone monochrome obsidian + frosted chrome glass styles (with amber demo warning banner/box).
- `public/app/qr.js`: Zero-dependency Byte-mode QR code SVG encoder (versions 1 to 10, ECC Level M).
- `public/app/storefront.js`: Catalog hydration (`GET /api/kits`), order creation, local QR rendering, 4-second verification polling, recovery flow, and download handling.
- `public/dashboard/index.html` & `public/app/dashboard.js`: Operator console at `/dashboard` (Solana Ed25519 wallet challenge-response login via Phantom/Solflare/Backpack, CSRF token kept in JS memory only, kit/stock CRUD, 4 MB encrypted archive upload, order list, filterable audit log).
- `public/terms.html`, `public/privacy.html`, `public/favicon.svg`, `public/_headers`: Legal pages and strict security headers (`CSP`, `HSTS`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow` on `/dashboard`).
- `functions/api/[[path]].ts`: Cloudflare Pages Functions catch-all routing `/api/*` directly into `worker/src/index.ts` so frontend and API share one origin (`*.pages.dev` or custom domain) and `__Host-0xkit_admin` cookies work cleanly.
- `worker/src/`:
  - `types.ts`: Cloudflare `Env`, `D1Database`, and Solana RPC interfaces.
  - `crypto.ts`: Web Crypto Ed25519 signature verification, AES-256-GCM, HMAC tokens, Base58, PBKDF2-SHA256, and Solana key/signature validators.
  - `security.ts`: Security headers, origin/CSRF checks, HMAC rate limiting, filename sanitization, and kit payload validators.
  - `solana.ts`: `BigInt` 6-decimal Solana Pay URL builder and `auditSolanaPayment` verifier.
  - `auth.ts`: Origin-bound Ed25519 wallet challenge generation (`POST /api/admin/challenge`) + single-use `admin_challenges` lock (`used = 1`) + D1 `admin_sessions`.
  - `routes/public.ts`: Public catalog, order creation, settlement, recovery, and decrypted download streaming.
  - `routes/admin.ts`: Authenticated kit CRUD, chunked archive upload/removal, orders, and audit log queries.
  - `index.ts`: Zero-dependency router exposing `handleRequest(req, env, rpcFetch?)`.
- `migrations/0001_init.sql` & `migrations/0002_wallet_auth.sql`: Authoritative D1 schema. Keep `migrations/` clean for production schema changes only.
- `scripts/hash-admin-secret.mjs`: Generates `SESSION_HMAC_SECRET`, `DELIVERY_ENC_KEY`, `RATE_LIMIT_SALT`, and formats `ADMIN_WALLET_PUBKEY`.
- `scripts/seed.local.sql`: Optional dev seed. **Do not move back into `migrations/`** or `wrangler d1 migrations apply --remote` will populate production with sample kits.
- `test/`: `crypto.test.mjs`, `solana.test.mjs`, and `api.test.mjs` (uses an in-memory D1 mock enforcing `UNIQUE` constraints).

## 4. Security invariants and platform pitfalls

1. **Cloudflare Workers PBKDF2 limit**: Web Crypto in Workers caps PBKDF2 at `100000` iterations. Do not raise `hashPassphrase` or `scripts/hash-admin-secret.mjs` above `100000`, or logins will throw in production.
2. **Exact `BigInt` money math**: All `USDC` and `USDT` amounts use 6-decimal integer micro-units (`price_atomic`, `amount_atomic`). Never convert prices through floats during verification.
3. **Off-chain `claimToken` anti-scraper guard**: Solana `reference` keys and `tx_signature` values are public on-chain. Never allow `/api/orders/:ref/verify` or `/api/orders/recover` to issue a `downloadToken` without verifying `sha256(claimToken)` against `orders.claim_token_hash`.
4. **Database-level replay locks**:
   - `idx_orders_tx_sig` (`UNIQUE` on `orders.tx_signature WHERE tx_signature IS NOT NULL`) prevents one Solana transaction from paying for two orders.
   - `admin_challenges(nonce_hash PRIMARY KEY)` enforces `used = 0` + `origin` + `expires_at` atomically so signed wallet challenges cannot be replayed or phished across origins.
5. **Erasable TypeScript for Node 26**: Keep relative imports using `.ts` extensions (`import ... from './crypto.ts'`) and `import type` for types so `npm test` runs directly via Node 26 type stripping with zero compile step.
6. **Never commit secrets**: `wrangler.toml` contains public config (`database_id`, `MERCHANT_WALLET`, mint addresses). All 4 runtime secrets (`ADMIN_WALLET_PUBKEY`, `SESSION_HMAC_SECRET`, `DELIVERY_ENC_KEY`, `RATE_LIMIT_SALT`) belong exclusively in Cloudflare Pages/Worker secrets.

## 5. Current deployment state

- **Cloudflare Pages project**: `0xkit` (live at `https://0xkit-bot.pages.dev`, dashboard at `https://0xkit-bot.pages.dev/dashboard`).
- **Cloudflare D1 database**: `zero_x_kit` (`e4a39c94-17ad-4c3e-931f-9ab0d4222f88`, region `EEUR`) with `0001_init.sql` + `0002_wallet_auth.sql` applied and runtime secrets uploaded.
- **Merchant wallet**: `797fMEXkqyyUyoZSJ2n8V94XHAnxbsLu6oh74FiUxKsJ` (`mainnet-beta` USDC/USDT).
- **Important network notes**:
  - Some ISPs reset TLS `ClientHello` to `*.pages.dev`. Attaching a custom domain in Cloudflare Pages avoids this.
  - `wrangler.toml` currently points `SOLANA_RPC_URL` at `https://api.mainnet-beta.solana.com`. Switch to a dedicated Solana RPC provider before live traffic scales.

## 6. Known backlog and hardening improvements

Review these items from the payment pipeline audit if the owner asks for further hardening:
1. **Strict `blockTime` requirement**: In `worker/src/solana.ts`, `if (typeof tx.blockTime === 'number')` currently skips the time-window check when an RPC returns `blockTime: null`. Rejecting or returning `pending` on missing `blockTime` makes the window check strictly fail-closed.
2. **Atomic download cap**: In `worker/src/routes/public.ts`, replace the read-then-increment check on `download_count < 10` with an atomic conditional update (`UPDATE orders SET download_count = download_count + 1 WHERE id = ? AND download_count < 10` checking `meta.changes === 1`).
3. **Finality level**: `SOLANA_COMMITMENT` in `wrangler.toml` is `confirmed` (1 to 2 seconds). Change to `finalized` (~12 to 15 seconds) if selling high-value kits where zero fork risk matters more than speed.
4. **Visual gate check**: Run `node .agents/skills/design-taste-frontend/scripts/gate.mjs public/index.html` in an environment where headless Chromium can launch cleanly without sandbox aborting Chrome.

## 7. Quick command reference

```bash
npm test                                               # Run all unit & integration tests (Node 26)
npm run gen:secrets                                    # Generate fresh Worker/Pages secret values
npm run db:migrate:local                               # Apply D1 schema locally
npm run db:seed:local                                  # Seed sample kits into local D1 only
npm run dev                                            # Local Pages + Functions dev server
npm run deploy                                         # Deploy public/ + functions/ to Cloudflare Pages
```
