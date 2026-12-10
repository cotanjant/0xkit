# 0xkit

Non-profit open-source MIT reference demo for an anonymous Solana Pay storefront on Cloudflare Pages, Cloudflare Pages Functions, and Cloudflare D1.

> **Important Notice (Do Not Send Real Money):**
> This project and its live Cloudflare deployment (`https://0xkit-bot.pages.dev`) are a **non-profit open-source technical demo only**. **Do not send real USDC, USDT, SOL, or any cryptocurrency** to any address or QR code displayed on the live demo. Solana transfers are irreversible; maintainers take **zero responsibility** for any funds sent and cannot refund, reverse, or recover transfers.

## How it works

### System and encrypted warehouse architecture

```mermaid
flowchart LR
    Buyer["Buyer Browser (Demo UI + Local QR)"] -->|HTTPS /api/*| Bridge["Pages Function (functions/api/[[path]].ts)"]
    Operator["Operator Browser (/dashboard)"] -->|Ed25519 Signature + CSRF| Bridge
    Bridge --> Router["Worker Router (worker/src/index.ts)"]
    Router -->|Hashed IP buckets| RL["D1 rate_limits"]
    Router -->|Auth & replay lock| Auth["D1 admin_sessions + admin_challenges"]
    Router -->|Catalog & stock| Kits["D1 kits (delivery_payload_enc AES-256-GCM)"]
    Router -->|256 KB encrypted chunks| Chunks["D1 kit_file_chunks (max 4 MB)"]
    Router -->|Unique tx_signature lock| Orders["D1 orders"]
    Router -->|Append-only logs| Audits["D1 payment_audits"]
    Router -->|JSON-RPC audit| Solana["Solana Mainnet RPC"]
```

### Solana Pay checkout, audit, and delivery flow

```mermaid
sequenceDiagram
    participant B as "Buyer Browser"
    participant W as "Worker API"
    participant D as "Cloudflare D1"
    participant S as "Solana RPC"

    B->>W: "POST /api/orders (kitId, USDC or USDT)"
    W->>D: "Check active kit, token, and stock > 0"
    W->>D: "Insert pending order with reference + sha256(claimToken)"
    W-->>B: "201 orderRef, claimToken, solanaPayUrl, expiresAt"
    B->>B: "Render SVG QR locally via qr.js"
    B->>S: "Wallet broadcasts SPL USDC/USDT transfer with reference"

    loop "Poll every 4s or click Verify payment"
        B->>W: "POST /api/orders/:ref/verify (claimToken)"
        W->>D: "Constant-time verify sha256(claimToken)"
        W->>S: "getSignaturesForAddress(reference)"
        W->>S: "getTransaction(sig, jsonParsed, v0)"
        Note over W: "Audit err=null, blockTime window, reference key, mint, owner, decimals=6, BigInt delta >= amount"
        W->>D: "UPDATE orders SET status='paid', tx_signature (UNIQUE lock)"
        W->>D: "Decrement finite stock & log VERIFIED_SETTLED"
        W-->>B: "200 15m HMAC downloadToken"
    end

    B->>W: "GET /api/downloads/:token?part=archive|payload"
    W->>D: "Check status='paid' and download_count < 10, read encrypted chunks/payload"
    Note over W: "Decrypt with DELIVERY_ENC_KEY (AES-256-GCM)"
    W-->>B: "200 decrypted archive bytes or release note"
```

## Stack

- `public/`: Static storefront (`index.html`), legal pages (`terms.html`, `privacy.html`), local SVG QR generator (`app/qr.js`), and `/dashboard` operator console (`dashboard/index.html`, `app/dashboard.js`).
- `functions/api/[[path]].ts`: Cloudflare Pages Functions catch-all forwarding `/api/*` into `worker/src/index.ts` on the same origin.
- `worker/src/`: Zero-dependency TypeScript backend handling Web Crypto Ed25519 wallet auth (`auth.ts`, `crypto.ts`), 9-point Solana Pay audits (`solana.ts`), rate limiting (`security.ts`), public checkout (`routes/public.ts`), and admin catalog/stock management (`routes/admin.ts`).
- `migrations/`: D1 SQL schema (`0001_init.sql`, `0002_wallet_auth.sql`).
- `scripts/`: Secret generator (`hash-admin-secret.mjs`) and optional local-only catalog seed (`seed.local.sql`).

## Local tests

Run the automated crypto, Solana Pay audit, QR, and API integration tests with Node 26+:

```bash
npm test
```

## Setup and deployment

1. Create the D1 database and update `database_id` plus `MERCHANT_WALLET` in `wrangler.toml`:

```bash
npx wrangler d1 create zero_x_kit
```

2. Apply the D1 schema (optionally seed sample kits locally, never into remote production):

```bash
npm run db:migrate:local
npm run db:seed:local
npm run db:migrate:remote
```

3. Generate Worker secrets and upload each secret to Cloudflare Pages:

```bash
npm run gen:secrets -- YOUR_ADMIN_SOLANA_PUBKEY
npx wrangler pages secret put ADMIN_WALLET_PUBKEY --project-name 0xkit
npx wrangler pages secret put SESSION_HMAC_SECRET --project-name 0xkit
npx wrangler pages secret put DELIVERY_ENC_KEY --project-name 0xkit
npx wrangler pages secret put RATE_LIMIT_SALT --project-name 0xkit
```

Sign in at `/dashboard` by connecting Phantom, Solflare, or Backpack with `ADMIN_WALLET_PUBKEY`.

4. Run locally or deploy static assets and Pages Functions together:

```bash
npm run dev
npm run deploy
```

## Security notes

- All kit archives (up to 4 MB, chunked at 256 KB) and delivery notes are encrypted with AES-256-GCM using `DELIVERY_ENC_KEY` before writing to D1.
- Rate limits store salted HMAC-SHA256 bucket keys only; raw client IP addresses are never written to D1.
- Admin sessions verify an origin-bound Ed25519 signature from `ADMIN_WALLET_PUBKEY` against a single-use D1 challenge (`admin_challenges.used = 1` blocks replay).
- Order recovery uses an off-chain `claimToken` (hashed in D1) alongside `orderRef` so on-chain observers cannot claim another buyer's download.
- For extra operator isolation, place Cloudflare Zero Trust Access in front of `/dashboard` and `/api/admin/*`.

## License

Released under the [MIT License](LICENSE). Provided as-is with no warranty or liability.
