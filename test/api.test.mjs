import test from 'node:test';
import assert from 'node:assert/strict';
import {
  base58Encode,
  randomBytes,
} from '../worker/src/crypto.ts';
import { handleRequest } from '../worker/src/index.ts';

const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const USDT_MINT = 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB';
const MERCHANT = '7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU';

// Lightweight in-memory D1 mock faithfully implementing the queries and UNIQUE locks of migrations 0001 + 0002
class MockD1 {
  constructor() {
    this.kits = new Map();
    this.kitChunks = new Map();
    this.orders = new Map();
    this.audits = [];
    this.sessions = new Map();
    this.challenges = new Map();
    this.rateLimits = new Map();
  }

  prepare(sql) {
    const db = this;
    const norm = sql.replace(/\s+/g, ' ').trim();
    return {
      params: [],
      bind(...args) {
        this.params = args;
        return this;
      },
      async first() {
        const res = await this.all();
        return res.results[0] ?? null;
      },
      async all() {
        if (norm.startsWith('SELECT * FROM kits WHERE active = 1')) {
          const results = [...db.kits.values()]
            .filter((k) => k.active === 1)
            .sort((a, b) => b.created_at - a.created_at);
          return { results, success: true, meta: {} };
        }
        if (norm.startsWith('SELECT * FROM kits ORDER BY created_at DESC')) {
          const results = [...db.kits.values()].sort((a, b) => b.created_at - a.created_at);
          return { results, success: true, meta: {} };
        }
        if (norm.startsWith('SELECT * FROM kits WHERE (id = ? OR slug = ?) AND active = 1')) {
          const [idOrSlug] = this.params;
          const hit = [...db.kits.values()].find(
            (k) => k.active === 1 && (k.id === idOrSlug || k.slug === idOrSlug),
          );
          return { results: hit ? [hit] : [], success: true, meta: {} };
        }
        if (norm.startsWith('SELECT * FROM kits WHERE slug = ? AND active = 1')) {
          const [slug] = this.params;
          const hit = [...db.kits.values()].find((k) => k.active === 1 && k.slug === slug);
          return { results: hit ? [hit] : [], success: true, meta: {} };
        }
        if (norm.startsWith('SELECT * FROM kits WHERE id = ?')) {
          const hit = db.kits.get(this.params[0]);
          return { results: hit ? [hit] : [], success: true, meta: {} };
        }
        if (norm.startsWith('SELECT count, reset_at FROM rate_limits WHERE bucket_key = ?')) {
          const hit = db.rateLimits.get(this.params[0]);
          return { results: hit ? [hit] : [], success: true, meta: {} };
        }
        if (norm.startsWith('SELECT nonce_hash, message, origin, used, expires_at FROM admin_challenges WHERE nonce_hash = ?')) {
          const hit = db.challenges.get(this.params[0]);
          return { results: hit ? [hit] : [], success: true, meta: {} };
        }
        if (norm.startsWith('SELECT id_hash, csrf_token, expires_at FROM admin_sessions WHERE id_hash = ? AND expires_at > ?')) {
          const [idHash, nowSec] = this.params;
          const hit = db.sessions.get(idHash);
          return { results: hit && hit.expires_at > nowSec ? [hit] : [], success: true, meta: {} };
        }
        if (norm.startsWith('SELECT * FROM orders WHERE reference = ?')) {
          const hit = [...db.orders.values()].find((o) => o.reference === this.params[0]);
          return { results: hit ? [hit] : [], success: true, meta: {} };
        }
        if (norm.startsWith('SELECT * FROM orders WHERE id = ? AND kit_id = ?')) {
          const hit = db.orders.get(this.params[0]);
          return { results: hit && hit.kit_id === this.params[1] ? [hit] : [], success: true, meta: {} };
        }
        if (norm.startsWith('SELECT * FROM orders WHERE id = ?')) {
          const hit = db.orders.get(this.params[0]);
          return { results: hit ? [hit] : [], success: true, meta: {} };
        }
        if (norm.startsWith('SELECT COUNT(*) AS cnt FROM orders WHERE kit_id = ?')) {
          const cnt = [...db.orders.values()].filter((o) => o.kit_id === this.params[0]).length;
          return { results: [{ cnt }], success: true, meta: {} };
        }
        if (norm.startsWith('SELECT chunk_index, ciphertext FROM kit_file_chunks WHERE kit_id = ?')) {
          const list = (db.kitChunks.get(this.params[0]) || []).slice().sort((a, b) => a.chunk_index - b.chunk_index);
          return { results: list, success: true, meta: {} };
        }
        if (norm.startsWith('SELECT o.id, o.reference')) {
          const results = [...db.orders.values()]
            .map((o) => ({ ...o, kit_name: db.kits.get(o.kit_id)?.name || o.kit_id }))
            .sort((a, b) => b.created_at - a.created_at);
          return { results, success: true, meta: {} };
        }
        if (norm.startsWith('SELECT id, order_id, reference, tx_signature, event, outcome, details_json, created_at FROM payment_audits')) {
          const hasFilter = norm.includes('WHERE outcome = ?');
          const results = db.audits
            .filter((a) => (!hasFilter ? true : a.outcome === this.params[0]))
            .slice()
            .reverse();
          return { results, success: true, meta: {} };
        }
        throw new Error(`Unhandled mock D1 all(): ${norm}`);
      },
      async run() {
        if (norm.startsWith('INSERT INTO rate_limits')) {
          const [key, resetAt, nowSec] = this.params;
          const prev = db.rateLimits.get(key);
          if (!prev || prev.reset_at <= nowSec) {
            db.rateLimits.set(key, { bucket_key: key, count: 1, reset_at: resetAt });
          } else {
            prev.count += 1;
          }
          return { success: true, meta: { changes: 1 } };
        }
        if (norm.startsWith('DELETE FROM rate_limits')) {
          return { success: true, meta: { changes: 0 } };
        }
        if (norm.startsWith('DELETE FROM admin_challenges') || norm.startsWith('DELETE FROM admin_sessions WHERE expires_at < ?')) {
          return { success: true, meta: { changes: 0 } };
        }
        if (norm.startsWith('INSERT INTO admin_challenges')) {
          const [nonce_hash, message, origin, expires_at, created_at] = this.params;
          db.challenges.set(nonce_hash, { nonce_hash, message, origin, used: 0, expires_at, created_at });
          return { success: true, meta: { changes: 1 } };
        }
        if (norm.startsWith('UPDATE admin_challenges SET used = 1')) {
          const [nonce_hash, origin, nowSec] = this.params;
          const row = db.challenges.get(nonce_hash);
          if (!row || row.used !== 0 || row.origin !== origin || row.expires_at <= nowSec) {
            return { success: true, meta: { changes: 0 } };
          }
          row.used = 1;
          return { success: true, meta: { changes: 1 } };
        }
        if (norm.startsWith('INSERT INTO admin_sessions')) {
          const [idHash, csrfToken, expiresAt, createdAt] = this.params;
          db.sessions.set(idHash, { id_hash: idHash, csrf_token: csrfToken, expires_at: expiresAt, created_at: createdAt });
          return { success: true, meta: { changes: 1 } };
        }
        if (norm.startsWith('DELETE FROM admin_sessions WHERE id_hash = ?')) {
          const existed = db.sessions.delete(this.params[0]);
          return { success: true, meta: { changes: existed ? 1 : 0 } };
        }
        if (norm.startsWith('INSERT INTO payment_audits')) {
          const [id, order_id, reference, tx_signature, event, outcome, details_json, created_at] = this.params;
          db.audits.push({ id, order_id, reference, tx_signature, event, outcome, details_json, created_at });
          return { success: true, meta: { changes: 1 } };
        }
        if (norm.startsWith('INSERT INTO kits')) {
          const [
            id, slug, name, summary, version, stack_tags, license_note,
            price_atomic, accepted_tokens, stock, active, delivery_mode,
            delivery_payload_enc, created_at, updated_at,
          ] = this.params;
          for (const k of db.kits.values()) {
            if (k.slug === slug) throw new Error('UNIQUE constraint failed: kits.slug');
          }
          db.kits.set(id, {
            id, slug, name, summary, version, stack_tags, license_note,
            price_atomic, accepted_tokens, stock, active, delivery_mode,
            delivery_payload_enc,
            archive_filename: null, archive_size: 0, archive_sha256: null, archive_chunk_count: 0,
            created_at, updated_at,
          });
          return { success: true, meta: { changes: 1 } };
        }
        if (norm.startsWith('UPDATE kits SET slug = ?')) {
          const [
            slug, name, summary, version, stack_tags, license_note,
            price_atomic, accepted_tokens, stock, active, delivery_mode,
            delivery_payload_enc, updated_at, kitId,
          ] = this.params;
          const row = db.kits.get(kitId);
          if (!row) return { success: true, meta: { changes: 0 } };
          Object.assign(row, {
            slug, name, summary, version, stack_tags, license_note,
            price_atomic, accepted_tokens, stock, active, delivery_mode,
            delivery_payload_enc, updated_at,
          });
          return { success: true, meta: { changes: 1 } };
        }
        if (norm.startsWith('UPDATE kits SET active = 0')) {
          const [updatedAt, kitId] = this.params;
          const row = db.kits.get(kitId);
          if (row) { row.active = 0; row.updated_at = updatedAt; }
          return { success: true, meta: { changes: row ? 1 : 0 } };
        }
        if (norm.startsWith('DELETE FROM kit_file_chunks WHERE kit_id = ?')) {
          db.kitChunks.delete(this.params[0]);
          return { success: true, meta: { changes: 1 } };
        }
        if (norm.startsWith('DELETE FROM kits WHERE id = ?')) {
          const ok = db.kits.delete(this.params[0]);
          return { success: true, meta: { changes: ok ? 1 : 0 } };
        }
        if (norm.startsWith('INSERT INTO kit_file_chunks')) {
          const [kitId, chunkIndex, ciphertext] = this.params;
          const arr = db.kitChunks.get(kitId) || [];
          arr.push({ chunk_index: chunkIndex, ciphertext });
          db.kitChunks.set(kitId, arr);
          return { success: true, meta: { changes: 1 } };
        }
        if (norm.startsWith('UPDATE kits SET archive_filename = ?')) {
          const [fn, sz, sha, cnt, mode, upd, kitId] = this.params;
          const row = db.kits.get(kitId);
          if (row) Object.assign(row, { archive_filename: fn, archive_size: sz, archive_sha256: sha, archive_chunk_count: cnt, delivery_mode: mode, updated_at: upd });
          return { success: true, meta: { changes: 1 } };
        }
        if (norm.startsWith('UPDATE kits SET archive_filename = NULL')) {
          const [upd, kitId] = this.params;
          const row = db.kits.get(kitId);
          if (row) Object.assign(row, { archive_filename: null, archive_size: 0, archive_sha256: null, archive_chunk_count: 0, delivery_mode: 'payload', updated_at: upd });
          return { success: true, meta: { changes: 1 } };
        }
        if (norm.startsWith('INSERT INTO orders')) {
          const [id, reference, claim_token_hash, kit_id, token, mint, amount_atomic, recipient, expires_at, created_at] = this.params;
          db.orders.set(id, {
            id, reference, claim_token_hash, kit_id, token, mint,
            amount_atomic, recipient, status: 'pending', tx_signature: null,
            verified_slot: null, paid_at: null, expires_at, download_count: 0, created_at,
          });
          return { success: true, meta: { changes: 1 } };
        }
        if (norm.startsWith("UPDATE orders SET status = 'paid'")) {
          const [txSig, slot, paidAt, orderId] = this.params;
          for (const o of db.orders.values()) {
            if (o.tx_signature === txSig) {
              throw new Error('UNIQUE constraint failed: orders.tx_signature');
            }
          }
          const o = db.orders.get(orderId);
          if (!o || o.status !== 'pending') return { success: true, meta: { changes: 0 } };
          o.status = 'paid';
          o.tx_signature = txSig;
          o.verified_slot = slot;
          o.paid_at = paidAt;
          return { success: true, meta: { changes: 1 } };
        }
        if (norm.startsWith("UPDATE orders SET status = 'expired'")) {
          const o = db.orders.get(this.params[0]);
          if (o && o.status === 'pending') { o.status = 'expired'; return { success: true, meta: { changes: 1 } }; }
          return { success: true, meta: { changes: 0 } };
        }
        if (norm.startsWith('UPDATE orders SET download_count = download_count + 1')) {
          const o = db.orders.get(this.params[0]);
          if (o) o.download_count += 1;
          return { success: true, meta: { changes: 1 } };
        }
        if (norm.startsWith('UPDATE kits SET stock = CASE')) {
          const [upd, kitId] = this.params;
          const k = db.kits.get(kitId);
          if (k && k.stock !== null) {
            k.stock = k.stock > 0 ? k.stock - 1 : 0;
            k.updated_at = upd;
          }
          return { success: true, meta: { changes: 1 } };
        }
        throw new Error(`Unhandled mock D1 run(): ${norm}`);
      },
    };
  }

  async batch(stmts) {
    const out = [];
    for (const s of stmts) out.push(await s.run());
    return out;
  }
}

async function signMessageB64(privateKey, message) {
  const bytes = new Uint8Array(
    await crypto.subtle.sign('Ed25519', privateKey, new TextEncoder().encode(message)),
  );
  return Buffer.from(bytes).toString('base64');
}

function makeReq(path, { method = 'GET', body = null, headers = {}, ip = '203.0.113.42' } = {}) {
  const h = new Headers({
    Origin: 'https://0xkit.example',
    'cf-connecting-ip': ip,
    ...headers,
  });
  let payload = undefined;
  if (body instanceof Uint8Array || typeof body === 'string') {
    payload = body;
  } else if (body !== null) {
    h.set('Content-Type', 'application/json');
    payload = JSON.stringify(body);
  }
  return new Request(`https://0xkit.example${path}`, { method, headers: h, body: payload });
}

test('End-to-end Ed25519 wallet auth, challenge replay block, rate limit, encrypted D1 archive, Solana Pay verify, replay lock, and recovery', async () => {
  const adminKp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const rogueKp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const adminPub = base58Encode(new Uint8Array(await crypto.subtle.exportKey('raw', adminKp.publicKey)));
  const roguePub = base58Encode(new Uint8Array(await crypto.subtle.exportKey('raw', rogueKp.publicKey)));

  const env = {
    DB: new MockD1(),
    SOLANA_NETWORK: 'mainnet-beta',
    SOLANA_COMMITMENT: 'confirmed',
    MERCHANT_WALLET: MERCHANT,
    USDC_MINT,
    USDT_MINT,
    ORDER_TTL_SECONDS: '900',
    ADMIN_WALLET_PUBKEY: adminPub,
    SESSION_HMAC_SECRET: Buffer.from(randomBytes(32)).toString('base64'),
    DELIVERY_ENC_KEY: Buffer.from(randomBytes(32)).toString('base64'),
    RATE_LIMIT_SALT: 'test-rate-limit-salt-abcdef123456',
  };

  // 1. CSRF / Origin check blocks missing X-Requested-With on admin challenge
  const badOrigin = await handleRequest(
    makeReq('/api/admin/challenge', { method: 'POST' }),
    env,
  );
  assert.equal(badOrigin.status, 403);

  // 2. Fetch valid challenge, verify rogue wallet fails with 401
  const ch1Res = await handleRequest(
    makeReq('/api/admin/challenge', { method: 'POST', headers: { 'X-Requested-With': '0xkit-admin' } }),
    env,
  );
  assert.equal(ch1Res.status, 200);
  const ch1 = await ch1Res.json();
  const rogueSig = await signMessageB64(rogueKp.privateKey, ch1.message);

  const rogueLogin = await handleRequest(
    makeReq('/api/admin/login', {
      method: 'POST',
      headers: { 'X-Requested-With': '0xkit-admin' },
      body: { publicKey: roguePub, signature: rogueSig, nonce: ch1.nonce },
    }),
    env,
  );
  assert.equal(rogueLogin.status, 401);

  // 3. Reusing ch1 even with admin wallet fails because ch1 was already consumed
  const adminSigOnUsed = await signMessageB64(adminKp.privateKey, ch1.message);
  const usedNonceRes = await handleRequest(
    makeReq('/api/admin/login', {
      method: 'POST',
      headers: { 'X-Requested-With': '0xkit-admin' },
      body: { publicKey: adminPub, signature: adminSigOnUsed, nonce: ch1.nonce },
    }),
    env,
  );
  assert.equal(usedNonceRes.status, 401);

  // 4. Fresh challenge signed by authorized Ed25519 wallet succeeds & sets HttpOnly SameSite=Strict cookie
  const ch2Res = await handleRequest(
    makeReq('/api/admin/challenge', { method: 'POST', headers: { 'X-Requested-With': '0xkit-admin' } }),
    env,
  );
  const ch2 = await ch2Res.json();
  const adminSig = await signMessageB64(adminKp.privateKey, ch2.message);
  const loginRes = await handleRequest(
    makeReq('/api/admin/login', {
      method: 'POST',
      headers: { 'X-Requested-With': '0xkit-admin' },
      body: { publicKey: adminPub, signature: adminSig, nonce: ch2.nonce },
    }),
    env,
  );
  assert.equal(loginRes.status, 200);
  const cookieHeader = loginRes.headers.get('Set-Cookie') || '';
  assert.match(cookieHeader, /^__Host-0xkit_admin=/);
  assert.match(cookieHeader, /HttpOnly/);
  assert.match(cookieHeader, /SameSite=Strict/);
  const cookiePair = cookieHeader.split(';')[0];
  const { csrfToken } = await loginRes.json();
  assert.ok(csrfToken);

  // 5. Replaying ch2 immediately fails with 401
  const replayCh2 = await handleRequest(
    makeReq('/api/admin/login', {
      method: 'POST',
      headers: { 'X-Requested-With': '0xkit-admin' },
      body: { publicKey: adminPub, signature: adminSig, nonce: ch2.nonce },
    }),
    env,
  );
  assert.equal(replayCh2.status, 401);

  // 6. Brute-force login rate limit triggers 429 after 8 total attempts
  for (let i = 0; i < 4; i += 1) {
    await handleRequest(
      makeReq('/api/admin/login', {
        method: 'POST',
        headers: { 'X-Requested-With': '0xkit-admin' },
        body: { publicKey: roguePub, signature: rogueSig, nonce: ch2.nonce },
      }),
      env,
    );
  }
  const rateLimited = await handleRequest(
    makeReq('/api/admin/login', {
      method: 'POST',
      headers: { 'X-Requested-With': '0xkit-admin' },
      body: { publicKey: roguePub, signature: rogueSig, nonce: ch2.nonce },
    }),
    env,
  );
  assert.equal(rateLimited.status, 429);

  // 7. Admin kit creation requires CSRF token
  const noCsrf = await handleRequest(
    makeReq('/api/admin/kits', {
      method: 'POST',
      headers: { 'X-Requested-With': '0xkit-admin', Cookie: cookiePair },
      body: {
        slug: 'vault-kit',
        name: 'Vault Kit',
        summary: 'Encrypted edge storage starter kit with zero PII.',
        priceAtomic: 50_000_000,
        acceptedTokens: ['USDC'],
        stock: 1,
      },
    }),
    env,
  );
  assert.equal(noCsrf.status, 403);

  const createRes = await handleRequest(
    makeReq('/api/admin/kits', {
      method: 'POST',
      headers: { 'X-Requested-With': '0xkit-admin', Cookie: cookiePair, 'X-CSRF-Token': csrfToken },
      body: {
        slug: 'vault-kit',
        name: 'Vault Kit',
        summary: 'Encrypted edge storage starter kit with zero PII.',
        version: '1.0.0',
        stackTags: ['Workers', 'D1'],
        priceAtomic: 50_000_000,
        acceptedTokens: ['USDC'],
        stock: 1,
        active: true,
        deliveryMode: 'both',
        deliveryPayload: 'SHA256 release key: vault-release-secret-token',
      },
    }),
    env,
  );
  assert.equal(createRes.status, 201);
  const { kit: createdKit } = await createRes.json();

  // 8. Upload binary archive -> stored encrypted in D1 chunks
  const zipBytes = new Uint8Array([0x50, 0x4b, 0x03, 0x04, ...new TextEncoder().encode('SECRET-SOURCE-CODE-KIT-CONTENT')]);
  const upRes = await handleRequest(
    makeReq(`/api/admin/kits/${createdKit.id}/archive`, {
      method: 'PUT',
      headers: {
        'X-Requested-With': '0xkit-admin',
        Cookie: cookiePair,
        'X-CSRF-Token': csrfToken,
        'X-Filename': 'vault-kit.zip',
      },
      body: zipBytes,
    }),
    env,
  );
  assert.equal(upRes.status, 200);
  const storedChunks = env.DB.kitChunks.get(createdKit.id);
  assert.equal(storedChunks.length, 1);
  assert.equal(storedChunks[0].ciphertext.includes('SECRET-SOURCE-CODE'), false);

  // 9. Public catalog hides delivery payload
  const pubRes = await handleRequest(makeReq('/api/kits'), env);
  const pubJson = await pubRes.json();
  assert.equal(pubJson.kits.length, 1);
  assert.equal('deliveryPayload' in pubJson.kits[0], false);
  assert.equal('delivery_payload_enc' in pubJson.kits[0], false);

  // 10. Buyer creates order -> receives reference + claimToken
  const ordRes = await handleRequest(
    makeReq('/api/orders', { method: 'POST', body: { kitId: createdKit.id, token: 'USDC' } }),
    env,
  );
  assert.equal(ordRes.status, 201);
  const orderData = await ordRes.json();

  // 11. Chain-scraper attack without claimToken is rejected (403)
  const txSig = base58Encode(randomBytes(64));
  const rpcMock = async (method) => {
    if (method === 'getSignaturesForAddress') return [{ signature: txSig, err: null }];
    if (method === 'getTransaction') {
      return {
        slot: 400_000_001,
        blockTime: Math.floor(Date.now() / 1000),
        meta: {
          err: null,
          preTokenBalances: [],
          postTokenBalances: [
            { accountIndex: 1, mint: USDC_MINT, owner: MERCHANT, uiTokenAmount: { amount: '50000000', decimals: 6 } },
          ],
        },
        transaction: { message: { accountKeys: [orderData.orderRef, MERCHANT] } },
      };
    }
    return null;
  };

  const scraperAttempt = await handleRequest(
    makeReq('/api/orders/recover', {
      method: 'POST',
      body: { orderRef: orderData.orderRef, claimToken: 'key_wrong_scraper', txSignature: txSig },
    }),
    env,
    rpcMock,
  );
  assert.equal(scraperAttempt.status, 403);

  // 12. Legitimate buyer verifies payment -> settles, decrements stock to 0, issues download token
  const verifyRes = await handleRequest(
    makeReq(`/api/orders/${orderData.orderRef}/verify`, {
      method: 'POST',
      body: { claimToken: orderData.claimToken },
    }),
    env,
    rpcMock,
  );
  assert.equal(verifyRes.status, 200);
  const verifyJson = await verifyRes.json();
  assert.equal(verifyJson.status, 'paid');

  // 13. Download decrypted archive byte-for-byte & decrypted payload
  const dlArchive = await handleRequest(
    makeReq(`/api/downloads/${verifyJson.downloadToken}?part=archive`),
    env,
  );
  assert.equal(dlArchive.status, 200);
  assert.deepEqual(new Uint8Array(await dlArchive.arrayBuffer()), zipBytes);

  const dlPayload = await handleRequest(
    makeReq(`/api/downloads/${verifyJson.downloadToken}?part=payload`),
    env,
  );
  assert.equal(dlPayload.status, 200);
  assert.equal((await dlPayload.json()).payload, 'SHA256 release key: vault-release-secret-token');

  // 14. Stock is now 0 -> new order returns 409 sold out
  const soldOut = await handleRequest(
    makeReq('/api/orders', { method: 'POST', body: { kitId: createdKit.id, token: 'USDC' } }),
    env,
  );
  assert.equal(soldOut.status, 409);

  // 15. Replay attack blocked by UNIQUE tx_signature index
  await handleRequest(
    makeReq(`/api/admin/kits/${createdKit.id}`, {
      method: 'PATCH',
      headers: { 'X-Requested-With': '0xkit-admin', Cookie: cookiePair, 'X-CSRF-Token': csrfToken },
      body: { stock: 5 },
    }),
    env,
  );
  const ord2 = await (
    await handleRequest(
      makeReq('/api/orders', { method: 'POST', body: { kitId: createdKit.id, token: 'USDC' } }),
      env,
    )
  ).json();
  const replayRpc = async (method) => {
    if (method === 'getSignaturesForAddress') return [{ signature: txSig, err: null }];
    if (method === 'getTransaction') {
      return {
        slot: 400_000_001,
        blockTime: Math.floor(Date.now() / 1000),
        meta: {
          err: null,
          preTokenBalances: [],
          postTokenBalances: [
            { accountIndex: 1, mint: USDC_MINT, owner: MERCHANT, uiTokenAmount: { amount: '50000000', decimals: 6 } },
          ],
        },
        transaction: { message: { accountKeys: [ord2.orderRef, MERCHANT] } },
      };
    }
    return null;
  };
  const replayBlocked = await handleRequest(
    makeReq(`/api/orders/${ord2.orderRef}/verify`, {
      method: 'POST',
      body: { claimToken: ord2.claimToken },
    }),
    env,
    replayRpc,
  );
  assert.equal(replayBlocked.status, 409);

  // 16. Verify zero raw IP strings stored in D1
  for (const key of env.DB.rateLimits.keys()) {
    assert.equal(key.includes('203.0.113.42'), false);
  }
  for (const audit of env.DB.audits) {
    assert.equal(JSON.stringify(audit).includes('203.0.113.42'), false);
  }
});
